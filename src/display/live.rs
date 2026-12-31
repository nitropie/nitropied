//! The daemon's display service: the stored selection in `device.db` plus the
//! in-memory apply, confirm and revert transaction.
//!
//! A pending candidate lives only in memory. The client has `CONFIRM_WINDOW`
//! to confirm; the server keeps it for `GRACE` longer so a confirm that was
//! sent in time is not lost to scheduling. After that it is dropped and the
//! stored row, which a restart reads, stays the effective selection.

use super::control::{
    build_status, effective_selection, DisplayChange, DisplayControl, DisplayStatus,
    PendingTransaction, StoredDisplay,
};
use super::resolve::{self, Answer};
use super::{Accept, DisplayConfig, DrmSource, Output, Preference};
use crate::error::Refusal;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How long the client has to confirm.
pub const CONFIRM_WINDOW: Duration = Duration::from_secs(10);
/// Extra time the server holds the candidate after the client window.
pub const GRACE: Duration = Duration::from_secs(5);

/// The persistent side of the service.
pub trait DisplayStore: Send + Sync {
    fn load(&self) -> Result<Option<StoredDisplay>, String>;
    fn save(&self, stored: &StoredDisplay) -> Result<(), String>;
}

/// A monotonic time source, replaceable in tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

struct Candidate {
    output: String,
    mode: String,
    started: Instant,
}

impl Candidate {
    fn deadline(&self) -> Instant {
        self.started + CONFIRM_WINDOW + GRACE
    }
}

struct State {
    pending: Option<Candidate>,
    change: Option<DisplayChange>,
}

pub struct LiveDisplay {
    config: DisplayConfig,
    source: Box<dyn DrmSource>,
    store: Box<dyn DisplayStore>,
    clock: Box<dyn Clock>,
    state: Mutex<State>,
}

fn read_outputs(source: &dyn DrmSource) -> Result<Vec<Output>, Refusal> {
    source
        .outputs()
        .map_err(|err| Refusal(format!("cannot read the display outputs: {err}")))
}

impl LiveDisplay {
    pub fn new(
        config: DisplayConfig,
        source: Box<dyn DrmSource>,
        store: Box<dyn DisplayStore>,
        clock: Box<dyn Clock>,
    ) -> Self {
        Self {
            config,
            source,
            store,
            clock,
            state: Mutex::new(State {
                pending: None,
                change: Some(DisplayChange::Initial),
            }),
        }
    }

    /// The state with an expired candidate already dropped.
    fn locked(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let now = self.clock.now();
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| now >= pending.deadline())
        {
            state.pending = None;
            state.change = Some(DisplayChange::Expired);
        }
        state
    }

    fn pending_view(&self, state: &State) -> Option<PendingTransaction> {
        let now = self.clock.now();
        state.pending.as_ref().map(|pending| {
            let elapsed = now.saturating_duration_since(pending.started);
            PendingTransaction {
                output: pending.output.clone(),
                mode: pending.mode.clone(),
                remaining_ms: CONFIRM_WINDOW.saturating_sub(elapsed).as_millis() as u64,
            }
        })
    }

    fn status_of(&self, state: &State) -> Result<DisplayStatus, Refusal> {
        let outputs = read_outputs(self.source.as_ref())?;
        Ok(build_status(
            outputs,
            &self.config,
            self.store.load().map_err(Refusal)?,
            self.pending_view(state),
        ))
    }
}

const NOTHING_PENDING: &str = "no display change is awaiting confirmation";

impl DisplayControl for LiveDisplay {
    fn status(&self) -> Result<DisplayStatus, Refusal> {
        let state = self.locked();
        self.status_of(&state)
    }

    fn resolve(&self, prefer: Preference, accept: &Accept) -> Result<Answer, Refusal> {
        let state = self.locked();
        let outputs = read_outputs(self.source.as_ref())?;
        let stored = self.store.load().map_err(Refusal)?;
        let pending = self.pending_view(&state);
        let selection = effective_selection(stored.as_ref(), pending.as_ref());
        resolve::resolve(&outputs, &self.config, selection, prefer, accept)
            .map_err(|err| Refusal(err.to_string()))
    }

    fn apply(&self, output: &str, mode: &str) -> Result<DisplayStatus, Refusal> {
        let mut state = self.locked();
        if state.pending.is_some() {
            return Err(Refusal(
                "a display change is already awaiting confirmation".to_string(),
            ));
        }
        let outputs = read_outputs(self.source.as_ref())?;
        resolve::validate_selection(&outputs, &self.config, output, mode)?;
        state.pending = Some(Candidate {
            output: output.to_string(),
            mode: mode.to_string(),
            started: self.clock.now(),
        });
        state.change = Some(DisplayChange::Applied);
        self.status_of(&state)
    }

    fn confirm(&self, actor: &str, now: &str) -> Result<DisplayStatus, Refusal> {
        let mut state = self.locked();
        let pending = state
            .pending
            .as_ref()
            .ok_or_else(|| Refusal(NOTHING_PENDING.to_string()))?;
        self.store
            .save(&StoredDisplay {
                output: pending.output.clone(),
                mode: pending.mode.clone(),
                updated_by: actor.to_string(),
                updated_at: now.to_string(),
            })
            .map_err(Refusal)?;
        state.pending = None;
        state.change = Some(DisplayChange::Confirmed);
        self.status_of(&state)
    }

    fn revert(&self) -> Result<DisplayStatus, Refusal> {
        let mut state = self.locked();
        if state.pending.take().is_none() {
            return Err(Refusal(NOTHING_PENDING.to_string()));
        }
        state.change = Some(DisplayChange::Reverted);
        self.status_of(&state)
    }

    fn tick(&self) {
        drop(self.locked());
    }

    fn take_change(&self) -> Option<DisplayChange> {
        self.locked().change.take()
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.locked().pending.as_ref().map(Candidate::deadline)
    }
}

#[cfg(test)]
mod tests;
