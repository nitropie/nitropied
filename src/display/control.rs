//! The display service the RPC layer talks to: `status` and `resolve` over an
//! output source, the declarative configuration and the stored selection.

use super::resolve::{self, Answer, OutputRef, Selection};
use super::{Accept, DisplayConfig, Mode, ModeId, Output, Preference, Size};
use crate::error::Refusal;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// The confirmed device selection, one row of `device.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDisplay {
    pub output: String,
    pub mode: String,
    pub updated_by: String,
    pub updated_at: String,
}

/// A change that awaits confirmation. While it is pending, `status` and
/// `resolve` treat the candidate as effective.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingTransaction {
    pub output: String,
    pub mode: String,
    /// Milliseconds left until the change reverts.
    pub remaining_ms: u64,
}

/// The device output and mode the daemon reports as effective.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveDevice {
    pub output: OutputRef,
    pub mode: Mode,
    pub valid_modes: Vec<Mode>,
}

/// The JSON result of `display-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisplayStatus {
    pub outputs: Vec<Output>,
    pub cap: Option<Size>,
    pub cap_ignored: bool,
    pub default_mode: Option<ModeId>,
    pub stored: Option<StoredDisplay>,
    pub pending: Option<PendingTransaction>,
    /// `None` while no output is connected or the output has no usable mode;
    /// `problem` says why.
    pub device: Option<EffectiveDevice>,
    pub problem: Option<String>,
}

/// What changed in the transaction state since the last `take_change`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayChange {
    Initial,
    Applied,
    Confirmed,
    Reverted,
    Expired,
}

impl DisplayChange {
    pub fn name(self) -> &'static str {
        match self {
            DisplayChange::Initial => "initial",
            DisplayChange::Applied => "applied",
            DisplayChange::Confirmed => "confirmed",
            DisplayChange::Reverted => "reverted",
            DisplayChange::Expired => "expired",
        }
    }
}

impl DisplayStatus {
    /// The status before the first read, or when it cannot be read.
    pub fn unavailable(problem: &str) -> Self {
        Self {
            outputs: Vec::new(),
            cap: None,
            cap_ignored: false,
            default_mode: None,
            stored: None,
            pending: None,
            device: None,
            problem: Some(problem.to_string()),
        }
    }
}

pub trait DisplayControl: Send + Sync {
    fn status(&self) -> Result<DisplayStatus, Refusal>;
    fn resolve(&self, prefer: Preference, accept: &Accept) -> Result<Answer, Refusal>;
    /// Starts the confirmation window for `output` and `mode`.
    fn apply(&self, output: &str, mode: &str) -> Result<DisplayStatus, Refusal>;
    /// Persists the pending candidate as the device selection.
    fn confirm(&self, actor: &str, now: &str) -> Result<DisplayStatus, Refusal>;
    /// Drops the pending candidate; the stored selection is untouched.
    fn revert(&self) -> Result<DisplayStatus, Refusal>;
    /// Drops the pending candidate once its deadline has passed.
    fn tick(&self);
    fn take_change(&self) -> Option<DisplayChange>;
    /// When the pending candidate expires, if one is pending.
    fn next_deadline(&self) -> Option<Instant>;
}

pub(super) fn build_status(
    outputs: Vec<Output>,
    config: &DisplayConfig,
    stored: Option<StoredDisplay>,
    pending: Option<PendingTransaction>,
) -> DisplayStatus {
    let selection = effective_selection(stored.as_ref(), pending.as_ref());
    let (device, cap_ignored, problem) = match resolve::device(&outputs, config, selection) {
        Ok(device) => (
            Some(EffectiveDevice {
                output: device.output_ref(),
                mode: device.mode.clone(),
                valid_modes: device.valid.iter().copied().cloned().collect(),
            }),
            device.cap_ignored,
            None,
        ),
        Err(err) => (None, false, Some(err.to_string())),
    };
    DisplayStatus {
        cap: config.max_mode,
        cap_ignored,
        default_mode: config.default_mode,
        stored,
        pending,
        device,
        problem,
        outputs,
    }
}

/// The pending candidate wins over the stored selection.
pub(super) fn effective_selection<'a>(
    stored: Option<&'a StoredDisplay>,
    pending: Option<&'a PendingTransaction>,
) -> Option<Selection<'a>> {
    pending
        .map(|pending| Selection {
            output: &pending.output,
            mode: &pending.mode,
        })
        .or_else(|| {
            stored.map(|stored| Selection {
                output: &stored.output,
                mode: &stored.mode,
            })
        })
}

/// The service of a daemon or test harness without a display backend: every
/// request is refused.
pub struct NoDisplay;

fn no_backend<T>() -> Result<T, Refusal> {
    Err(Refusal("no display backend is available".to_string()))
}

impl DisplayControl for NoDisplay {
    fn status(&self) -> Result<DisplayStatus, Refusal> {
        no_backend()
    }

    fn resolve(&self, _prefer: Preference, _accept: &Accept) -> Result<Answer, Refusal> {
        no_backend()
    }

    fn apply(&self, _output: &str, _mode: &str) -> Result<DisplayStatus, Refusal> {
        no_backend()
    }

    fn confirm(&self, _actor: &str, _now: &str) -> Result<DisplayStatus, Refusal> {
        no_backend()
    }

    fn revert(&self) -> Result<DisplayStatus, Refusal> {
        no_backend()
    }

    fn tick(&self) {}

    fn take_change(&self) -> Option<DisplayChange> {
        None
    }

    fn next_deadline(&self) -> Option<Instant> {
        None
    }
}
