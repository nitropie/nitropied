//! The display service the RPC layer talks to: `status` and `resolve` over an
//! output source, the declarative configuration and the stored selection.

use super::resolve::{self, Answer, OutputRef, Selection};
use super::{Accept, DisplayConfig, DrmSource, Mode, ModeId, Output, Preference, Size};
use crate::error::Refusal;
use serde::{Deserialize, Serialize};

/// The confirmed device selection. Persistence arrives with the transaction
/// ticket; until then the daemon reports none.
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

pub trait DisplayControl: Send + Sync {
    fn status(&self) -> Result<DisplayStatus, Refusal>;
    fn resolve(&self, prefer: Preference, accept: &Accept) -> Result<Answer, Refusal>;
}

/// The daemon's display service.
pub struct LiveDisplay {
    config: DisplayConfig,
    source: Box<dyn DrmSource>,
}

impl LiveDisplay {
    pub fn new(config: DisplayConfig, source: Box<dyn DrmSource>) -> Self {
        Self { config, source }
    }

    fn stored(&self) -> Option<StoredDisplay> {
        None
    }

    fn pending(&self) -> Option<PendingTransaction> {
        None
    }
}

fn outputs(source: &dyn DrmSource) -> Result<Vec<Output>, Refusal> {
    source
        .outputs()
        .map_err(|err| Refusal(format!("cannot read the display outputs: {err}")))
}

impl DisplayControl for LiveDisplay {
    fn status(&self) -> Result<DisplayStatus, Refusal> {
        let outputs = outputs(self.source.as_ref())?;
        Ok(build_status(
            outputs,
            &self.config,
            self.stored(),
            self.pending(),
        ))
    }

    fn resolve(&self, prefer: Preference, accept: &Accept) -> Result<Answer, Refusal> {
        let outputs = outputs(self.source.as_ref())?;
        let stored = self.stored();
        let pending = self.pending();
        let selection = effective_selection(stored.as_ref(), pending.as_ref());
        resolve::resolve(&outputs, &self.config, selection, prefer, accept)
            .map_err(|err| Refusal(err.to_string()))
    }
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

impl DisplayControl for NoDisplay {
    fn status(&self) -> Result<DisplayStatus, Refusal> {
        Err(Refusal("no display backend is available".to_string()))
    }

    fn resolve(&self, _prefer: Preference, _accept: &Accept) -> Result<Answer, Refusal> {
        Err(Refusal("no display backend is available".to_string()))
    }
}
