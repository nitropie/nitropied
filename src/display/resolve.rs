//! The pure resolution rules. No I/O: the outputs, the configuration and the
//! stored selection go in, one answer comes out.

use super::{Accept, DisplayConfig, Mode, ModeId, Output, Preference, Size};
use crate::error::Refusal;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The output and mode the device is configured to use: the stored
/// selection, or the pending candidate while a change awaits confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection<'a> {
    pub output: &'a str,
    pub mode: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveError {
    NoConnectedOutput,
    NoModes,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ResolveError::NoConnectedOutput => "no display output is connected",
            ResolveError::NoModes => "the display output reports no usable mode",
        })
    }
}

impl std::error::Error for ResolveError {}

/// The output the device uses with the modes that may be offered on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Device<'a> {
    pub output: &'a Output,
    pub index: u32,
    /// The modes of the output within the cap, in DRM order.
    pub valid: Vec<&'a Mode>,
    /// No mode of the output fits the cap, so the cap was ignored for it.
    pub cap_ignored: bool,
    pub mode: &'a Mode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputRef {
    pub name: String,
    pub card: String,
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    Exact,
    Max,
    Default,
    Fallback,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Exact => "exact",
            Reason::Max => "max",
            Reason::Default => "default",
            Reason::Fallback => "fallback",
        }
    }
}

/// The answer of `resolve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub output: OutputRef,
    pub mode: Mode,
    pub reason: Reason,
}

impl Device<'_> {
    pub(super) fn output_ref(&self) -> OutputRef {
        OutputRef {
            name: self.output.name.clone(),
            card: self.output.card.clone(),
            index: self.index,
        }
    }
}

/// Modes of `output` within the cap. An output with modes but none within the
/// cap keeps all of them and reports it: a capped-out screen would stay black.
fn valid_modes(output: &Output, cap: Option<Size>) -> (Vec<&Mode>, bool) {
    let Some(cap) = cap else {
        return (output.modes.iter().collect(), false);
    };
    let within: Vec<&Mode> = output
        .modes
        .iter()
        .filter(|mode| mode.size().within(cap))
        .collect();
    if within.is_empty() && !output.modes.is_empty() {
        (output.modes.iter().collect(), true)
    } else {
        (within, false)
    }
}

/// The first mode that is strictly better by `key`, so DRM order breaks ties.
fn best_by<'a, K: Ord>(
    modes: impl IntoIterator<Item = &'a Mode>,
    key: impl Fn(&Mode) -> K,
) -> Option<&'a Mode> {
    let mut best: Option<(&Mode, K)> = None;
    for mode in modes {
        let candidate = key(mode);
        if best
            .as_ref()
            .is_none_or(|(_, current)| candidate > *current)
        {
            best = Some((mode, candidate));
        }
    }
    best.map(|(mode, _)| mode)
}

fn find<'a>(modes: &[&'a Mode], id: ModeId) -> Option<&'a Mode> {
    modes.iter().copied().find(|mode| mode.id == id)
}

/// The index of a connected output; a connector that is not connected has none.
fn live_index(output: &Output) -> Option<u32> {
    output.index.filter(|_| output.connected)
}

/// Picks the device output and its mode.
///
/// The output is the stored one while it is connected, else the first
/// connected one. The mode is, in order: the stored mode (only when the stored
/// output is the device output), the configured default, the monitor's
/// preferred mode, each only if valid; else the largest valid mode by area with
/// the highest refresh rate.
pub(super) fn device<'a>(
    outputs: &'a [Output],
    config: &DisplayConfig,
    selection: Option<Selection<'_>>,
) -> Result<Device<'a>, ResolveError> {
    let output = selection
        .and_then(|selection| {
            outputs
                .iter()
                .find(|output| live_index(output).is_some() && output.name == selection.output)
        })
        .or_else(|| outputs.iter().find(|output| live_index(output).is_some()))
        .ok_or(ResolveError::NoConnectedOutput)?;
    let index = live_index(output).ok_or(ResolveError::NoConnectedOutput)?;
    let (valid, cap_ignored) = valid_modes(output, config.max_mode);
    let stored = selection
        .filter(|selection| selection.output == output.name)
        .and_then(|selection| ModeId::parse(selection.mode).ok())
        .and_then(|id| find(&valid, id));
    let configured = config.default_mode.and_then(|id| find(&valid, id));
    let preferred = output
        .preferred
        .as_ref()
        .and_then(|mode| find(&valid, mode.id));
    let largest = || {
        best_by(valid.iter().copied(), |mode| {
            (mode.size().area(), mode.refresh_milli_hz)
        })
    };
    let mode = stored
        .or(configured)
        .or(preferred)
        .or_else(largest)
        .ok_or(ResolveError::NoModes)?;
    Ok(Device {
        output,
        index,
        valid,
        cap_ignored,
        mode,
    })
}

/// Checks that `output` is a connected output and `mode` a canonical id of one
/// of its valid modes (within the cap, or all modes when the cap was ignored).
pub(super) fn validate_selection(
    outputs: &[Output],
    config: &DisplayConfig,
    output: &str,
    mode: &str,
) -> Result<(), Refusal> {
    let found = outputs
        .iter()
        .find(|candidate| candidate.name == output)
        .ok_or_else(|| Refusal(format!("unknown display output {output:?}")))?;
    if live_index(found).is_none() {
        return Err(Refusal(format!("display output {output} is not connected")));
    }
    let id = ModeId::parse(mode)?;
    let (valid, _) = valid_modes(found, config.max_mode);
    find(&valid, id).map(|_| ()).ok_or_else(|| {
        Refusal(format!(
            "mode {id} is not available on {output} (within the configured cap)"
        ))
    })
}

/// The `max:WxH` choice: the largest candidate within the limit, then the
/// refresh rate closest to the device mode's (ties go to the higher rate),
/// then progressive before interlaced, then DRM order.
fn resolve_max<'a>(candidates: &[&'a Mode], limit: Size, device: &Mode) -> Option<&'a Mode> {
    let target = i64::from(device.refresh_milli_hz);
    best_by(
        candidates
            .iter()
            .copied()
            .filter(|mode| mode.size().within(limit)),
        |mode| {
            (
                mode.size().area(),
                mode.width,
                std::cmp::Reverse((i64::from(mode.refresh_milli_hz) - target).abs()),
                mode.refresh_milli_hz,
                !mode.interlaced,
            )
        },
    )
}

/// Resolves a preference against the device output. `default` ignores
/// `accept`; `exact` and `max` choose among the valid modes the engine
/// accepts. Whatever cannot be satisfied falls back to the device mode.
pub fn resolve(
    outputs: &[Output],
    config: &DisplayConfig,
    selection: Option<Selection<'_>>,
    prefer: Preference,
    accept: &Accept,
) -> Result<Answer, ResolveError> {
    let device = device(outputs, config, selection)?;
    let candidates: Vec<&Mode> = device
        .valid
        .iter()
        .copied()
        .filter(|mode| accept.allows(mode))
        .collect();
    let chosen = match prefer {
        Preference::Default => (device.mode, Reason::Default),
        Preference::Exact(id) => match find(&candidates, id) {
            Some(mode) => (mode, Reason::Exact),
            None => (device.mode, Reason::Fallback),
        },
        Preference::Max(limit) => match resolve_max(&candidates, limit, device.mode) {
            Some(mode) => (mode, Reason::Max),
            None => (device.mode, Reason::Fallback),
        },
    };
    Ok(Answer {
        output: device.output_ref(),
        mode: chosen.0.clone(),
        reason: chosen.1,
    })
}
