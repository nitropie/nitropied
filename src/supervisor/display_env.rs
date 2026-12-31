use super::*;
use crate::display::{DisplayStatus, EffectiveDevice};
use std::collections::BTreeMap;

/// The environment contract that hands the effective display to the frontend
/// session. Every key is set together or none is: `scrub_child_inherited_env`
/// removes all of them first, so a value inherited from an older launcher never
/// reaches the child.
pub(super) const DISPLAY_ENV_KEYS: [&str; 7] = [
    "NITROPIE_DISPLAY_CARD",
    "NITROPIE_DISPLAY_OUTPUT",
    "NITROPIE_DISPLAY_INDEX",
    "NITROPIE_DISPLAY_WIDTH",
    "NITROPIE_DISPLAY_HEIGHT",
    "NITROPIE_DISPLAY_REFRESH_HZ",
    "NITROPIE_DISPLAY_MODE",
];

/// The effective device output and mode as the seven `NITROPIE_DISPLAY_*`
/// variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DisplayEnv(BTreeMap<String, String>);

impl DisplayEnv {
    pub(super) fn from_device(device: &EffectiveDevice) -> Self {
        let mode = &device.mode;
        let values = [
            device.output.card.clone(),
            device.output.name.clone(),
            device.output.index.to_string(),
            mode.width.to_string(),
            mode.height.to_string(),
            mode.refresh_hz.to_string(),
            mode.id.to_string(),
        ];
        Self(
            DISPLAY_ENV_KEYS
                .iter()
                .map(|key| key.to_string())
                .zip(values)
                .collect(),
        )
    }

    /// Accepts exactly the seven contract keys.
    pub(super) fn from_wire(vars: BTreeMap<String, String>) -> Result<Self, Refusal> {
        let complete = vars.len() == DISPLAY_ENV_KEYS.len()
            && DISPLAY_ENV_KEYS.iter().all(|key| vars.contains_key(*key));
        if !complete {
            return Err(Refusal(
                "the daemon display environment does not match the contract".to_string(),
            ));
        }
        Ok(Self(vars))
    }

    pub(super) fn vars(&self) -> &BTreeMap<String, String> {
        &self.0
    }
}

/// Reads the effective display for one session plan. The second element is the
/// reason the display is not exported; the caller logs it.
pub(super) fn display_env_for(
    status: Result<DisplayStatus, Refusal>,
) -> (Option<DisplayEnv>, Option<String>) {
    match status {
        Ok(DisplayStatus {
            device: Some(device),
            ..
        }) => (Some(DisplayEnv::from_device(&device)), None),
        Ok(status) => (
            None,
            Some(
                status
                    .problem
                    .unwrap_or_else(|| "no effective display device".to_string()),
            ),
        ),
        Err(err) => (None, Some(err.0)),
    }
}

impl Supervisor {
    /// The display environment for the next session plan. A missing output or a
    /// failing backend never blocks the session; the child just starts without
    /// the variables.
    pub(super) fn display_env_for_plan(&self) -> Option<DisplayEnv> {
        let (env, reason) = display_env_for(self.display.status());
        if let Some(reason) = reason {
            log_event("display-env-skipped", json!({"reason": reason}));
        }
        env
    }
}

#[cfg(test)]
mod tests;
