//! The declarative part of the display configuration: `spec.display` of the
//! `ProfileConfig`.

use super::{ModeId, Size};
use crate::error::Refusal;
use serde::Deserialize;

/// The raw `spec.display` object. `null` and an absent key mean the same.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisplaySpec {
    #[serde(default)]
    max_mode: Option<Size>,
    #[serde(default)]
    default_mode: Option<String>,
}

/// The validated display configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayConfig {
    /// No mode above this size is ever offered, unless an output has no mode
    /// that fits.
    pub max_mode: Option<Size>,
    /// The mode used when nothing is stored; `None` selects the preferred mode
    /// of the monitor.
    pub default_mode: Option<ModeId>,
}

impl DisplayConfig {
    pub fn from_spec(spec: Option<DisplaySpec>) -> Result<Self, Refusal> {
        let Some(spec) = spec else {
            return Ok(Self::default());
        };
        let max_mode = spec
            .max_mode
            .map(|size| Size::new(size.width, size.height))
            .transpose()
            .map_err(|err| Refusal(format!("display.maxMode: {}", err.0)))?;
        let default_mode = spec
            .default_mode
            .as_deref()
            .map(ModeId::parse)
            .transpose()
            .map_err(|err| Refusal(format!("display.defaultMode: {}", err.0)))?;
        Ok(Self {
            max_mode,
            default_mode,
        })
    }
}
