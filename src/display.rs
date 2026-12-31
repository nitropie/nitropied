//! The display vocabulary: outputs, modes, canonical mode ids, the preset
//! preference grammar and the resolution of a preference to one mode.
//!
//! nitropied is the only component that resolves display modes. It enumerates
//! the connectors of the KMS card read-only, applies the declarative cap and
//! the device configuration, and answers `status` and `resolve` requests. It
//! never applies a mode: the DRM master (ES-DE or an emulator) does that.
//!
//! This module is a leaf: it imports only `sys` and `error`, so `config` can
//! parse `spec.display` and `rpc` can serve the answers.

mod config;
mod control;
mod enumerate;
mod live;
mod resolve;

use crate::error::Refusal;
use serde::{Deserialize, Serialize};
use std::fmt;

pub use config::{DisplayConfig, DisplaySpec};
pub use control::{
    DisplayChange, DisplayControl, DisplayStatus, NoDisplay, PendingTransaction, StoredDisplay,
};
pub use enumerate::{DrmSource, KernelDrm};
pub use live::{Clock, DisplayStore, LiveDisplay, SystemClock, CONFIRM_WINDOW, GRACE};
pub use resolve::{Answer, OutputRef, Reason, ResolveError, Selection};

#[cfg(test)]
pub(crate) mod fakes;
#[cfg(test)]
mod tests;

/// DRM stores every dimension in 16 bits.
const MAX_DIMENSION: u32 = u16::MAX as u32;

/// A width and a height in pixels, both positive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

impl Size {
    pub fn new(width: u32, height: u32) -> Result<Self, Refusal> {
        for (label, value) in [("width", width), ("height", height)] {
            if value == 0 || value > MAX_DIMENSION {
                return Err(Refusal(format!(
                    "display {label} must be 1..={MAX_DIMENSION}, got {value}"
                )));
            }
        }
        Ok(Self { width, height })
    }

    /// Parses the canonical `WxH` form.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let bad = || Refusal(format!("{text:?} is not a canonical WxH size"));
        let (width, height) = text.split_once('x').ok_or_else(bad)?;
        let size = Self::new(
            canonical_u32(width).ok_or_else(bad)?,
            canonical_u32(height).ok_or_else(bad)?,
        )?;
        Ok(size)
    }

    pub fn area(self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    /// True when this size fits inside `limit` in both dimensions.
    pub fn within(self, limit: Size) -> bool {
        self.width <= limit.width && self.height <= limit.height
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}", self.width, self.height)
    }
}

/// A decimal number without sign, leading zeros or whitespace.
fn canonical_u32(text: &str) -> Option<u32> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// A canonical mode id: `WxH@R` with `R` in Hz to two decimals and an `i`
/// suffix for interlaced modes, such as `1920x1080@59.94` or
/// `1920x1080@50.00i`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ModeId {
    pub size: Size,
    /// The refresh rate in hundredths of a hertz.
    pub centi_hz: u32,
    pub interlaced: bool,
}

impl ModeId {
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let bad = || {
            Refusal(format!(
                "{text:?} is not a canonical mode id (WxH@R with two decimals, an i suffix for interlaced)"
            ))
        };
        let (size, rate) = text.split_once('@').ok_or_else(bad)?;
        let (rate, interlaced) = match rate.strip_suffix('i') {
            Some(rate) => (rate, true),
            None => (rate, false),
        };
        let (whole, fraction) = rate.split_once('.').ok_or_else(bad)?;
        if fraction.len() != 2 {
            return Err(bad());
        }
        let centi_hz = canonical_u32(whole)
            .and_then(|whole| whole.checked_mul(100))
            .and_then(|whole| whole.checked_add(canonical_fraction(fraction)?))
            .ok_or_else(bad)?;
        if centi_hz == 0 {
            return Err(bad());
        }
        Ok(Self {
            size: Size::parse(size).map_err(|_| bad())?,
            centi_hz,
            interlaced,
        })
    }
}

/// Two decimal digits (leading zeros allowed) as hundredths.
fn canonical_fraction(fraction: &str) -> Option<u32> {
    if fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        fraction.parse().ok()
    } else {
        None
    }
}

impl fmt::Display for ModeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{}.{:02}{}",
            self.size,
            self.centi_hz / 100,
            self.centi_hz % 100,
            if self.interlaced { "i" } else { "" }
        )
    }
}

impl Serialize for ModeId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ModeId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        ModeId::parse(&text).map_err(|err| serde::de::Error::custom(err.0))
    }
}

/// One video mode of an output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mode {
    pub id: ModeId,
    pub width: u32,
    pub height: u32,
    pub refresh_milli_hz: u32,
    pub interlaced: bool,
}

impl Mode {
    pub fn new(width: u32, height: u32, refresh_milli_hz: u32, interlaced: bool) -> Self {
        Self {
            id: ModeId {
                size: Size { width, height },
                centi_hz: refresh_milli_hz.saturating_add(5) / 10,
                interlaced,
            },
            width,
            height,
            refresh_milli_hz,
            interlaced,
        }
    }

    pub fn size(&self) -> Size {
        self.id.size
    }
}

/// The refresh rate in milli-hertz from DRM timings, the way the kernel's
/// `drm_mode_vrefresh` derives it: interlaced modes report the field rate and
/// double-scan and `vscan` divide the frame rate. `None` for timings that
/// describe no signal.
pub fn refresh_milli_hz(
    clock_khz: u32,
    htotal: u16,
    vtotal: u16,
    vscan: u16,
    interlaced: bool,
    double_scan: bool,
) -> Option<u32> {
    let mut numerator = u64::from(clock_khz) * 1_000_000;
    let mut denominator = u64::from(htotal) * u64::from(vtotal);
    if interlaced {
        numerator *= 2;
    }
    if double_scan {
        denominator *= 2;
    }
    if vscan > 1 {
        denominator *= u64::from(vscan);
    }
    if numerator == 0 || denominator == 0 {
        return None;
    }
    u32::try_from((numerator + denominator / 2) / denominator)
        .ok()
        .filter(|value| *value > 0)
}

/// One connector of the KMS card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Output {
    /// The connector name, such as `HDMI-A-1`.
    pub name: String,
    /// The device path of the card the connector belongs to.
    pub card: String,
    pub connected: bool,
    /// The 0-based position among the connected connectors of the card, used
    /// as the SDL display index and the RetroArch `video_monitor_index`.
    /// `None` while the connector is not connected.
    pub index: Option<u32>,
    pub preferred: Option<Mode>,
    pub modes: Vec<Mode>,
}

/// What a launch preset asks for: `default`, an exact mode id or an upper
/// limit `max:WxH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preference {
    Default,
    Exact(ModeId),
    Max(Size),
}

impl Preference {
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        if text == "default" {
            return Ok(Preference::Default);
        }
        if let Some(limit) = text.strip_prefix("max:") {
            return Size::parse(limit).map(Preference::Max);
        }
        ModeId::parse(text).map(Preference::Exact).map_err(|_| {
            Refusal(format!(
                "{text:?} is not a display preference; expected default, WxH@R[i] or max:WxH"
            ))
        })
    }
}

/// The modes an engine can use: every valid mode, or only these sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accept {
    Any,
    Sizes(Vec<Size>),
}

impl Accept {
    /// `None` is `any`; an empty list is refused because it would accept
    /// nothing.
    pub fn from_sizes(sizes: Option<Vec<Size>>) -> Result<Self, Refusal> {
        match sizes {
            None => Ok(Accept::Any),
            Some(sizes) if sizes.is_empty() => {
                Err(Refusal("the accept list must not be empty".to_string()))
            }
            Some(sizes) => {
                for size in &sizes {
                    Size::new(size.width, size.height)?;
                }
                Ok(Accept::Sizes(sizes))
            }
        }
    }

    pub fn allows(&self, mode: &Mode) -> bool {
        match self {
            Accept::Any => true,
            Accept::Sizes(sizes) => sizes.contains(&mode.size()),
        }
    }
}
