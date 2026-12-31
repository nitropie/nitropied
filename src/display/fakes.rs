//! Fixtures for the display tests.

use super::{DrmSource, Mode, Output};

pub(crate) const CARD: &str = "/dev/dri/card1";

pub(crate) fn mode(width: u32, height: u32, refresh_milli_hz: u32) -> Mode {
    Mode::new(width, height, refresh_milli_hz, false)
}

pub(crate) fn interlaced(width: u32, height: u32, refresh_milli_hz: u32) -> Mode {
    Mode::new(width, height, refresh_milli_hz, true)
}

/// A connected output has an index; a disconnected one has none.
pub(crate) fn output(
    name: &str,
    index: Option<u32>,
    preferred: Option<Mode>,
    modes: Vec<Mode>,
) -> Output {
    Output {
        name: name.to_string(),
        card: CARD.to_string(),
        connected: index.is_some(),
        index,
        preferred,
        modes,
    }
}

pub(crate) struct FakeDrm(pub Result<Vec<Output>, String>);

impl DrmSource for FakeDrm {
    fn outputs(&self) -> Result<Vec<Output>, String> {
        self.0.clone()
    }
}

/// A typical HDMI monitor: 1080p60 preferred, 1080p50, 720p60, 480p60 and a
/// 4K mode.
pub(crate) fn monitor() -> Output {
    let preferred = mode(1920, 1080, 60_000);
    output(
        "HDMI-A-1",
        Some(0),
        Some(preferred.clone()),
        vec![
            mode(3840, 2160, 30_000),
            preferred,
            mode(1920, 1080, 50_000),
            mode(1280, 720, 60_000),
            mode(720, 480, 60_000),
        ],
    )
}
