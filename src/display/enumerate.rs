//! Output enumeration: the seam to the kernel and the conversion of raw DRM
//! connectors to [`Output`]s.

use super::{refresh_milli_hz, Mode, Output};
use crate::error::Refusal;
use crate::sys::drm::{self, RawConnector, RawMode};
use std::io;
use std::path::{Path, PathBuf};

const DRM_MODE_FLAG_INTERLACE: u32 = 1 << 4;
const DRM_MODE_FLAG_DBLSCAN: u32 = 1 << 5;

/// Where the outputs come from. The daemon uses [`KernelDrm`]; the tests use a
/// fake. The error is the message the daemon relays to the client.
pub trait DrmSource: Send + Sync {
    fn outputs(&self) -> Result<Vec<Output>, String>;
}

/// The read-only enumeration of the first KMS card that has connectors.
pub struct KernelDrm {
    directory: PathBuf,
}

impl KernelDrm {
    pub const DEFAULT_DIRECTORY: &'static str = "/dev/dri";

    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
        }
    }
}

impl Default for KernelDrm {
    fn default() -> Self {
        Self::new(Self::DEFAULT_DIRECTORY)
    }
}

impl DrmSource for KernelDrm {
    fn outputs(&self) -> Result<Vec<Output>, String> {
        let cards = card_paths(&self.directory).map_err(|err| err.0)?;
        let results = cards
            .into_iter()
            .map(|path| {
                let connectors = drm::read_connectors(&path);
                (path, connectors)
            })
            .collect();
        let (card, connectors) = pick_card(results).map_err(|err| err.0)?;
        Ok(outputs_from_connectors(
            &card.to_string_lossy(),
            &connectors,
        ))
    }
}

/// `card<N>` entries of the directory in numeric order.
pub(super) fn card_paths(directory: &Path) -> Result<Vec<PathBuf>, Refusal> {
    let mut cards: Vec<(u32, PathBuf)> = Vec::new();
    let entries = std::fs::read_dir(directory)
        .map_err(|err| Refusal(format!("cannot list {}: {err}", directory.display())))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| Refusal(format!("cannot list {}: {err}", directory.display())))?;
        let name = entry.file_name();
        let Some(number) = name
            .to_str()
            .and_then(|name| name.strip_prefix("card"))
            .and_then(|digits| digits.parse::<u32>().ok())
        else {
            continue;
        };
        cards.push((number, entry.path()));
    }
    cards.sort();
    Ok(cards.into_iter().map(|(_, path)| path).collect())
}

/// The first card that reports at least one connector. A card that cannot be
/// read is only an error when no other card works, so a render-only node never
/// hides the display card.
pub(super) fn pick_card(
    results: Vec<(PathBuf, io::Result<Vec<RawConnector>>)>,
) -> Result<(PathBuf, Vec<RawConnector>), Refusal> {
    let mut first_error: Option<Refusal> = None;
    for (path, result) in results {
        match result {
            Ok(connectors) if !connectors.is_empty() => return Ok((path, connectors)),
            Ok(_) => {}
            Err(err) => {
                first_error.get_or_insert_with(|| {
                    Refusal(format!(
                        "cannot read the DRM card {}: {err}",
                        path.display()
                    ))
                });
            }
        }
    }
    Err(first_error.unwrap_or_else(|| Refusal("no DRM card with connectors was found".to_string())))
}

/// Connector names follow libdrm: `<type>-<type id>`.
fn connector_type_name(connector_type: u32) -> &'static str {
    match connector_type {
        1 => "VGA",
        2 => "DVI-I",
        3 => "DVI-D",
        4 => "DVI-A",
        5 => "Composite",
        6 => "SVIDEO",
        7 => "LVDS",
        8 => "Component",
        9 => "DIN",
        10 => "DP",
        11 => "HDMI-A",
        12 => "HDMI-B",
        13 => "TV",
        14 => "eDP",
        15 => "Virtual",
        16 => "DSI",
        17 => "DPI",
        18 => "Writeback",
        19 => "SPI",
        20 => "USB",
        _ => "Unknown",
    }
}

fn convert_mode(raw: &RawMode) -> Option<Mode> {
    if raw.hdisplay == 0 || raw.vdisplay == 0 {
        return None;
    }
    let interlaced = raw.flags & DRM_MODE_FLAG_INTERLACE != 0;
    let refresh = refresh_milli_hz(
        raw.clock,
        raw.htotal,
        raw.vtotal,
        raw.vscan,
        interlaced,
        raw.flags & DRM_MODE_FLAG_DBLSCAN != 0,
    )?;
    Some(Mode::new(
        u32::from(raw.hdisplay),
        u32::from(raw.vdisplay),
        refresh,
        interlaced,
    ))
}

/// Converts the connectors of one card, in kernel order. Timings that describe
/// no signal are dropped; of modes with the same canonical id the first in DRM
/// order is kept, and `preferred` is the kept mode with the id of the first
/// mode the kernel flags as preferred.
pub(super) fn outputs_from_connectors(card: &str, connectors: &[RawConnector]) -> Vec<Output> {
    let mut next_index = 0u32;
    connectors
        .iter()
        .map(|connector| {
            let mut modes: Vec<Mode> = Vec::new();
            let mut preferred_id = None;
            for raw in &connector.modes {
                let Some(mode) = convert_mode(raw) else {
                    continue;
                };
                if raw.preferred && preferred_id.is_none() {
                    preferred_id = Some(mode.id);
                }
                if !modes.iter().any(|known| known.id == mode.id) {
                    modes.push(mode);
                }
            }
            let preferred = preferred_id
                .and_then(|id| modes.iter().find(|mode| mode.id == id))
                .cloned();
            let index = connector.connected.then(|| {
                let index = next_index;
                next_index += 1;
                index
            });
            Output {
                name: format!(
                    "{}-{}",
                    connector_type_name(connector.connector_type),
                    connector.connector_type_id
                ),
                card: card.to_string(),
                connected: connector.connected,
                index,
                preferred,
                modes,
            }
        })
        .collect()
}
