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

/// A clock that moves only when told to.
#[derive(Clone)]
pub(crate) struct ManualClock(std::sync::Arc<std::sync::Mutex<std::time::Instant>>);

impl ManualClock {
    pub(crate) fn new() -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(
            std::time::Instant::now(),
        )))
    }

    pub(crate) fn advance(&self, by: std::time::Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl super::Clock for ManualClock {
    fn now(&self) -> std::time::Instant {
        *self.0.lock().unwrap()
    }
}

/// An in-memory store that counts saves and can be made to fail.
#[derive(Clone, Default)]
pub(crate) struct MemoryStore {
    row: std::sync::Arc<std::sync::Mutex<Option<super::StoredDisplay>>>,
    saves: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl MemoryStore {
    pub(crate) fn with(row: super::StoredDisplay) -> Self {
        let store = Self::default();
        *store.row.lock().unwrap() = Some(row);
        store
    }

    pub(crate) fn saves(&self) -> usize {
        self.saves.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn fail_saves(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl super::DisplayStore for MemoryStore {
    fn load(&self) -> Result<Option<super::StoredDisplay>, String> {
        Ok(self.row.lock().unwrap().clone())
    }

    fn save(&self, stored: &super::StoredDisplay) -> Result<(), String> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("disk full".to_string());
        }
        self.saves.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.row.lock().unwrap() = Some(stored.clone());
        Ok(())
    }
}

/// A service over `outputs` with an empty in-memory store and a manual clock.
pub(crate) fn live(config: super::DisplayConfig, source: FakeDrm) -> super::LiveDisplay {
    super::LiveDisplay::new(
        config,
        Box::new(source),
        Box::new(MemoryStore::default()),
        Box::new(ManualClock::new()),
    )
}
