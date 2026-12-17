use crate::config;
use crate::error::Refusal;
use crate::events::log_event;
use serde_json::json;
use std::path::PathBuf;

pub(super) struct DeliveredCleanup {
    queued: Vec<PathBuf>,
    pending_ids: Vec<i64>,
    marker: bool,
}

pub(super) struct CleanupDelivery {
    pub(super) deferred: Vec<PathBuf>,
    pub(super) delivered: Option<DeliveredCleanup>,
}

impl CleanupDelivery {
    pub(super) fn new() -> Self {
        Self {
            deferred: Vec::new(),
            delivered: None,
        }
    }

    pub(super) fn queue(&mut self, cleanup: &[PathBuf]) -> Result<(), Refusal> {
        for path in cleanup {
            if !self.deferred.contains(path) {
                self.deferred.push(path.clone());
            }
        }
        Ok(())
    }

    pub(super) fn deliver(
        &mut self,
        derived: &config::Derived,
        marker: bool,
    ) -> Result<(Vec<PathBuf>, bool), Refusal> {
        let mut paths = if marker {
            crate::wipe::runner_paths(
                &derived.runtime_root,
                &derived.profiles_root,
                &derived.backup_root,
            )?
        } else {
            Vec::new()
        };
        let device = crate::device::Device::open(&derived.device_db_path())?;
        let pending = device.pending_profile_cleanups()?;
        let pending_ids: Vec<i64> = pending.iter().map(|cleanup| cleanup.id).collect();
        for cleanup in &pending {
            if !crate::domain::is_uuid4(&cleanup.profile_id) {
                continue;
            }
            let path = derived.profiles_root.join(&cleanup.profile_id);
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        for path in &self.deferred {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        let cleanup_required = marker || !pending_ids.is_empty() || !paths.is_empty();
        self.delivered = if cleanup_required {
            Some(DeliveredCleanup {
                queued: self.deferred.clone(),
                pending_ids,
                marker,
            })
        } else {
            None
        };
        Ok((paths, cleanup_required))
    }

    pub(super) fn pending_wipe_set(derived: &config::Derived) -> Result<bool, Refusal> {
        let device = crate::device::Device::open(&derived.device_db_path())?;
        Ok(device.pending_wipe()?.is_some())
    }

    pub(super) fn acknowledge(&mut self, derived: &config::Derived) -> Result<(), Refusal> {
        let Some(delivered) = self.delivered.take() else {
            return Ok(());
        };
        if !delivered.pending_ids.is_empty() || delivered.marker {
            let device = crate::device::Device::open(&derived.device_db_path())?;
            if !delivered.pending_ids.is_empty() {
                device.acknowledge_profile_cleanups(&delivered.pending_ids)?;
            }
            if delivered.marker && device.pending_wipe()?.is_some() {
                device.clear_pending_wipe()?;
                log_event("pending-wipe-cleared", json!({"when": "runner"}));
            }
        }
        self.deferred
            .retain(|path| !delivered.queued.contains(path));
        Ok(())
    }

    pub(super) fn clear_in_flight(&mut self) {
        self.delivered = None;
    }
}
