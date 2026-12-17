use super::read_string;
use super::schema::{create_at, JOURNAL_DELETE_SQL, PENDING_WIPE_KEY, WAL_CHECKPOINT_SQL};
use super::Device;
use crate::domain::SettingValue;
use crate::error::Refusal;
use crate::layout::FILE_NAME;
use crate::protocol;
use crate::sys;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The acknowledgement printed by `reset-password`, read back from the
/// committed database rather than from the request.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetAck {
    pub profile_id: String,
    pub display_name: String,
    pub role: String,
    pub require_for_login: bool,
    pub require_for_kiosk: bool,
    pub must_set_password: bool,
    pub passcode_hash: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResetStep {
    BeforeBuild,
    AfterBuild,
    AfterCheckpoint,
    AfterUnlink,
    AfterRename,
}

pub(super) fn cleanup(temp: &Path) {
    let _ = std::fs::remove_file(temp);
    let _ = std::fs::remove_file(format!("{}-wal", temp.display()));
    let _ = std::fs::remove_file(format!("{}-shm", temp.display()));
}

pub fn cleanup_stale_reset_files(session_root: &Path) -> Result<usize, Refusal> {
    let entries = match std::fs::read_dir(session_root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(Refusal(format!(
                "cannot list {}: {err}",
                session_root.display()
            )))
        }
    };
    let mut removed = 0;
    for entry in entries {
        let entry = entry
            .map_err(|err| Refusal(format!("cannot list {}: {err}", session_root.display())))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with(".device.db.")
            && (name.ends_with(".reset")
                || name.ends_with(".reset-wal")
                || name.ends_with(".reset-shm"))
        {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(Refusal(format!(
                        "cannot remove {}: {err}",
                        entry.path().display()
                    )))
                }
            }
        }
    }
    Ok(removed)
}

pub(super) const DEVICE_STATE_VALUE_SQL: &str =
    "SELECT value_text FROM device_state WHERE key = ?1";
pub(super) const DELETE_DEVICE_STATE_SQL: &str = "DELETE FROM device_state WHERE key = ?1";
pub(super) const LOCKING_MODE_EXCLUSIVE_SQL: &str = "PRAGMA locking_mode = EXCLUSIVE";

#[cfg(test)]
const RESET_BUSY_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const RESET_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

fn read_checkpoint_result(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, i64, i64)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
}

impl Device {
    /// Replaces the device database with a fresh factory database carrying the
    /// pending-wipe marker in the same atomic rename.
    pub fn reset_to_factory(
        path: &Path,
        seed_defaults: &[SettingValue],
        now: &str,
        pending_wipe: Option<&str>,
    ) -> Result<(), Refusal> {
        Self::reset_to_factory_with(path, seed_defaults, now, pending_wipe, |_| Ok(()))
    }

    fn reset_to_factory_with(
        path: &Path,
        seed_defaults: &[SettingValue],
        now: &str,
        pending_wipe: Option<&str>,
        mut fault: impl FnMut(ResetStep) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let parent = path
            .parent()
            .ok_or_else(|| Refusal(format!("{} has no parent directory", path.display())))?;
        let temp = parent.join(format!(".{FILE_NAME}.{}.reset", protocol::random_hex(8)?));
        let result = (|| {
            cleanup_stale_reset_files(parent)?;
            fault(ResetStep::BeforeBuild)?;
            create_at(&temp, seed_defaults, &[], now, pending_wipe)?;
            std::fs::File::open(&temp)
                .and_then(|file| file.sync_all())
                .map_err(|err| Refusal(format!("cannot fsync {}: {err}", temp.display())))?;
            fault(ResetStep::AfterBuild)?;

            let old = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|err| Refusal(format!("cannot open {}: {err}", path.display())))?;
            old.busy_timeout(RESET_BUSY_TIMEOUT)
                .map_err(|err| Refusal(format!("cannot configure {}: {err}", path.display())))?;
            let locking: String = old
                .query_row(LOCKING_MODE_EXCLUSIVE_SQL, [], read_string)
                .map_err(|err| {
                    Refusal(format!("cannot lock {} exclusively: {err}", path.display()))
                })?;
            if !locking.eq_ignore_ascii_case("exclusive") {
                return Err(Refusal(format!(
                    "{} did not enter exclusive locking mode (got {locking:?})",
                    path.display()
                )));
            }
            let (busy, log, checkpointed): (i64, i64, i64) = old
                .query_row(WAL_CHECKPOINT_SQL, [], read_checkpoint_result)
                .map_err(|err| Refusal(format!("cannot checkpoint {}: {err}", path.display())))?;
            if busy != 0 || !(log == -1 || checkpointed == log) {
                return Err(Refusal(format!(
                    "cannot checkpoint {} completely: busy={busy}, log={log}, checkpointed={checkpointed}",
                    path.display()
                )));
            }
            let mode: String =
                old.query_row(JOURNAL_DELETE_SQL, [], read_string)
                    .map_err(|err| {
                        Refusal(format!(
                            "cannot close the journal on {}: {err}",
                            path.display()
                        ))
                    })?;
            if !mode.eq_ignore_ascii_case("delete") {
                return Err(Refusal(format!(
                    "{} journal did not close (got {mode:?})",
                    path.display()
                )));
            }
            drop(old);
            fault(ResetStep::AfterCheckpoint)?;

            for suffix in ["-wal", "-shm"] {
                let file = PathBuf::from(format!("{}{suffix}", path.display()));
                match std::fs::remove_file(&file) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(Refusal(format!("cannot remove {}: {err}", file.display())))
                    }
                }
            }
            sys::fsync_dir(parent)
                .map_err(|err| Refusal(format!("cannot fsync {}: {err}", parent.display())))?;
            fault(ResetStep::AfterUnlink)?;

            std::fs::rename(&temp, path)
                .map_err(|err| Refusal(format!("cannot publish {}: {err}", path.display())))?;
            fault(ResetStep::AfterRename)?;
            sys::fsync_dir(parent)
                .map_err(|err| Refusal(format!("cannot fsync {}: {err}", parent.display())))
        })();
        if result.is_err() {
            cleanup(&temp);
        }
        result
    }

    pub fn pending_wipe(&self) -> Result<Option<String>, Refusal> {
        self.connection
            .query_row(
                DEVICE_STATE_VALUE_SQL,
                params![PENDING_WIPE_KEY],
                read_string,
            )
            .optional()
            .map_err(|err| Refusal(format!("cannot read the pending wipe marker: {err}")))
    }

    pub fn clear_pending_wipe(&self) -> Result<(), Refusal> {
        self.connection
            .execute(DELETE_DEVICE_STATE_SQL, params![PENDING_WIPE_KEY])
            .map_err(|err| Refusal(format!("cannot clear the pending wipe marker: {err}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
