//! The device database: `R/device.db`, the authoritative profile and settings
//! store owned by `nitropied`.
//!
//! The file lives under the session root, next to no profile home, and is
//! created with mode 0600. SQLite runs in WAL mode with `foreign_keys = ON` and
//! `user_version = 6`. Every invariant the epic states lives in the schema, so
//! the database refuses invalid states even when a caller forgets a check; the
//! functions here never weaken that with application-side shortcuts.
//!
//! Nothing here is a cache. A caller that reports success must have read the
//! committed row back; `reset_password` does exactly that inside its
//! transaction and rolls back when the committed state is not the requested
//! state.

use crate::domain::{SettingValue, SCOPES};
use crate::error::Refusal;
use crate::layout::{FILE_NAME, LEGACY_CATALOG};
use crate::protocol;
use crate::sys;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn read_i64(row: &Row<'_>) -> rusqlite::Result<i64> {
    row.get(0)
}

fn read_string(row: &Row<'_>) -> rusqlite::Result<String> {
    row.get(0)
}

fn read_string_pair(row: &Row<'_>) -> rusqlite::Result<(String, String)> {
    Ok((row.get(0)?, row.get(1)?))
}

fn read_i64_opt_string_pair(row: &Row<'_>) -> rusqlite::Result<(i64, Option<String>)> {
    Ok((row.get(0)?, row.get(1)?))
}

fn read_setting_quad(row: &Row<'_>) -> rusqlite::Result<(String, String, String, bool)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get::<_, i64>(3)? != 0,
    ))
}

fn read_id_snapshot_pair(row: &Row<'_>) -> rusqlite::Result<(i64, String)> {
    Ok((row.get(0)?, row.get(1)?))
}

fn ignore_row(_: &Row<'_>) -> rusqlite::Result<()> {
    Ok(())
}

mod cleanups;
mod display;
mod reset;
mod schema;
mod settings;
mod users;

use reset::cleanup;
use schema::{backup_exists, configure, create_at};

pub use cleanups::PendingCleanup;
pub use display::{DeviceDisplayStore, ACTOR_OPERATOR};
pub use schema::{migrate, PENDING_WIPE_KEY, SCHEMA_VERSION};
pub use settings::{DeviceSettingsUpdate, RevisionRow, SettingRow};
pub use users::{NewUser, PasscodeUpdate, UserRow};

pub const FILE_MODE: u32 = 0o600;

pub fn initialize_only(
    session_root: &Path,
    seed_defaults: &[SettingValue],
    now: &str,
) -> Result<bool, Refusal> {
    let database = Device::path_for(session_root);
    if database.exists() {
        return Ok(false);
    }
    let lost = session_root.join("device.db-wal").exists()
        || session_root.join("device.db-shm").exists()
        || session_root.join(crate::layout::STATE_FILE).exists()
        || session_root.join(crate::layout::LAST_FILE).exists()
        || backup_exists(&database);
    if lost {
        return Err(Refusal(
            "the device database is missing on an initialised device".to_string(),
        ));
    }
    if session_root.join(LEGACY_CATALOG).exists() {
        return Err(Refusal(
            "the device predates the device database; boot the last single-process release to import it"
                .to_string(),
        ));
    }
    Device::create(&database, seed_defaults, &[], now)?;
    Ok(true)
}

pub struct Device {
    connection: Connection,
    path: PathBuf,
}

pub(super) const TABLE_EXISTS_SQL: &str =
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1";
pub(super) const SCOPE_HEAD_COUNT_SQL: &str = "SELECT COUNT(*) FROM scope_heads WHERE scope = ?1";

impl Device {
    pub fn path_for(session_root: &Path) -> PathBuf {
        session_root.join(FILE_NAME)
    }

    /// Opens an existing device database and enforces the runtime invariants
    /// (WAL, foreign keys, schema version, file mode). It never creates.
    pub fn open(path: &Path) -> Result<Self, Refusal> {
        if !path.exists() {
            return Err(Refusal(format!(
                "the device database is missing: {}",
                path.display()
            )));
        }
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|err| Refusal(format!("cannot open {}: {err}", path.display())))?;
        configure(&connection, path)?;
        let device = Self {
            connection,
            path: path.to_path_buf(),
        };
        device.verify_schema()?;
        device.enforce_mode()?;
        Ok(device)
    }

    fn verify_schema(&self) -> Result<(), Refusal> {
        let version: i64 = self
            .connection
            .pragma_query_value(None, "user_version", read_i64)
            .map_err(|err| Refusal(format!("cannot read the device schema version: {err}")))?;
        if version != SCHEMA_VERSION {
            return Err(Refusal(format!(
                "unsupported device database version {version}; expected {SCHEMA_VERSION}"
            )));
        }
        for table in [
            "users",
            "global_settings",
            "revisions",
            "scope_heads",
            "device_state",
            "pending_profile_cleanups",
            "display_config",
        ] {
            let found: Option<String> = self
                .connection
                .query_row(TABLE_EXISTS_SQL, params![table], read_string)
                .optional()
                .map_err(|err| Refusal(format!("cannot inspect the device schema: {err}")))?;
            if found.is_none() {
                return Err(Refusal(format!(
                    "the device database is missing the {table} table"
                )));
            }
        }
        for scope in SCOPES {
            let heads: i64 = self
                .connection
                .query_row(SCOPE_HEAD_COUNT_SQL, params![scope], read_i64)
                .map_err(|err| Refusal(format!("cannot inspect scope heads: {err}")))?;
            if heads != 1 {
                return Err(Refusal(format!(
                    "scope {scope:?} must have exactly one head revision"
                )));
            }
        }
        Ok(())
    }

    fn enforce_mode(&self) -> Result<(), Refusal> {
        let mode = std::fs::metadata(&self.path)
            .map_err(|err| Refusal(format!("cannot stat {}: {err}", self.path.display())))?
            .permissions()
            .mode()
            & 0o777;
        if mode != FILE_MODE {
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(FILE_MODE))
                .map_err(|err| {
                    Refusal(format!(
                        "cannot restrict {} to {:o}: {err}",
                        self.path.display(),
                        FILE_MODE
                    ))
                })?;
            let mode = std::fs::metadata(&self.path)
                .map_err(|err| Refusal(format!("cannot stat {}: {err}", self.path.display())))?
                .permissions()
                .mode()
                & 0o777;
            if mode != FILE_MODE {
                return Err(Refusal(format!(
                    "{} must be mode {:o}, got {:o}",
                    self.path.display(),
                    FILE_MODE,
                    mode
                )));
            }
        }
        Ok(())
    }

    /// Creates a new device database atomically: the whole schema, the factory
    /// settings, the initial revision per scope and `users` commit together, and
    /// only then does the file appear at `path`. A refused creation leaves no
    /// database and no journal behind.
    pub fn create(
        path: &Path,
        seed_defaults: &[SettingValue],
        users: &[NewUser],
        now: &str,
    ) -> Result<(), Refusal> {
        Self::create_with_marker(path, seed_defaults, users, now, None)
    }

    fn create_with_marker(
        path: &Path,
        seed_defaults: &[SettingValue],
        users: &[NewUser],
        now: &str,
        pending_wipe: Option<&str>,
    ) -> Result<(), Refusal> {
        if path.exists() {
            return Err(Refusal(format!(
                "the device database already exists: {}",
                path.display()
            )));
        }
        let parent = path
            .parent()
            .ok_or_else(|| Refusal(format!("{} has no parent directory", path.display())))?;
        if !parent.is_dir() {
            return Err(Refusal(format!(
                "the session root is missing: {}",
                parent.display()
            )));
        }
        let temp = parent.join(format!(".{FILE_NAME}.{}.tmp", protocol::random_hex(8)?));
        let outcome = create_at(&temp, seed_defaults, users, now, pending_wipe);
        let result = match outcome {
            Ok(()) => {
                if let Err(err) = sys::lchown(&temp, sys::geteuid(), sys::getegid()) {
                    let _ = std::fs::remove_file(&temp);
                    return Err(Refusal(format!(
                        "cannot set the ownership of {}: {err}",
                        temp.display()
                    )));
                }
                // The committed file is complete. `hard_link` publishes it
                // without ever replacing an existing database: a concurrent
                // winner makes this fail with EEXIST instead of clobbering
                // committed state.
                match std::fs::hard_link(&temp, path) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&temp);
                        std::fs::set_permissions(path, std::fs::Permissions::from_mode(FILE_MODE))
                            .map_err(|err| {
                                Refusal(format!("cannot set the mode of {}: {err}", path.display()))
                            })?;
                        sys::fsync_dir(parent).map_err(|err| {
                            Refusal(format!("cannot fsync {}: {err}", parent.display()))
                        })
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        Err(Refusal(format!(
                            "the device database appeared concurrently: {}",
                            path.display()
                        )))
                    }
                    Err(err) => Err(Refusal(format!("cannot publish {}: {err}", path.display()))),
                }
            }
            Err(err) => Err(err),
        };
        if result.is_err() {
            cleanup(&temp);
        }
        result
    }
}

#[cfg(test)]
mod sql_inventory;
#[cfg(test)]
pub(super) mod tests;
