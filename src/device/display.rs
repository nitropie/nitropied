//! The confirmed display selection: one row of `display_config`.

use super::Device;
use crate::display::{DisplayStore, StoredDisplay};
use crate::error::Refusal;
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::path::PathBuf;

/// The actor recorded for a display change made by root or an operator.
pub const ACTOR_OPERATOR: &str = "operator";

pub(super) const DISPLAY_CONFIG_SQL: &str =
    "SELECT output, mode, updated_by, updated_at FROM display_config WHERE id = 1";

pub(super) const UPSERT_DISPLAY_CONFIG_SQL: &str =
    "INSERT INTO display_config (id, output, mode, updated_by, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET output = excluded.output, mode = excluded.mode,
                 updated_by = excluded.updated_by, updated_at = excluded.updated_at";

fn from_row(row: &Row<'_>) -> rusqlite::Result<StoredDisplay> {
    Ok(StoredDisplay {
        output: row.get(0)?,
        mode: row.get(1)?,
        updated_by: row.get(2)?,
        updated_at: row.get(3)?,
    })
}

fn read(connection: &Connection) -> Result<Option<StoredDisplay>, Refusal> {
    connection
        .prepare_cached(DISPLAY_CONFIG_SQL)
        .and_then(|mut statement| statement.query_row([], from_row).optional())
        .map_err(|err| Refusal(format!("cannot read the display configuration: {err}")))
}

impl Device {
    /// The last confirmed display selection, if one was ever confirmed.
    pub fn display_config(&self) -> Result<Option<StoredDisplay>, Refusal> {
        read(&self.connection)
    }

    /// Replaces the single display selection row and reads it back.
    pub fn set_display_config(&self, stored: &StoredDisplay) -> Result<(), Refusal> {
        self.connection
            .prepare_cached(UPSERT_DISPLAY_CONFIG_SQL)
            .and_then(|mut statement| {
                statement.execute(params![
                    stored.output,
                    stored.mode,
                    stored.updated_by,
                    stored.updated_at
                ])
            })
            .map_err(|err| Refusal(format!("cannot store the display configuration: {err}")))?;
        match read(&self.connection)? {
            Some(committed) if committed == *stored => Ok(()),
            _ => Err(Refusal(
                "the stored display configuration does not match the request".to_string(),
            )),
        }
    }
}

/// The display service's view of `device.db`: it opens the database per call,
/// so a restarted daemon always starts from the last committed row.
pub struct DeviceDisplayStore {
    path: PathBuf,
}

impl DeviceDisplayStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl DisplayStore for DeviceDisplayStore {
    fn load(&self) -> Result<Option<StoredDisplay>, String> {
        Device::open(&self.path)
            .and_then(|device| device.display_config())
            .map_err(|err| err.0)
    }

    fn save(&self, stored: &StoredDisplay) -> Result<(), String> {
        Device::open(&self.path)
            .and_then(|device| device.set_display_config(stored))
            .map_err(|err| err.0)
    }
}

#[cfg(test)]
mod tests;
