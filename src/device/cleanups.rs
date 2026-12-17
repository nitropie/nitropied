//! Durable profile cleanup intents queued in the device database.

use super::Device;
use crate::error::Refusal;
use rusqlite::{params, Connection, Row};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCleanup {
    pub id: i64,
    pub profile_id: String,
}

impl PendingCleanup {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            profile_id: row.get(1)?,
        })
    }
}

pub(super) const INSERT_PENDING_CLEANUP_SQL: &str =
    "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, ?2)";

pub(super) const PENDING_CLEANUPS_SQL: &str = "SELECT p.id, p.profile_id
             FROM pending_profile_cleanups p
             WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = p.profile_id)
             ORDER BY p.id";

pub(super) const DELETE_PENDING_CLEANUP_BY_ID_SQL: &str =
    "DELETE FROM pending_profile_cleanups WHERE id = ?1";

pub(super) const DELETE_PENDING_CLEANUPS_FOR_PROFILE_SQL: &str =
    "DELETE FROM pending_profile_cleanups WHERE profile_id = ?1";

pub(super) fn insert_pending_cleanup(
    connection: &Connection,
    profile_id: &str,
    now: &str,
) -> Result<(), Refusal> {
    connection
        .execute(INSERT_PENDING_CLEANUP_SQL, params![profile_id, now])
        .map_err(|err| Refusal(format!("cannot record the profile cleanup: {err}")))?;
    Ok(())
}

pub(super) fn delete_pending_cleanups_for_profile(
    connection: &Connection,
    profile_id: &str,
) -> Result<(), Refusal> {
    connection
        .execute(DELETE_PENDING_CLEANUPS_FOR_PROFILE_SQL, params![profile_id])
        .map_err(|err| Refusal(format!("cannot clear the stale profile cleanup: {err}")))?;
    Ok(())
}

fn read_pending_cleanups(connection: &Connection) -> Result<Vec<PendingCleanup>, Refusal> {
    let mut statement = connection
        .prepare_cached(PENDING_CLEANUPS_SQL)
        .map_err(|err| Refusal(format!("cannot read pending profile cleanups: {err}")))?;
    let rows = statement
        .query_map([], PendingCleanup::from_row)
        .map_err(|err| Refusal(format!("cannot read pending profile cleanups: {err}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| Refusal(format!("cannot read pending profile cleanups: {err}")))
}

impl Device {
    /// Profile cleanups whose profile is no longer in the users table, in
    /// insertion order.
    pub fn pending_profile_cleanups(&self) -> Result<Vec<PendingCleanup>, Refusal> {
        read_pending_cleanups(&self.connection)
    }

    /// Deletes exactly the acknowledged cleanup rows, leaving later rows.
    pub fn acknowledge_profile_cleanups(&self, ids: &[i64]) -> Result<(), Refusal> {
        let mut statement = self
            .connection
            .prepare_cached(DELETE_PENDING_CLEANUP_BY_ID_SQL)
            .map_err(|err| Refusal(format!("cannot acknowledge profile cleanups: {err}")))?;
        for id in ids {
            statement.execute(params![id]).map_err(|err| {
                Refusal(format!("cannot acknowledge profile cleanup {id}: {err}"))
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
