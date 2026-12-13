//! Versioned, backed-up schema upgrades for a SQLite database.
//!
//! A database declares a `Plan`: the oldest version it still upgrades from and
//! one `Step` per version, each a SQL batch, an optional Rust hook and a
//! foreign-key policy. `Plan::upgrade` opens the file, refuses a version it
//! cannot upgrade, then runs the steps one at a time. The caller supplies the
//! backup, which runs before each step and outside its transaction; the engine
//! reads `user_version` back after each step.
//!
//! Each step runs in one transaction through rusqlite_migration. That library
//! begins a deferred transaction where a hand-written step would begin an
//! immediate one; upgrades run only while the caller holds the session lock,
//! which excludes every other writer, so no concurrent writer exists. The
//! library indexes its list by the version a step starts from, so the engine
//! pads the list with no-op entries below `oldest`; versions below `oldest`
//! are refused before the list is used.

use crate::error::Refusal;
use rusqlite::{Connection, OpenFlags, Transaction};
use rusqlite_migration::{HookError, Migrations, M};
use std::path::Path;
use std::time::Duration;

/// A step's data transformation that SQL alone cannot express. It runs inside
/// the step's transaction after the step's SQL; a refusal rolls the step back
/// and is returned with its own text.
pub(crate) type Hook = fn(&Transaction) -> Result<(), Refusal>;

/// Copies the database before the step that starts from the given version.
pub(crate) type Backup<'a> = dyn Fn(&Path, &Connection, i64) -> Result<(), Refusal> + 'a;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForeignKeys {
    Enforced,
    /// The step rebuilds tables and needs enforcement off. `PRAGMA
    /// foreign_keys` is a no-op inside a transaction, so the engine switches
    /// it off before the step's transaction, switches it on again afterwards
    /// and reads the setting back.
    Suspended,
}

pub(crate) struct Step {
    pub(crate) sql: &'static str,
    pub(crate) hook: Option<Hook>,
    pub(crate) foreign_keys: ForeignKeys,
}

/// The upgrade path of one database: `steps[i]` takes version `oldest + i` to
/// `oldest + i + 1`, so the current version is `oldest + steps.len()`.
pub(crate) struct Plan {
    /// Names the database in refusal texts, for example "device".
    pub(crate) subject: &'static str,
    pub(crate) oldest: i64,
    pub(crate) steps: &'static [Step],
}

impl Plan {
    pub(crate) const fn current(&self) -> i64 {
        self.oldest + self.steps.len() as i64
    }

    /// Upgrades the database at `path` to the current version. A missing file
    /// and a current database are left alone. A version outside
    /// `oldest..=current` is refused before any backup is taken.
    pub(crate) fn upgrade(&self, path: &Path, backup: &Backup) -> Result<(), Refusal> {
        if !path.exists() {
            return Ok(());
        }
        let mut connection =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|err| Refusal(format!("cannot open {}: {err}", path.display())))?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(|err| Refusal(format!("cannot configure {}: {err}", path.display())))?;

        let subject = self.subject;
        let current = self.current();
        let mut version = user_version(
            &connection,
            &format!("cannot read the {subject} schema version"),
        )?;
        if version == current {
            return Ok(());
        }
        if !(self.oldest..=current).contains(&version) {
            return Err(Refusal(format!(
                "unsupported {subject} database version {version}; cannot migrate to {current}"
            )));
        }

        let migrations = self.migrations();
        while version < current {
            let step = &self.steps[(version - self.oldest) as usize];
            backup(path, &connection, version)?;
            run_step(&migrations, &mut connection, version + 1, step.foreign_keys)?;
            let reached = user_version(&connection, "cannot read the migrated schema version")?;
            if reached != version + 1 {
                return Err(Refusal(format!(
                    "the schema migration left an unsupported {subject} database version {reached}"
                )));
            }
            version = reached;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn to_latest(&self, connection: &mut Connection) -> Result<(), Refusal> {
        self.migrations()
            .to_latest(connection)
            .map_err(|err| step_error(&format!("v{} schema", self.current()), err))
    }

    fn migrations(&self) -> Migrations<'static> {
        let mut list: Vec<M<'static>> = (0..self.oldest).map(|_| M::up("")).collect();
        for step in self.steps {
            list.push(match step.hook {
                Some(hook) => M::up_with_hook(step.sql, move |transaction| {
                    hook(transaction).map_err(|refusal| HookError::Hook(refusal.0))
                }),
                None => M::up(step.sql),
            });
        }
        Migrations::new(list)
    }
}

fn user_version(connection: &Connection, failure: &str) -> Result<i64, Refusal> {
    connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|err| Refusal(format!("{failure}: {err}")))
}

fn run_step(
    migrations: &Migrations,
    connection: &mut Connection,
    to: i64,
    foreign_keys: ForeignKeys,
) -> Result<(), Refusal> {
    let label = format!("v{to} schema");
    let target = usize::try_from(to).map_err(|_| Refusal(format!("invalid version {to}")))?;
    if foreign_keys == ForeignKeys::Enforced {
        return migrations
            .to_version(connection, target)
            .map_err(|err| step_error(&label, err));
    }
    connection
        .pragma_update(None, "foreign_keys", "OFF")
        .map_err(|err| {
            Refusal(format!(
                "cannot disable foreign keys for the rebuild: {err}"
            ))
        })?;
    let result = migrations.to_version(connection, target);
    let restore = connection.pragma_update(None, "foreign_keys", "ON");
    match result {
        Ok(()) => {
            restore.map_err(|err| {
                Refusal(format!(
                    "cannot restore foreign key enforcement after the migration: {err}"
                ))
            })?;
            let enabled: i64 = connection
                .pragma_query_value(None, "foreign_keys", |row| row.get(0))
                .map_err(|err| Refusal(format!("cannot read the migrated foreign_keys: {err}")))?;
            if enabled != 1 {
                return Err(Refusal(
                    "foreign key enforcement was not restored after the migration".to_string(),
                ));
            }
            Ok(())
        }
        Err(err) => {
            let _ = restore;
            Err(step_error(&label, err))
        }
    }
}

fn step_error(step: &str, err: rusqlite_migration::Error) -> Refusal {
    match err {
        rusqlite_migration::Error::Hook(message) => Refusal(message),
        err => Refusal(format!("cannot run the {step} migration: {err}")),
    }
}

#[cfg(test)]
mod tests;
