use super::settings::{default_global_privileged, insert_settings, seed_revisions};
use super::users::NewUser;
use super::users::{insert_user, USER_COUNT_SQL};
use super::FILE_MODE;
use super::{ignore_row, read_i64, read_id_snapshot_pair, read_string};
use crate::domain::{SettingValue, SCOPES, SCOPE_DEFAULTS, SCOPE_GLOBAL_PRIVILEGED};
use crate::error::Refusal;
use crate::layout::backup_file_name;
use crate::protocol;
use crate::schema_upgrade::{ForeignKeys, Plan, Step};
use crate::sys;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::collections::BTreeMap;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

/// The current schema version: the oldest upgradable version plus one per step.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.current();

pub fn backup_exists(path: &Path) -> bool {
    (1..SCHEMA_VERSION).any(|version| path.with_file_name(backup_file_name(version)).exists())
}

pub const PENDING_WIPE_KEY: &str = "pending_wipe";

const SCHEMA_SQL: &str = r#"
CREATE TABLE users (
    id                TEXT PRIMARY KEY,
    display_name      TEXT NOT NULL,
    avatar_id         TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    passcode_hash     TEXT,
    require_for_login INTEGER NOT NULL DEFAULT 0 CHECK (require_for_login IN (0, 1)),
    require_for_kiosk INTEGER NOT NULL DEFAULT 0 CHECK (require_for_kiosk IN (0, 1)),
    must_set_password INTEGER NOT NULL DEFAULT 0 CHECK (must_set_password IN (0, 1)),
    created_at        TEXT NOT NULL,
    last_used_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_used_seq >= 0),
    last_used_at      TEXT,
    CHECK (role != 'admin' OR require_for_login = 1),
    CHECK (role != 'admin' OR must_set_password = 1 OR passcode_hash IS NOT NULL),
    CHECK (require_for_login = 0 OR must_set_password = 1 OR passcode_hash IS NOT NULL),
    CHECK (require_for_kiosk = 0 OR passcode_hash IS NOT NULL)
);

CREATE TABLE global_settings (
    scope      TEXT NOT NULL CHECK (scope IN ('global_unprivileged', 'global_privileged', 'defaults')),
    key        TEXT NOT NULL,
    value_type TEXT NOT NULL CHECK (value_type IN ('bool', 'int', 'float', 'string')),
    value_text TEXT NOT NULL,
    enforced   INTEGER NOT NULL DEFAULT 0 CHECK (enforced IN (0, 1)),
    CHECK (enforced = 0 OR scope = 'defaults'),
    PRIMARY KEY (scope, key)
);

CREATE TABLE revisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL CHECK (scope IN ('global_unprivileged', 'global_privileged', 'defaults')),
    parent_id   INTEGER REFERENCES revisions(id),
    actor_id    TEXT,
    summary     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    snapshot    TEXT NOT NULL
);

CREATE TABLE scope_heads (
    scope       TEXT PRIMARY KEY CHECK (scope IN ('global_unprivileged', 'global_privileged', 'defaults')),
    revision_id INTEGER NOT NULL REFERENCES revisions(id)
);

CREATE TABLE device_state (
    key        TEXT PRIMARY KEY,
    value_text TEXT NOT NULL
);

CREATE TABLE pending_profile_cleanups (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE display_config (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    output     TEXT NOT NULL,
    mode       TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

/// Upgrades a device database to the current schema one step at a time, after
/// making and verifying a copy of the file before each step. The caller holds
/// the session lock; this never runs from the CLI or from ES-DE. The engine
/// is `schema_upgrade`; the steps are `MIGRATIONS`.
pub fn migrate(path: &Path) -> Result<(), Refusal> {
    MIGRATIONS.upgrade(path, &backup_version)
}

/// The SQL each migration step runs before its hook. The v2 step rewrites the
/// two removed keys in the live table; the v3 step adds the users ordering
/// columns and its hook rebuilds the three tables; the v4 step creates
/// device_state; the v5 step creates pending_profile_cleanups.
/// The version-1 to version-2 step: rewrite the two removed keys in the live
/// table and in every stored revision snapshot (the latter in the hook). The
/// old key wins when both exist. Without the snapshot rewrite a rollback to a
/// pre-migration revision would restore a key the scope validator no longer
/// accepts.
const V1_TO_V2_SQL: &str = "DELETE FROM global_settings
             WHERE scope = 'global_privileged' AND key = 'EnableGuestProfile'
               AND EXISTS (SELECT 1 FROM global_settings WHERE scope = 'global_privileged' AND key = 'AllowGuestProfile');
             UPDATE global_settings SET key = 'EnableGuestProfile'
                 WHERE scope = 'global_privileged' AND key = 'AllowGuestProfile';
             DELETE FROM global_settings WHERE key = 'ShowChooserPowerMenu';";

/// The version-2 to version-3 step: the users ordering columns, then the v3
/// table rebuild in the hook. The sequence row must be read before the
/// rebuild drops the AUTOINCREMENT table, which is why the rebuild runs in
/// the hook instead of the step SQL. The rebuild runs with foreign keys
/// disabled only around it; the step is `ForeignKeys::Suspended`, so the
/// engine toggles the pragma outside the migration transaction and reads it
/// back.
const V2_USERS_ORDERING_SQL: &str =
    "ALTER TABLE users ADD COLUMN last_used_seq INTEGER NOT NULL DEFAULT 0
                     CHECK (last_used_seq >= 0);
                 ALTER TABLE users ADD COLUMN last_used_at TEXT;";

const V3_REBUILD_SQL: &str = r#"
                CREATE TABLE global_settings_v3 (
                    scope      TEXT NOT NULL CHECK (scope IN ('global_unprivileged', 'global_privileged', 'defaults')),
                    key        TEXT NOT NULL,
                    value_type TEXT NOT NULL CHECK (value_type IN ('bool', 'int', 'float', 'string')),
                    value_text TEXT NOT NULL,
                    enforced   INTEGER NOT NULL DEFAULT 0 CHECK (enforced IN (0, 1)),
                    CHECK (enforced = 0 OR scope = 'defaults'),
                    PRIMARY KEY (scope, key)
                );
                INSERT INTO global_settings_v3 (scope, key, value_type, value_text, enforced)
                    SELECT CASE scope WHEN 'seed_defaults' THEN 'defaults' ELSE scope END,
                           key, value_type, value_text, 0
                    FROM global_settings;
                DROP TABLE global_settings;
                ALTER TABLE global_settings_v3 RENAME TO global_settings;

                CREATE TABLE revisions_v3 (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    scope       TEXT NOT NULL CHECK (scope IN ('global_unprivileged', 'global_privileged', 'defaults')),
                    parent_id   INTEGER REFERENCES revisions(id),
                    actor_id    TEXT,
                    summary     TEXT NOT NULL,
                    created_at  TEXT NOT NULL,
                    snapshot    TEXT NOT NULL
                );
                INSERT INTO revisions_v3 (id, scope, parent_id, actor_id, summary, created_at, snapshot)
                    SELECT id, CASE scope WHEN 'seed_defaults' THEN 'defaults' ELSE scope END,
                           parent_id, actor_id, summary, created_at, snapshot
                    FROM revisions;
                DROP TABLE revisions;
                ALTER TABLE revisions_v3 RENAME TO revisions;

                CREATE TABLE scope_heads_v3 (
                    scope       TEXT PRIMARY KEY CHECK (scope IN ('global_unprivileged', 'global_privileged', 'defaults')),
                    revision_id INTEGER NOT NULL REFERENCES revisions(id)
                );
                INSERT INTO scope_heads_v3 (scope, revision_id)
                    SELECT CASE scope WHEN 'seed_defaults' THEN 'defaults' ELSE scope END,
                           revision_id
                    FROM scope_heads;
                DROP TABLE scope_heads;
                ALTER TABLE scope_heads_v3 RENAME TO scope_heads;
                "#;

const V4_DEVICE_STATE_SQL: &str = "CREATE TABLE device_state (
                 key        TEXT PRIMARY KEY,
                 value_text TEXT NOT NULL
             );";

const V5_PENDING_PROFILE_CLEANUPS_SQL: &str = "CREATE TABLE pending_profile_cleanups (
                 id         INTEGER PRIMARY KEY AUTOINCREMENT,
                 profile_id TEXT NOT NULL,
                 created_at TEXT NOT NULL
             );";

const V6_DISPLAY_CONFIG_SQL: &str = "CREATE TABLE display_config (
                 id         INTEGER PRIMARY KEY CHECK (id = 1),
                 output     TEXT NOT NULL,
                 mode       TEXT NOT NULL,
                 updated_by TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );";

/// The device database's upgrade path. Device databases were always created at
/// version 1 or later, so version 1 is the oldest step source; fresh databases
/// are created at the current version from `SCHEMA_SQL` without these steps.
const MIGRATIONS: Plan = Plan {
    subject: "device",
    oldest: 1,
    steps: &[
        Step {
            sql: V1_TO_V2_SQL,
            hook: Some(rewrite_revision_snapshots),
            foreign_keys: ForeignKeys::Enforced,
        },
        Step {
            sql: V2_USERS_ORDERING_SQL,
            hook: Some(rebuild_v3_tables),
            foreign_keys: ForeignKeys::Suspended,
        },
        Step {
            sql: V4_DEVICE_STATE_SQL,
            hook: None,
            foreign_keys: ForeignKeys::Enforced,
        },
        Step {
            sql: V5_PENDING_PROFILE_CLEANUPS_SQL,
            hook: None,
            foreign_keys: ForeignKeys::Enforced,
        },
        Step {
            sql: V6_DISPLAY_CONFIG_SQL,
            hook: None,
            foreign_keys: ForeignKeys::Enforced,
        },
    ],
};

const REVISION_SNAPSHOT_PAIRS_SQL: &str = "SELECT id, snapshot FROM revisions ORDER BY id";

const REWRITE_SNAPSHOT_SQL: &str = "UPDATE revisions SET snapshot = ?1 WHERE id = ?2";

fn rewrite_revision_snapshots(transaction: &Transaction) -> Result<(), Refusal> {
    let snapshots: Vec<(i64, String)> = {
        let mut statement = transaction
            .prepare(REVISION_SNAPSHOT_PAIRS_SQL)
            .map_err(|err| Refusal(format!("cannot read the device revisions: {err}")))?;
        let rows = statement
            .query_map([], read_id_snapshot_pair)
            .map_err(|err| Refusal(format!("cannot read the device revisions: {err}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| Refusal(format!("cannot read the device revisions: {err}")))?
    };
    for (id, snapshot) in snapshots {
        let rewritten = rewrite_snapshot(&snapshot)?;
        if rewritten != snapshot {
            transaction
                .execute(REWRITE_SNAPSHOT_SQL, params![rewritten, id])
                .map_err(|err| Refusal(format!("cannot rewrite revision {id}: {err}")))?;
        }
    }
    Ok(())
}

const REVISIONS_SEQ_SQL: &str = "SELECT seq FROM sqlite_sequence WHERE name = 'revisions'";

const MAX_REVISION_ID_SQL: &str = "SELECT COALESCE(MAX(id), 0) FROM revisions";

const CLEAR_REVISIONS_SEQ_SQL: &str = "DELETE FROM sqlite_sequence WHERE name = 'revisions'";

const RESTORE_REVISIONS_SEQ_SQL: &str =
    "INSERT INTO sqlite_sequence (name, seq) VALUES ('revisions', ?1)";

const FOREIGN_KEY_CHECK_COUNT_SQL: &str = "SELECT COUNT(*) FROM pragma_foreign_key_check";

fn rebuild_v3_tables(transaction: &Transaction) -> Result<(), Refusal> {
    let old_sequence: Option<i64> = transaction
        .query_row(REVISIONS_SEQ_SQL, [], read_i64)
        .optional()
        .map_err(|err| Refusal(format!("cannot read the revisions sequence: {err}")))?;

    transaction
        .execute_batch(V3_REBUILD_SQL)
        .map_err(|err| Refusal(format!("cannot rebuild the v3 tables: {err}")))?;

    // Dropping the AUTOINCREMENT table also drops its sequence row; restore
    // the exact sequence so future revision ids stay monotonic.
    let max_id: i64 = transaction
        .query_row(MAX_REVISION_ID_SQL, [], read_i64)
        .map_err(|err| Refusal(format!("cannot read the migrated revisions: {err}")))?;
    let sequence = old_sequence.unwrap_or(max_id).max(max_id);
    transaction
        .execute(CLEAR_REVISIONS_SEQ_SQL, [])
        .map_err(|err| Refusal(format!("cannot reset the revisions sequence: {err}")))?;
    transaction
        .execute(RESTORE_REVISIONS_SEQ_SQL, params![sequence])
        .map_err(|err| Refusal(format!("cannot restore the revisions sequence: {err}")))?;

    let violations: i64 = transaction
        .query_row(FOREIGN_KEY_CHECK_COUNT_SQL, [], read_i64)
        .map_err(|err| Refusal(format!("cannot check the migrated foreign keys: {err}")))?;
    if violations != 0 {
        return Err(Refusal(format!(
            "the migrated device database has {violations} foreign key violations"
        )));
    }
    Ok(())
}

/// Rewrites one `{key: {type, value}}` snapshot the same way the live table is
/// migrated.
fn rewrite_snapshot(snapshot: &str) -> Result<String, Refusal> {
    let mut document: BTreeMap<String, BTreeMap<String, String>> =
        serde_json::from_str(snapshot)
            .map_err(|err| Refusal(format!("the device revision snapshot is invalid: {err}")))?;
    document.remove("ShowChooserPowerMenu");
    if let Some(entry) = document.remove("AllowGuestProfile") {
        document.insert("EnableGuestProfile".to_string(), entry);
    }
    serde_json::to_string(&document)
        .map_err(|err| Refusal(format!("cannot rewrite a device revision snapshot: {err}")))
}

/// Copies a database of `from_version` with `VACUUM INTO`. The copy is built in a
/// private temp in the same parent, made mode 0600, verified, and only then
/// published with a no-replace hard link. An interrupted attempt leaves only a
/// temp file, never a partial file at the backup name; an existing verified
/// backup is preserved and never overwritten.
pub(super) const VACUUM_INTO_SQL: &str = "VACUUM INTO ?1";

fn backup_version(path: &Path, connection: &Connection, from_version: i64) -> Result<(), Refusal> {
    let backup = path.with_file_name(backup_file_name(from_version));
    if backup.exists() {
        return verify_backup(&backup, from_version);
    }
    let parent = backup
        .parent()
        .ok_or_else(|| Refusal(format!("{} has no parent directory", backup.display())))?;
    // The staged copy lives in a private same-parent 0700 directory, so the file
    // SQLite creates is not readable by anyone else before it becomes 0600.
    let temp_dir = parent.join(format!(
        ".{}.{}.tmpdir",
        backup_file_name(from_version),
        protocol::random_hex(8)?
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp_dir)
        .map_err(|err| Refusal(format!("cannot create {}: {err}", temp_dir.display())))?;
    let temp = temp_dir.join("backup.db");
    let destination = temp
        .to_str()
        .ok_or_else(|| Refusal("the backup temp path is not valid UTF-8".to_string()))?;
    let result = (|| {
        connection
            .execute(VACUUM_INTO_SQL, params![destination])
            .map_err(|err| Refusal(format!("cannot copy the device database: {err}")))?;
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(FILE_MODE))
            .map_err(|err| Refusal(format!("cannot set the mode of {}: {err}", temp.display())))?;
        std::fs::File::open(&temp)
            .and_then(|file| file.sync_all())
            .map_err(|err| Refusal(format!("cannot fsync {}: {err}", temp.display())))?;
        verify_backup(&temp, from_version)?;
        match std::fs::hard_link(&temp, &backup) {
            Ok(()) => {
                sys::fsync_dir(parent)
                    .map_err(|err| Refusal(format!("cannot fsync {}: {err}", parent.display())))?;
                verify_backup(&backup, from_version)
            }
            // A concurrent winner published first; never replace it, verify it.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_backup(&backup, from_version)
            }
            Err(err) => Err(Refusal(format!(
                "cannot publish the backup {}: {err}",
                backup.display()
            ))),
        }
    })();
    // Clean the staging file/directory on success and failure; a verified
    // winner at the backup name is never touched.
    let _ = std::fs::remove_file(&temp);
    let _ = std::fs::remove_dir(&temp_dir);
    result
}

pub(super) const INTEGRITY_CHECK_SQL: &str = "PRAGMA integrity_check";

fn verify_backup(backup: &Path, from_version: i64) -> Result<(), Refusal> {
    let mode = std::fs::metadata(backup)
        .map_err(|err| {
            Refusal(format!(
                "cannot stat the backup {}: {err}",
                backup.display()
            ))
        })?
        .permissions()
        .mode()
        & 0o777;
    if mode != FILE_MODE {
        return Err(Refusal(format!(
            "the backup {} must be mode {:o}, got {:o}",
            backup.display(),
            FILE_MODE,
            mode
        )));
    }
    let check =
        Connection::open_with_flags(backup, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|err| {
            Refusal(format!(
                "cannot open the backup {}: {err}",
                backup.display()
            ))
        })?;
    let version: i64 = check
        .pragma_query_value(None, "user_version", read_i64)
        .map_err(|err| Refusal(format!("cannot read the backup schema version: {err}")))?;
    if version != from_version {
        return Err(Refusal(format!(
            "the existing backup {} is version {version}, not version {from_version}",
            backup.display()
        )));
    }
    let integrity: String = check
        .query_row(INTEGRITY_CHECK_SQL, [], read_string)
        .map_err(|err| Refusal(format!("cannot check the backup: {err}")))?;
    if !integrity.eq_ignore_ascii_case("ok") {
        return Err(Refusal(format!(
            "the backup {} failed the integrity check: {integrity}",
            backup.display()
        )));
    }
    Ok(())
}

pub(super) const JOURNAL_WAL_SQL: &str = "PRAGMA journal_mode = WAL";

pub(super) fn configure(connection: &Connection, path: &Path) -> Result<(), Refusal> {
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(|err| Refusal(format!("cannot configure {}: {err}", path.display())))?;
    let mode: String = connection
        .query_row(JOURNAL_WAL_SQL, [], read_string)
        .map_err(|err| Refusal(format!("cannot enable WAL on {}: {err}", path.display())))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(Refusal(format!(
            "{} did not enter WAL mode (got {mode:?})",
            path.display()
        )));
    }
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|err| Refusal(format!("cannot enable foreign keys: {err}")))?;
    let enabled: i64 = connection
        .pragma_query_value(None, "foreign_keys", read_i64)
        .map_err(|err| Refusal(format!("cannot read the foreign_keys pragma: {err}")))?;
    if enabled != 1 {
        return Err(Refusal(
            "foreign key enforcement is not active on the device database".to_string(),
        ));
    }
    Ok(())
}

pub(super) const INSERT_DEVICE_STATE_SQL: &str =
    "INSERT INTO device_state (key, value_text) VALUES (?1, ?2)";

pub(super) const WAL_CHECKPOINT_SQL: &str = "PRAGMA wal_checkpoint(TRUNCATE)";

pub(super) const JOURNAL_DELETE_SQL: &str = "PRAGMA journal_mode = DELETE";

pub(super) fn create_at(
    temp: &Path,
    seed_defaults: &[SettingValue],
    users: &[NewUser],
    now: &str,
    pending_wipe: Option<&str>,
) -> Result<(), Refusal> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(temp)
        .map_err(|err| Refusal(format!("cannot create {}: {err}", temp.display())))?;
    let mut connection = Connection::open_with_flags(temp, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|err| Refusal(format!("cannot open {}: {err}", temp.display())))?;
    configure(&connection, temp)?;

    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| Refusal(format!("cannot begin the device transaction: {err}")))?;
    transaction
        .execute_batch(SCHEMA_SQL)
        .map_err(|err| Refusal(format!("cannot create the device schema: {err}")))?;
    transaction
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|err| Refusal(format!("cannot set the device schema version: {err}")))?;

    for scope in SCOPES {
        let settings: Vec<SettingValue> = match scope {
            SCOPE_GLOBAL_PRIVILEGED => default_global_privileged(),
            SCOPE_DEFAULTS => seed_defaults.to_vec(),
            _ => Vec::new(),
        };
        insert_settings(&transaction, scope, &settings)?;
    }
    for user in users {
        insert_user(&transaction, user)?;
    }
    let revision = seed_revisions(&transaction, now)?;
    if let Some(marker) = pending_wipe {
        transaction
            .execute(INSERT_DEVICE_STATE_SQL, params![PENDING_WIPE_KEY, marker])
            .map_err(|err| Refusal(format!("cannot set the pending wipe marker: {err}")))?;
    }
    transaction
        .commit()
        .map_err(|err| Refusal(format!("cannot commit the device schema: {err}")))?;

    // The committed file holds exactly the rows we asked for.
    let count: i64 = connection
        .query_row(USER_COUNT_SQL, [], read_i64)
        .map_err(|err| Refusal(format!("cannot verify the device database: {err}")))?;
    if count as usize != users.len() {
        return Err(Refusal(format!(
            "the device database committed {count} users; expected {}",
            users.len()
        )));
    }
    if revision.len() != SCOPES.len() {
        return Err(Refusal(
            "the device database did not commit one revision per scope".to_string(),
        ));
    }
    connection
        .query_row(WAL_CHECKPOINT_SQL, [], ignore_row)
        .map_err(|err| Refusal(format!("cannot checkpoint the device database: {err}")))?;
    let mode: String = connection
        .query_row(JOURNAL_DELETE_SQL, [], read_string)
        .map_err(|err| Refusal(format!("cannot close the device journal: {err}")))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(Refusal(format!(
            "the device journal did not close (got {mode:?})"
        )));
    }
    drop(connection);
    Ok(())
}

#[cfg(test)]
mod tests;
