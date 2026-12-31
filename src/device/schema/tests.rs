use super::super::settings::ACTOR_SYSTEM;
use super::*;
use crate::device::tests::{create_empty, passcode_users, raw, scratch, seed, ADMIN_ID, NOW};
use crate::device::Device;
use crate::domain::SCOPE_GLOBAL_UNPRIVILEGED;
use std::path::PathBuf;

fn try_user(
    connection: &Connection,
    id: &str,
    role: &str,
    require_for_login: i64,
    require_for_kiosk: i64,
    must_set_password: i64,
    hash: Option<&str>,
) -> rusqlite::Result<usize> {
    connection.execute(
        "INSERT INTO users (id, display_name, avatar_id, role, passcode_hash,
                                require_for_login, require_for_kiosk, must_set_password, created_at)
             VALUES (?1, 'X', 'dog', ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            role,
            hash,
            require_for_login,
            require_for_kiosk,
            must_set_password,
            NOW
        ],
    )
}

#[test]
fn migration_backups_are_0600() {
    let root = scratch("backup-private");
    let (path, _, _) = create_v2(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );
    downgrade_to_v1(&path);
    migrate(&path).expect("migrate");
    for version in [1, 2] {
        let backup = path.with_file_name(backup_file_name(version));
        let mode = std::fs::metadata(&backup)
            .expect("backup metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn check_constraints_reject_invalid_admin_and_login_states() {
    let root = scratch("checks");
    let path = create_empty(&root);
    let connection = raw(&path);

    // An admin always requires a login passcode.
    assert!(
        try_user(
            &connection,
            "90000000-0000-4000-8000-000000000001",
            "admin",
            0,
            0,
            1,
            None
        )
        .is_err(),
        "admin without require_for_login must be refused"
    );
    // An admin without a hash must be forced to set one.
    assert!(
        try_user(
            &connection,
            "90000000-0000-4000-8000-000000000002",
            "admin",
            1,
            0,
            0,
            None
        )
        .is_err(),
        "admin without a hash and without must_set_password must be refused"
    );
    // A login-protected user without a hash must be forced to set one.
    assert!(
        try_user(
            &connection,
            "90000000-0000-4000-8000-000000000003",
            "user",
            1,
            0,
            0,
            None
        )
        .is_err(),
        "require_for_login without a hash must be refused"
    );
    // Requiring a kiosk passcode without a hash is impossible.
    assert!(
        try_user(
            &connection,
            "90000000-0000-4000-8000-000000000004",
            "user",
            0,
            1,
            0,
            None
        )
        .is_err(),
        "require_for_kiosk without a hash must be refused"
    );
    // The role vocabulary is closed.
    assert!(
        try_user(
            &connection,
            "90000000-0000-4000-8000-000000000005",
            "guest",
            0,
            0,
            0,
            None
        )
        .is_err(),
        "the users table must not accept a guest role"
    );

    // The valid shapes commit.
    try_user(
        &connection,
        "90000000-0000-4000-8000-000000000006",
        "admin",
        1,
        0,
        1,
        None,
    )
    .expect("an admin awaiting a passcode is valid");
    try_user(
        &connection,
        "90000000-0000-4000-8000-000000000007",
        "user",
        0,
        0,
        0,
        None,
    )
    .expect("a plain user is valid");
    try_user(
        &connection,
        "90000000-0000-4000-8000-000000000008",
        "user",
        1,
        1,
        0,
        Some("pbkdf2_sha256$100000$c2FsdHNhbHRzYWx0c2E=$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    )
    .expect("a passcode-protected user is valid");

    // Settings vocabulary is closed too.
    assert!(
        connection
            .execute(
                "INSERT INTO global_settings (scope, key, value_type, value_text)
                     VALUES ('other_scope', 'k', 'bool', 'true')",
                [],
            )
            .is_err(),
        "an unknown settings scope must be refused"
    );
    assert!(
        connection
            .execute(
                "INSERT INTO global_settings (scope, key, value_type, value_text)
                     VALUES ('seed_defaults', 'k', 'list', 'x')",
                [],
            )
            .is_err(),
        "an unknown settings type must be refused"
    );

    // Revisions are referentially closed.
    assert!(
        connection
            .execute(
                "INSERT INTO revisions (scope, parent_id, actor_id, summary, created_at, snapshot)
                     VALUES ('seed_defaults', 999999, 'system', 'x', ?1, '{}')",
                params![NOW],
            )
            .is_err(),
        "a revision with a missing parent must be refused"
    );
    assert!(
        connection
            .execute(
                "INSERT INTO scope_heads (scope, revision_id) VALUES ('global_privileged', 999999)",
                [],
            )
            .is_err(),
        "a scope head must reference a real revision"
    );
}

const SCHEMA_V2_SQL: &str = r#"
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
    CHECK (role != 'admin' OR require_for_login = 1),
    CHECK (role != 'admin' OR must_set_password = 1 OR passcode_hash IS NOT NULL),
    CHECK (require_for_login = 0 OR must_set_password = 1 OR passcode_hash IS NOT NULL),
    CHECK (require_for_kiosk = 0 OR passcode_hash IS NOT NULL)
);
CREATE TABLE global_settings (
    scope      TEXT NOT NULL CHECK (scope IN ('global_unprivileged', 'global_privileged', 'seed_defaults')),
    key        TEXT NOT NULL,
    value_type TEXT NOT NULL CHECK (value_type IN ('bool', 'int', 'float', 'string')),
    value_text TEXT NOT NULL,
    PRIMARY KEY (scope, key)
);
CREATE TABLE revisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL CHECK (scope IN ('global_unprivileged', 'global_privileged', 'seed_defaults')),
    parent_id   INTEGER REFERENCES revisions(id),
    actor_id    TEXT,
    summary     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    snapshot    TEXT NOT NULL
);
CREATE TABLE scope_heads (
    scope       TEXT PRIMARY KEY CHECK (scope IN ('global_unprivileged', 'global_privileged', 'seed_defaults')),
    revision_id INTEGER NOT NULL REFERENCES revisions(id)
);
"#;

fn v2_snapshot(settings: &[SettingValue]) -> String {
    let mut map: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for setting in settings {
        map.insert(
            setting.name.clone(),
            serde_json::json!({"type": setting.kind, "value": setting.value}),
        );
    }
    serde_json::to_string(&map).expect("snapshot json")
}

/// Builds the exact version-2 database a prior install left behind, including
/// a second seed_defaults revision so parent links and the sequence are
/// exercised by the migration.
fn create_v2(
    root: &Path,
    seeds: &[SettingValue],
    users: &[NewUser],
    now: &str,
) -> (PathBuf, Vec<i64>, i64) {
    let path = Device::path_for(root);
    let connection = Connection::open(&path).expect("v2 connection");
    configure(&connection, &path).expect("configure");
    connection.execute_batch(SCHEMA_V2_SQL).expect("v2 schema");
    connection
        .pragma_update(None, "user_version", 2)
        .expect("v2 version");
    for (scope, settings) in [
        (SCOPE_GLOBAL_UNPRIVILEGED, Vec::new()),
        (SCOPE_GLOBAL_PRIVILEGED, default_global_privileged()),
        ("seed_defaults", seeds.to_vec()),
    ] {
        for setting in settings {
            connection
                .execute(
                    "INSERT INTO global_settings (scope, key, value_type, value_text)
                         VALUES (?1, ?2, ?3, ?4)",
                    params![scope, setting.name, setting.kind, setting.value],
                )
                .expect("v2 setting");
        }
    }
    for user in users {
        insert_user(&connection, user).expect("v2 user");
    }
    let mut ids = Vec::new();
    for scope in [
        SCOPE_GLOBAL_UNPRIVILEGED,
        SCOPE_GLOBAL_PRIVILEGED,
        "seed_defaults",
    ] {
        let snapshot = if scope == "seed_defaults" {
            v2_snapshot(seeds)
        } else if scope == SCOPE_GLOBAL_PRIVILEGED {
            v2_snapshot(&default_global_privileged())
        } else {
            v2_snapshot(&[])
        };
        connection
            .execute(
                "INSERT INTO revisions (scope, parent_id, actor_id, summary, created_at, snapshot)
                     VALUES (?1, NULL, ?2, 'factory defaults', ?3, ?4)",
                params![scope, ACTOR_SYSTEM, now, snapshot],
            )
            .expect("v2 revision");
        let id = connection.last_insert_rowid();
        connection
            .execute(
                "INSERT INTO scope_heads (scope, revision_id) VALUES (?1, ?2)",
                params![scope, id],
            )
            .expect("v2 head");
        ids.push(id);
    }
    let parent = ids[2];
    connection
        .execute(
            "INSERT INTO revisions (scope, parent_id, actor_id, summary, created_at, snapshot)
                 VALUES ('seed_defaults', ?1, ?2, 'seed edit', ?3, ?4)",
            params![parent, ACTOR_SYSTEM, now, v2_snapshot(seeds)],
        )
        .expect("v2 child revision");
    let child = connection.last_insert_rowid();
    connection
        .execute(
            "UPDATE scope_heads SET revision_id = ?1 WHERE scope = 'seed_defaults'",
            params![child],
        )
        .expect("v2 child head");
    ids.push(child);
    let sequence: i64 = connection
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'revisions'",
            [],
            |row| row.get(0),
        )
        .expect("v2 sequence");
    (path, ids, sequence)
}

/// Rewrites a version-2 database back into the shape a version-1 release
/// left on disk: the old key name, the removed chooser key, and snapshots
/// that still reference both.
fn downgrade_to_v1(path: &Path) {
    let connection = raw(path);
    connection
        .pragma_update(None, "user_version", 1)
        .expect("version");
    connection
        .execute(
            "UPDATE global_settings SET key = 'AllowGuestProfile'
                 WHERE scope = ?1 AND key = 'EnableGuestProfile'",
            params![SCOPE_GLOBAL_PRIVILEGED],
        )
        .expect("old key");
    connection
        .execute(
            "INSERT INTO global_settings (scope, key, value_type, value_text)
                 VALUES (?1, 'ShowChooserPowerMenu', 'bool', 'true')",
            params![SCOPE_GLOBAL_PRIVILEGED],
        )
        .expect("removed key");
    let snapshots: Vec<(i64, String)> = {
        let mut statement = connection
            .prepare("SELECT id, snapshot FROM revisions ORDER BY id")
            .expect("prepare");
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .expect("rows");
        rows.collect::<Result<Vec<_>, _>>().expect("collect")
    };
    for (id, snapshot) in snapshots {
        let mut document: BTreeMap<String, BTreeMap<String, String>> =
            serde_json::from_str(&snapshot).expect("snapshot json");
        if let Some(entry) = document.remove("EnableGuestProfile") {
            document.insert("AllowGuestProfile".to_string(), entry);
        }
        document.insert(
            "ShowChooserPowerMenu".to_string(),
            BTreeMap::from([
                ("type".to_string(), "bool".to_string()),
                ("value".to_string(), "true".to_string()),
            ]),
        );
        connection
            .execute(
                "UPDATE revisions SET snapshot = ?1 WHERE id = ?2",
                params![serde_json::to_string(&document).expect("json"), id],
            )
            .expect("rewrite snapshot");
    }
}

fn backup_mode_and_version(path: &Path, from_version: i64) -> Connection {
    let backup = path.with_file_name(backup_file_name(from_version));
    assert!(
        backup.exists(),
        "the migration must leave a v{from_version} backup"
    );
    let mode = std::fs::metadata(&backup)
        .expect("backup metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(mode, FILE_MODE);
    let copy = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open backup");
    let version: i64 = copy
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("backup version");
    assert_eq!(version, from_version);
    let integrity: String = copy
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("integrity");
    assert_eq!(integrity, "ok");
    copy
}

#[test]
fn version_one_migrates_the_keys_the_snapshots_and_the_backup() {
    let root = scratch("migrate-v1");
    let (path, ids, _) = create_v2(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );
    // A v1 install could already have turned Guest off; the rename must keep
    // the live value.
    {
        let connection = raw(&path);
        connection
            .execute(
                "UPDATE global_settings SET value_text = 'false'
                     WHERE scope = ?1 AND key = 'EnableGuestProfile'",
                params![SCOPE_GLOBAL_PRIVILEGED],
            )
            .expect("guest off");
    }
    downgrade_to_v1(&path);

    {
        let connection = raw(&path);
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("version");
        assert_eq!(version, 1);
        let old: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM global_settings WHERE key = 'AllowGuestProfile'",
                [],
                |row| row.get(0),
            )
            .expect("old key");
        assert_eq!(old, 1);
    }

    migrate(&path).expect("migrate");

    let mut device = Device::open(&path).expect("open v3");
    assert!(!device
        .bool_setting(SCOPE_GLOBAL_PRIVILEGED, "EnableGuestProfile")
        .expect("enable guest"));
    let privileged = device.settings(SCOPE_GLOBAL_PRIVILEGED).expect("rows");
    assert!(!privileged
        .iter()
        .any(|row| row.key == "AllowGuestProfile" || row.key == "ShowChooserPowerMenu"));
    assert_eq!(privileged.len(), 4);
    for revision in device.all_revisions().expect("revisions") {
        assert!(
            !revision.snapshot.contains("AllowGuestProfile"),
            "{}",
            revision.id
        );
        assert!(
            !revision.snapshot.contains("ShowChooserPowerMenu"),
            "{}",
            revision.id
        );
    }

    // The v1 and v2 copies are both verified; the v1 copy still has the old keys.
    let v1 = backup_mode_and_version(&path, 1);
    let old: i64 = v1
        .query_row(
            "SELECT COUNT(*) FROM global_settings WHERE key = 'AllowGuestProfile'",
            [],
            |row| row.get(0),
        )
        .expect("old key");
    assert_eq!(old, 1);
    drop(v1);
    let _v2 = backup_mode_and_version(&path, 2);

    let factory = device
        .all_revisions()
        .expect("revisions")
        .into_iter()
        .find(|revision| revision.scope == SCOPE_GLOBAL_PRIVILEGED && revision.parent_id.is_none())
        .expect("factory revision");
    device
        .rollback_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            factory.id,
            Some("Restore factory"),
            NOW,
        )
        .expect("rollback after migration");
    assert!(device
        .bool_setting(SCOPE_GLOBAL_PRIVILEGED, "EnableGuestProfile")
        .expect("enable guest"));

    // Negative control: an unrewritten snapshot restores the obsolete key.
    {
        let connection = raw(&path);
        let snapshot: String = connection
            .query_row(
                "SELECT snapshot FROM revisions WHERE id = ?1",
                params![ids[1]],
                |row| row.get(0),
            )
            .expect("snapshot");
        let mut document: BTreeMap<String, BTreeMap<String, String>> =
            serde_json::from_str(&snapshot).expect("json");
        if let Some(entry) = document.remove("EnableGuestProfile") {
            document.insert("AllowGuestProfile".to_string(), entry);
        }
        connection
            .execute(
                "UPDATE revisions SET snapshot = ?1 WHERE id = ?2",
                params![serde_json::to_string(&document).expect("json"), ids[1]],
            )
            .expect("restore an unrewritten snapshot");
    }
    let error = device
        .rollback_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            ids[1],
            Some("Unrewritten snapshot"),
            NOW,
        )
        .expect_err("an obsolete snapshot key must refuse the rollback");
    assert!(error.0.contains("not valid for"), "{}", error.0);
    assert!(device
        .bool_setting(SCOPE_GLOBAL_PRIVILEGED, "EnableGuestProfile")
        .expect("enable guest"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn version_two_migrates_data_history_sequence_backup_and_is_idempotent() {
    let root = scratch("migrate-v2");
    let (path, ids, sequence) = create_v2(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );
    migrate(&path).expect("migrate v2");

    // The live schema is current, the defaults scope and enforced column
    // exist, and the users ordering columns are present but unpopulated.
    {
        let connection = raw(&path);
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("version");
        assert_eq!(version, SCHEMA_VERSION);
        let state_table: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'device_state'",
                [],
                |row| row.get(0),
            )
            .expect("device_state table");
        assert_eq!(state_table, 1);
        let scope: String = connection
            .query_row(
                "SELECT scope FROM global_settings WHERE key = 'Theme'",
                [],
                |row| row.get(0),
            )
            .expect("defaults scope");
        assert_eq!(scope, SCOPE_DEFAULTS);
        let enforced: i64 = connection
            .query_row(
                "SELECT enforced FROM global_settings WHERE key = 'Theme'",
                [],
                |row| row.get(0),
            )
            .expect("enforced");
        assert_eq!(enforced, 0);
        let stale: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM global_settings WHERE scope = 'seed_defaults'",
                [],
                |row| row.get(0),
            )
            .expect("old scope");
        assert_eq!(stale, 0);
        let (ordering, used_at): (i64, Option<String>) = connection
            .query_row(
                "SELECT last_used_seq, last_used_at FROM users ORDER BY rowid LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("ordering columns");
        assert_eq!(ordering, 0);
        assert_eq!(used_at, None);
        assert_eq!(
            connection
                .query_row(
                    "SELECT seq FROM sqlite_sequence WHERE name = 'revisions'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .expect("sequence"),
            sequence
        );
    }

    let device = Device::open(&path).expect("open v3");
    let revisions = device.all_revisions().expect("revisions");
    let migrated: Vec<i64> = revisions.iter().map(|revision| revision.id).collect();
    assert_eq!(migrated, ids);
    let child = revisions
        .iter()
        .find(|revision| revision.id == ids[3])
        .expect("child revision");
    assert_eq!(child.scope, SCOPE_DEFAULTS);
    assert_eq!(child.parent_id, Some(ids[2]));
    assert_eq!(
        device
            .head_revision(SCOPE_DEFAULTS)
            .expect("defaults head")
            .id,
        ids[3]
    );
    let seeds = device.settings(SCOPE_DEFAULTS).expect("defaults rows");
    assert!(seeds.iter().all(|row| !row.enforced));

    // The v2 backup is a verified copy with the old scope and no enforced column.
    let v2 = backup_mode_and_version(&path, 2);
    let old_scope: i64 = v2
        .query_row(
            "SELECT COUNT(*) FROM global_settings WHERE scope = 'seed_defaults'",
            [],
            |row| row.get(0),
        )
        .expect("backup scope");
    assert!(old_scope > 0);
    let enforced_columns: i64 = v2
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('global_settings') WHERE name = 'enforced'",
            [],
            |row| row.get(0),
        )
        .expect("backup columns");
    assert_eq!(enforced_columns, 0);
    drop(v2);

    // Idempotence: a second migrate is a no-op and does not rewrite the backup.
    let backup_path = path.with_file_name(backup_file_name(2));
    let before = std::fs::read(&backup_path).expect("backup bytes");
    migrate(&path).expect("idempotent migrate");
    let after = std::fs::read(&backup_path).expect("backup bytes");
    assert_eq!(before, after);
    drop(device);

    // enforced is only legal on the defaults scope.
    {
        let connection = raw(&path);
        assert!(connection
            .execute(
                "INSERT INTO global_settings (scope, key, value_type, value_text, enforced)
                     VALUES ('global_privileged', 'NotAllowed', 'bool', 'true', 1)",
                [],
            )
            .is_err());
        assert!(connection
            .execute(
                "INSERT INTO global_settings (scope, key, value_type, value_text, enforced)
                     VALUES ('defaults', 'Allowed', 'bool', 'true', 1)",
                [],
            )
            .is_ok());
        connection
            .execute("DELETE FROM global_settings WHERE key = 'Allowed'", [])
            .expect("cleanup");
        assert!(connection
            .execute(
                "INSERT INTO global_settings (scope, key, value_type, value_text, enforced)
                     VALUES ('defaults', 'BadFlag', 'bool', 'true', 2)",
                [],
            )
            .is_err());
    }

    // A snapshot without enforced restores false; one with enforced true restores true.
    let mut device = Device::open(&path).expect("reopen");
    let head = device.head_revision(SCOPE_DEFAULTS).expect("head");
    device
        .rollback_device_settings(ADMIN_ID, SCOPE_DEFAULTS, head.id, Some("same value"), NOW)
        .expect("rollback parsed the old snapshot");
    assert!(device
        .settings(SCOPE_DEFAULTS)
        .expect("rows")
        .iter()
        .all(|row| !row.enforced));

    {
        let connection = raw(&path);
        connection
            .execute(
                "INSERT INTO revisions (scope, parent_id, actor_id, summary, created_at, snapshot)
                     VALUES ('defaults', ?1, 'system', 'enforced snapshot', ?2, ?3)",
                params![
                    head.id,
                    NOW,
                    "{\"Theme\":{\"type\":\"string\",\"value\":\"dark\",\"enforced\":true}}"
                ],
            )
            .expect("enforced revision");
        let id = connection.last_insert_rowid();
        connection
            .execute(
                "UPDATE scope_heads SET revision_id = ?1 WHERE scope = 'defaults'",
                params![id],
            )
            .expect("enforced head");
    }
    let enforced_revision = device.head_revision(SCOPE_DEFAULTS).expect("head");
    device
        .rollback_device_settings(
            ADMIN_ID,
            SCOPE_DEFAULTS,
            enforced_revision.id,
            Some("restore enforced"),
            NOW,
        )
        .expect("rollback restored the flag");
    let restored = device
        .settings(SCOPE_DEFAULTS)
        .expect("rows")
        .into_iter()
        .find(|row| row.key == "Theme")
        .expect("Theme");
    assert_eq!(restored.value_text, "dark");
    assert!(restored.enforced);
    let _ = std::fs::remove_dir_all(&root);
}
#[test]
fn backup_publish_is_retry_safe_and_preserves_existing() {
    let root = scratch("backup-retry");
    let (path, _, _) = create_v2(&root, &[seed("Theme", "string", "linear")], &[], NOW);
    let connection = raw(&path);
    backup_version(&path, &connection, 2).expect("first backup");
    let backup = path.with_file_name(backup_file_name(2));
    let first = std::fs::read(&backup).expect("backup bytes");
    backup_version(&path, &connection, 2).expect("existing verified backup");
    assert_eq!(first, std::fs::read(&backup).expect("backup bytes"));

    // An interrupted attempt leaves a temp, not the backup name; a retry
    // publishes a valid 0600 copy.
    std::fs::remove_file(&backup).expect("remove the verified copy");
    let stale = path.with_file_name(".device.db.v2-backup.deadbeef.tmpdir");
    std::fs::create_dir(&stale).expect("stale temp dir");
    std::fs::write(stale.join("backup.db"), b"partial").expect("stale temp");
    backup_version(&path, &connection, 2).expect("retry after interrupted temp");
    assert!(backup.exists());
    // The staging directory is always cleaned up; a stale one never blocks.
    let leftovers: Vec<_> = std::fs::read_dir(&root)
        .expect("read parent")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".device.db.v2-backup.")
        })
        .filter(|entry| entry.path() != stale)
        .collect();
    assert!(leftovers.is_empty(), "staging directories must be removed");
    assert_eq!(
        std::fs::metadata(&backup)
            .expect("backup metadata")
            .permissions()
            .mode()
            & 0o777,
        FILE_MODE
    );

    // An existing backup with the wrong mode is refused, never silently used.
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o644)).expect("wrong mode");
    let error =
        backup_version(&path, &connection, 2).expect_err("a wrong-mode backup must be refused");
    assert!(error.0.contains("mode"), "{}", error.0);
    let _ = std::fs::remove_dir_all(&root);
}

/// The sqlite_master rows (type, name, tbl_name, sql) in rowid order with the
/// SQL text reduced to a whitespace-collapsed, quote-free form, so a migrated
/// schema can be compared with a freshly created one despite the textual
/// rewriting ALTER TABLE and RENAME perform.
fn normalised_schema(connection: &Connection) -> Vec<(String, String, String, String)> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY rowid")
        .expect("schema dump prepare");
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .expect("schema dump query");
    rows.collect::<Result<Vec<_>, _>>()
        .expect("schema dump collect")
        .into_iter()
        .map(|(kind, name, table, sql)| {
            (
                kind,
                name,
                table,
                sql.as_deref()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .replace('"', ""),
            )
        })
        .collect()
}

/// The sorted names of every file next to the database, so a test can assert
/// the exact set of artifacts the migration left behind.
fn device_db_file_names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .expect("read the database directory")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Asserts the migrated database carries the current schema (identical to a
/// fresh create), the current schema version, no foreign key violations, and
/// exactly the expected backup files, each a verified 0600 copy at its source
/// version.
/// Compares the migrated database's schema against a fresh create. Compared
/// as sorted multisets: the v2->v3 rebuild drops the last AUTOINCREMENT table
/// and re-creates sqlite_sequence, so the migrated database lists the same
/// rows in a different sqlite_master rowid order than a fresh create (the SQL
/// texts themselves are identical).
fn assert_migrated_lands_on_the_current_schema(
    path: &Path,
    root: &Path,
    fresh_root: &Path,
    backups: &[i64],
) {
    let fresh = Device::path_for(fresh_root);
    Device::create(&fresh, &[], &[], NOW).expect("fresh database");

    let connection = raw(path);
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("migrated version");
    assert_eq!(version, SCHEMA_VERSION);
    let fresh_connection = raw(&fresh);
    let mut migrated_schema = normalised_schema(&connection);
    migrated_schema.sort();
    let mut fresh_schema = normalised_schema(&fresh_connection);
    fresh_schema.sort();
    assert_eq!(
        migrated_schema, fresh_schema,
        "the migrated schema must match a fresh create"
    );
    let violations: i64 = connection
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .expect("foreign key check");
    assert_eq!(violations, 0);
    drop(connection);
    drop(fresh_connection);

    let mut expected_files = vec!["device.db".to_string()];
    for from_version in backups {
        expected_files.push(backup_file_name(*from_version));
        let copy = backup_mode_and_version(path, *from_version);
        drop(copy);
    }
    expected_files.sort();
    assert_eq!(
        device_db_file_names(root),
        expected_files,
        "the migration must leave exactly the database and one backup per executed step"
    );
}

#[test]
fn migration_from_v1_lands_on_the_current_schema_with_all_backups() {
    let root = scratch("migrate-b-v1");
    let fresh_root = scratch("migrate-b-v1-fresh");
    let (path, _, sequence) = create_v2(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );
    {
        let connection = raw(&path);
        connection
            .execute(
                "UPDATE global_settings SET value_text = 'false'
                     WHERE scope = ?1 AND key = 'EnableGuestProfile'",
                params![SCOPE_GLOBAL_PRIVILEGED],
            )
            .expect("guest off");
    }
    downgrade_to_v1(&path);

    migrate(&path).expect("migrate from v1");

    {
        let connection = raw(&path);
        let renamed: (i64, String) = connection
            .query_row(
                "SELECT COUNT(*), value_text FROM global_settings
                     WHERE scope = ?1 AND key = 'EnableGuestProfile'",
                params![SCOPE_GLOBAL_PRIVILEGED],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("renamed key");
        assert_eq!(renamed, (1, "false".to_string()));
        let removed: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM global_settings WHERE key = 'ShowChooserPowerMenu'",
                [],
                |row| row.get(0),
            )
            .expect("removed key");
        assert_eq!(removed, 0);
        let unrewritten: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM revisions
                     WHERE snapshot LIKE '%AllowGuestProfile%'
                        OR snapshot LIKE '%ShowChooserPowerMenu%'",
                [],
                |row| row.get(0),
            )
            .expect("rewritten snapshots");
        assert_eq!(unrewritten, 0);
        let restored: i64 = connection
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'revisions'",
                [],
                |row| row.get(0),
            )
            .expect("sequence");
        assert_eq!(restored, sequence);
    }
    assert_migrated_lands_on_the_current_schema(&path, &root, &fresh_root, &[1, 2, 3, 4, 5]);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh_root);
}

/// Migrates a v2 database whose revisions sequence sits above the highest
/// remaining id (a v2 install may have deleted its newest revision); the v2
/// -> v3 rebuild drops the AUTOINCREMENT table, so the sequence restore must
/// bring back the stored sequence, not fall back to max(id).
#[test]
fn migration_from_v2_lands_on_the_current_schema_with_all_backups() {
    let root = scratch("migrate-b-v2");
    let fresh_root = scratch("migrate-b-v2-fresh");
    let (path, ids, _) = create_v2(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );
    let sequence: i64 = {
        let connection = raw(&path);
        connection
            .execute(
                "UPDATE sqlite_sequence SET seq = seq + 7 WHERE name = 'revisions'",
                [],
            )
            .expect("bump the revisions sequence");
        connection
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'revisions'",
                [],
                |row| row.get(0),
            )
            .expect("bumped sequence")
    };

    migrate(&path).expect("migrate from v2");

    {
        let connection = raw(&path);
        let moved: (String, i64) = connection
            .query_row(
                "SELECT scope, enforced FROM global_settings WHERE key = 'Theme'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("defaults scope");
        assert_eq!(moved, (SCOPE_DEFAULTS.to_string(), 0));
        let revisions_kept: i64 = connection
            .query_row("SELECT COUNT(*) FROM revisions", [], |row| row.get(0))
            .expect("revision count");
        assert_eq!(revisions_kept as usize, ids.len());
        let restored: i64 = connection
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'revisions'",
                [],
                |row| row.get(0),
            )
            .expect("sequence");
        assert_eq!(restored, sequence);
    }
    assert_migrated_lands_on_the_current_schema(&path, &root, &fresh_root, &[2, 3, 4, 5]);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh_root);
}

/// Builds the version-3 shape a prior install left behind: the current schema
/// minus the device_state and pending_profile_cleanups tables, marked version
/// 3, with the settings, history and sequence a real install would carry.
fn create_v3_from_fresh(
    root: &Path,
    seeds: &[SettingValue],
    users: &[NewUser],
    now: &str,
) -> PathBuf {
    let path = Device::path_for(root);
    Device::create(&path, seeds, users, now).expect("fresh database");
    let connection = raw(&path);
    connection
        .execute("DROP TABLE device_state", [])
        .expect("drop the v4 table");
    connection
        .execute("DROP TABLE display_config", [])
        .expect("drop the v6 table");
    connection
        .execute("DROP TABLE pending_profile_cleanups", [])
        .expect("drop the v5 table");
    connection
        .pragma_update(None, "user_version", 3)
        .expect("v3 version");
    path
}

/// Builds the version-4 shape a prior install left behind: the current schema
/// minus pending_profile_cleanups, marked version 4, with the settings,
/// history, users and sequence a real install would carry.
fn create_v4_from_fresh(
    root: &Path,
    seeds: &[SettingValue],
    users: &[NewUser],
    now: &str,
) -> PathBuf {
    let path = Device::path_for(root);
    Device::create(&path, seeds, users, now).expect("fresh database");
    let connection = raw(&path);
    connection
        .execute("DROP TABLE pending_profile_cleanups", [])
        .expect("drop the v5 table");
    connection
        .execute("DROP TABLE display_config", [])
        .expect("drop the v6 table");
    connection
        .pragma_update(None, "user_version", 4)
        .expect("v4 version");
    path
}

/// Builds the version-5 shape: the current schema minus display_config.
fn create_v5_from_fresh(
    root: &Path,
    seeds: &[SettingValue],
    users: &[NewUser],
    now: &str,
) -> PathBuf {
    let path = Device::path_for(root);
    Device::create(&path, seeds, users, now).expect("fresh database");
    let connection = raw(&path);
    connection
        .execute("DROP TABLE display_config", [])
        .expect("drop the v6 table");
    connection
        .pragma_update(None, "user_version", 5)
        .expect("v5 version");
    path
}

#[test]
fn migration_from_v3_lands_on_the_current_schema_with_all_backups() {
    let root = scratch("migrate-b-v3");
    let fresh_root = scratch("migrate-b-v3-fresh");
    let path = create_v3_from_fresh(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );

    migrate(&path).expect("migrate from v3");

    {
        let connection = raw(&path);
        let state_rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM device_state", [], |row| row.get(0))
            .expect("device state table");
        assert_eq!(state_rows, 0);
        let settings: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM global_settings WHERE key = 'Theme'",
                [],
                |row| row.get(0),
            )
            .expect("settings kept");
        assert_eq!(settings, 1);
        let cleanups: i64 = connection
            .query_row("SELECT COUNT(*) FROM pending_profile_cleanups", [], |row| {
                row.get(0)
            })
            .expect("pending cleanup table");
        assert_eq!(cleanups, 0);
    }
    assert_migrated_lands_on_the_current_schema(&path, &root, &fresh_root, &[3, 4, 5]);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh_root);
}

#[test]
fn migration_from_v4_lands_on_the_current_schema_with_all_backups() {
    let root = scratch("migrate-b-v4");
    let fresh_root = scratch("migrate-b-v4-fresh");
    let path = create_v4_from_fresh(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );

    migrate(&path).expect("migrate from v4");

    {
        let connection = raw(&path);
        let cleanups: i64 = connection
            .query_row("SELECT COUNT(*) FROM pending_profile_cleanups", [], |row| {
                row.get(0)
            })
            .expect("pending cleanup table");
        assert_eq!(cleanups, 0);
        let users: i64 = connection
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .expect("users kept");
        assert_eq!(users, 2);
        let settings: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM global_settings WHERE key = 'Theme'",
                [],
                |row| row.get(0),
            )
            .expect("settings kept");
        assert_eq!(settings, 1);
        let device_state: i64 = connection
            .query_row("SELECT COUNT(*) FROM device_state", [], |row| row.get(0))
            .expect("device state kept");
        assert_eq!(device_state, 0);
    }
    assert_migrated_lands_on_the_current_schema(&path, &root, &fresh_root, &[4, 5]);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh_root);
}

#[test]
fn migration_from_v5_adds_an_empty_display_config_and_keeps_the_data() {
    let root = scratch("migrate-b-v5");
    let fresh_root = scratch("migrate-b-v5-fresh");
    let path = create_v5_from_fresh(
        &root,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    );

    migrate(&path).expect("migrate from v5");

    {
        let connection = raw(&path);
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM display_config", [], |row| row.get(0))
            .expect("display config table");
        assert_eq!(rows, 0);
        let users: i64 = connection
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .expect("users kept");
        assert_eq!(users, 2);
    }
    assert_migrated_lands_on_the_current_schema(&path, &root, &fresh_root, &[5]);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fresh_root);
}

#[test]
fn migration_skips_current_and_refuses_newer_databases_without_backups() {
    let root = scratch("migrate-b-current");
    let path = create_empty(&root);
    migrate(&path).expect("a current database migrates as a no-op");
    assert_eq!(device_db_file_names(&root), vec!["device.db"]);

    let newer_root = scratch("migrate-b-newer");
    let newer_path = create_empty(&newer_root);
    {
        let connection = raw(&newer_path);
        connection
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .expect("newer version");
    }
    let error = migrate(&newer_path).expect_err("a newer database must be refused");
    assert_eq!(
        error.0,
        format!(
            "unsupported device database version {}; cannot migrate to {SCHEMA_VERSION}",
            SCHEMA_VERSION + 1
        )
    );
    assert_eq!(device_db_file_names(&newer_root), vec!["device.db"]);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&newer_root);
}

/// Locks the `SCHEMA_VERSION` const to the migration list: migrating a
/// v1-shaped in-memory database through the whole list must land exactly on
/// it. The list has no v0 -> v1 step (device databases were always created at
/// version 1 or later, and version 0 is refused before the list is used), so
/// the full list can only be exercised from a v1-shaped database. This test
/// can only exist on the rusqlite_migration implementation; the const stays
/// because the library exposes no length on the list.
#[test]
fn the_migration_list_locks_schema_version() {
    let mut connection = Connection::open_in_memory().expect("in-memory database");
    connection
        .execute_batch(SCHEMA_V2_SQL)
        .expect("create the v1-shaped tables");
    connection
        .pragma_update(None, "user_version", 1)
        .expect("set user_version to 1");
    MIGRATIONS
        .to_latest(&mut connection)
        .expect("migrate from version 1");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("version");
    assert_eq!(version, SCHEMA_VERSION);
}

/// The step SQL must name the privileged scope through the constant, so a
/// change to the constant cannot silently drift from the step SQL.
#[test]
fn v1_to_v2_sql_names_the_privileged_scope() {
    assert!(V1_TO_V2_SQL.contains(&format!("scope = '{SCOPE_GLOBAL_PRIVILEGED}'")));
}
