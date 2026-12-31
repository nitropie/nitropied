use super::cleanups::{
    DELETE_PENDING_CLEANUPS_FOR_PROFILE_SQL, DELETE_PENDING_CLEANUP_BY_ID_SQL,
    INSERT_PENDING_CLEANUP_SQL, PENDING_CLEANUPS_SQL,
};
use super::display::{DISPLAY_CONFIG_SQL, UPSERT_DISPLAY_CONFIG_SQL};
use super::reset::{DELETE_DEVICE_STATE_SQL, DEVICE_STATE_VALUE_SQL, LOCKING_MODE_EXCLUSIVE_SQL};
use super::schema::{
    INSERT_DEVICE_STATE_SQL, INTEGRITY_CHECK_SQL, JOURNAL_DELETE_SQL, JOURNAL_WAL_SQL,
    VACUUM_INTO_SQL, WAL_CHECKPOINT_SQL,
};
use super::settings::{
    ADVANCE_SCOPE_HEAD_SQL, ALL_REVISIONS_SQL, BOOL_SETTING_SQL, DELETE_SCOPE_SQL,
    DELETE_SETTING_SQL, INSERT_REVISION_SQL, INSERT_SCOPE_HEAD_SQL, INSERT_SEED_REVISION_SQL,
    INSERT_SETTING_ENFORCED_SQL, INSERT_SETTING_SQL, REVISION_BY_ID_SQL, SCOPE_HEAD_ID_SQL,
    SCOPE_HEAD_SQL, SETTINGS_BY_SCOPE_SQL, SNAPSHOT_SETTINGS_SQL, UPSERT_SETTING_SQL,
};
use super::tests::{create_empty, raw, scratch};
use super::users::{
    ADMIN_COUNT_SQL, ALLOW_SELF_SIGNUP_SQL, DELETE_USER_SQL, INSERT_ADMIN_SQL, INSERT_SIGNUP_SQL,
    INSERT_USER_SQL, MARK_STARTED_SQL, NEXT_START_SEQ_SQL, RESET_PASSCODE_SQL, ROLE_BY_ID_SQL,
    SET_PASSCODE_SQL, SET_ROLE_SQL, START_READBACK_SQL, UPDATE_PASSCODE_SQL, UPDATE_PROFILE_SQL,
    USERS_BY_ROWID_SQL, USER_BY_ID_SQL, USER_COUNT_SQL,
};
use super::{SCOPE_HEAD_COUNT_SQL, TABLE_EXISTS_SQL};

#[derive(PartialEq)]
enum SqlClass {
    Prepared,
    OldSchema,
    Batch,
}

struct SqlConst {
    name: &'static str,
    file: &'static str,
    class: SqlClass,
    sql: &'static str,
    reason: &'static str,
}

const NON_SQL_CONSTS: [(&str, &str); 3] = [
    ("PENDING_WIPE_KEY", "the pending-wipe marker key, not SQL"),
    ("ACTOR_SYSTEM", "the audit actor name, not SQL"),
    ("ACTOR_OPERATOR", "the audit actor name, not SQL"),
];

const INVENTORY: &[SqlConst] = &[
    SqlConst { name: "TABLE_EXISTS_SQL", file: "mod.rs", class: SqlClass::Prepared, sql: TABLE_EXISTS_SQL, reason: "" },
    SqlConst { name: "SCOPE_HEAD_COUNT_SQL", file: "mod.rs", class: SqlClass::Prepared, sql: SCOPE_HEAD_COUNT_SQL, reason: "" },
    SqlConst { name: "DISPLAY_CONFIG_SQL", file: "display.rs", class: SqlClass::Prepared, sql: DISPLAY_CONFIG_SQL, reason: "" },
    SqlConst { name: "UPSERT_DISPLAY_CONFIG_SQL", file: "display.rs", class: SqlClass::Prepared, sql: UPSERT_DISPLAY_CONFIG_SQL, reason: "" },
    SqlConst { name: "DEVICE_STATE_VALUE_SQL", file: "reset.rs", class: SqlClass::Prepared, sql: DEVICE_STATE_VALUE_SQL, reason: "" },
    SqlConst { name: "DELETE_DEVICE_STATE_SQL", file: "reset.rs", class: SqlClass::Prepared, sql: DELETE_DEVICE_STATE_SQL, reason: "" },
    SqlConst { name: "LOCKING_MODE_EXCLUSIVE_SQL", file: "reset.rs", class: SqlClass::Prepared, sql: LOCKING_MODE_EXCLUSIVE_SQL, reason: "" },
    SqlConst {
        name: "SCHEMA_SQL",
        file: "schema.rs",
        class: SqlClass::Batch,
        sql: "",
        reason: "multi-statement schema bootstrap executed with execute_batch; prepare handles a single statement",
    },
    SqlConst {
        name: "V1_TO_V2_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration step SQL describing the v1 shapes; multi-statement batch; covered by the migration tests",
    },
    SqlConst {
        name: "V2_USERS_ORDERING_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration step SQL describing the v2 shapes; multi-statement batch; covered by the migration tests",
    },
    SqlConst {
        name: "V3_REBUILD_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration step SQL describing the v3 shapes; multi-statement batch; covered by the migration tests",
    },
    SqlConst {
        name: "V4_DEVICE_STATE_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration step SQL describing the v3 shapes; covered by the migration tests",
    },
    SqlConst {
        name: "V5_PENDING_PROFILE_CLEANUPS_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration step SQL describing the v4 shapes; covered by the migration tests",
    },
    SqlConst {
        name: "V6_DISPLAY_CONFIG_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration step SQL describing the v5 shapes; covered by the migration tests",
    },
    SqlConst {
        name: "REVISION_SNAPSHOT_PAIRS_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst {
        name: "REWRITE_SNAPSHOT_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst {
        name: "REVISIONS_SEQ_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst {
        name: "MAX_REVISION_ID_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst {
        name: "CLEAR_REVISIONS_SEQ_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst {
        name: "RESTORE_REVISIONS_SEQ_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst {
        name: "FOREIGN_KEY_CHECK_COUNT_SQL",
        file: "schema.rs",
        class: SqlClass::OldSchema,
        sql: "",
        reason: "migration hook SQL run against pre-v4 shapes; verified by the migration tests",
    },
    SqlConst { name: "VACUUM_INTO_SQL", file: "schema.rs", class: SqlClass::Prepared, sql: VACUUM_INTO_SQL, reason: "" },
    SqlConst { name: "INTEGRITY_CHECK_SQL", file: "schema.rs", class: SqlClass::Prepared, sql: INTEGRITY_CHECK_SQL, reason: "" },
    SqlConst { name: "JOURNAL_WAL_SQL", file: "schema.rs", class: SqlClass::Prepared, sql: JOURNAL_WAL_SQL, reason: "" },
    SqlConst { name: "INSERT_DEVICE_STATE_SQL", file: "schema.rs", class: SqlClass::Prepared, sql: INSERT_DEVICE_STATE_SQL, reason: "" },
    SqlConst { name: "WAL_CHECKPOINT_SQL", file: "schema.rs", class: SqlClass::Prepared, sql: WAL_CHECKPOINT_SQL, reason: "" },
    SqlConst { name: "JOURNAL_DELETE_SQL", file: "schema.rs", class: SqlClass::Prepared, sql: JOURNAL_DELETE_SQL, reason: "" },
    SqlConst { name: "UPSERT_SETTING_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: UPSERT_SETTING_SQL, reason: "" },
    SqlConst { name: "SCOPE_HEAD_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: SCOPE_HEAD_SQL, reason: "" },
    SqlConst { name: "INSERT_SETTING_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: INSERT_SETTING_SQL, reason: "" },
    SqlConst { name: "SNAPSHOT_SETTINGS_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: SNAPSHOT_SETTINGS_SQL, reason: "" },
    SqlConst { name: "INSERT_SEED_REVISION_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: INSERT_SEED_REVISION_SQL, reason: "" },
    SqlConst { name: "INSERT_SCOPE_HEAD_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: INSERT_SCOPE_HEAD_SQL, reason: "" },
    SqlConst { name: "BOOL_SETTING_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: BOOL_SETTING_SQL, reason: "" },
    SqlConst { name: "DELETE_SETTING_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: DELETE_SETTING_SQL, reason: "" },
    SqlConst { name: "INSERT_REVISION_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: INSERT_REVISION_SQL, reason: "" },
    SqlConst { name: "ADVANCE_SCOPE_HEAD_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: ADVANCE_SCOPE_HEAD_SQL, reason: "" },
    SqlConst { name: "DELETE_SCOPE_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: DELETE_SCOPE_SQL, reason: "" },
    SqlConst { name: "INSERT_SETTING_ENFORCED_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: INSERT_SETTING_ENFORCED_SQL, reason: "" },
    SqlConst { name: "SETTINGS_BY_SCOPE_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: SETTINGS_BY_SCOPE_SQL, reason: "" },
    SqlConst { name: "SCOPE_HEAD_ID_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: SCOPE_HEAD_ID_SQL, reason: "" },
    SqlConst { name: "REVISION_BY_ID_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: REVISION_BY_ID_SQL, reason: "" },
    SqlConst { name: "ALL_REVISIONS_SQL", file: "settings.rs", class: SqlClass::Prepared, sql: ALL_REVISIONS_SQL, reason: "" },
    SqlConst { name: "USER_BY_ID_SQL", file: "users.rs", class: SqlClass::Prepared, sql: USER_BY_ID_SQL, reason: "" },
    SqlConst { name: "INSERT_USER_SQL", file: "users.rs", class: SqlClass::Prepared, sql: INSERT_USER_SQL, reason: "" },
    SqlConst { name: "USERS_BY_ROWID_SQL", file: "users.rs", class: SqlClass::Prepared, sql: USERS_BY_ROWID_SQL, reason: "" },
    SqlConst { name: "USER_COUNT_SQL", file: "users.rs", class: SqlClass::Prepared, sql: USER_COUNT_SQL, reason: "" },
    SqlConst { name: "NEXT_START_SEQ_SQL", file: "users.rs", class: SqlClass::Prepared, sql: NEXT_START_SEQ_SQL, reason: "" },
    SqlConst { name: "MARK_STARTED_SQL", file: "users.rs", class: SqlClass::Prepared, sql: MARK_STARTED_SQL, reason: "" },
    SqlConst { name: "START_READBACK_SQL", file: "users.rs", class: SqlClass::Prepared, sql: START_READBACK_SQL, reason: "" },
    SqlConst { name: "ROLE_BY_ID_SQL", file: "users.rs", class: SqlClass::Prepared, sql: ROLE_BY_ID_SQL, reason: "" },
    SqlConst { name: "RESET_PASSCODE_SQL", file: "users.rs", class: SqlClass::Prepared, sql: RESET_PASSCODE_SQL, reason: "" },
    SqlConst { name: "ADMIN_COUNT_SQL", file: "users.rs", class: SqlClass::Prepared, sql: ADMIN_COUNT_SQL, reason: "" },
    SqlConst { name: "SET_PASSCODE_SQL", file: "users.rs", class: SqlClass::Prepared, sql: SET_PASSCODE_SQL, reason: "" },
    SqlConst { name: "UPDATE_PASSCODE_SQL", file: "users.rs", class: SqlClass::Prepared, sql: UPDATE_PASSCODE_SQL, reason: "" },
    SqlConst { name: "UPDATE_PROFILE_SQL", file: "users.rs", class: SqlClass::Prepared, sql: UPDATE_PROFILE_SQL, reason: "" },
    SqlConst { name: "INSERT_ADMIN_SQL", file: "users.rs", class: SqlClass::Prepared, sql: INSERT_ADMIN_SQL, reason: "" },
    SqlConst { name: "ALLOW_SELF_SIGNUP_SQL", file: "users.rs", class: SqlClass::Prepared, sql: ALLOW_SELF_SIGNUP_SQL, reason: "" },
    SqlConst { name: "INSERT_SIGNUP_SQL", file: "users.rs", class: SqlClass::Prepared, sql: INSERT_SIGNUP_SQL, reason: "" },
    SqlConst { name: "DELETE_USER_SQL", file: "users.rs", class: SqlClass::Prepared, sql: DELETE_USER_SQL, reason: "" },
    SqlConst { name: "SET_ROLE_SQL", file: "users.rs", class: SqlClass::Prepared, sql: SET_ROLE_SQL, reason: "" },
    SqlConst { name: "INSERT_PENDING_CLEANUP_SQL", file: "cleanups.rs", class: SqlClass::Prepared, sql: INSERT_PENDING_CLEANUP_SQL, reason: "" },
    SqlConst { name: "PENDING_CLEANUPS_SQL", file: "cleanups.rs", class: SqlClass::Prepared, sql: PENDING_CLEANUPS_SQL, reason: "" },
    SqlConst { name: "DELETE_PENDING_CLEANUP_BY_ID_SQL", file: "cleanups.rs", class: SqlClass::Prepared, sql: DELETE_PENDING_CLEANUP_BY_ID_SQL, reason: "" },
    SqlConst { name: "DELETE_PENDING_CLEANUPS_FOR_PROFILE_SQL", file: "cleanups.rs", class: SqlClass::Prepared, sql: DELETE_PENDING_CLEANUPS_FOR_PROFILE_SQL, reason: "" },
];

fn production_regions() -> Vec<(&'static str, &'static str)> {
    vec![
        ("mod.rs", include_str!("mod.rs")),
        ("cleanups.rs", include_str!("cleanups.rs")),
        ("display.rs", include_str!("display.rs")),
        ("reset.rs", include_str!("reset.rs")),
        ("schema.rs", include_str!("schema.rs")),
        ("settings.rs", include_str!("settings.rs")),
        ("users.rs", include_str!("users.rs")),
    ]
}

fn declared_str_consts(region: &str) -> Vec<&str> {
    let mut names = Vec::new();
    for line in region.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]") {
            break;
        }
        let mut rest = trimmed;
        if let Some(stripped) = rest.strip_prefix("pub(") {
            let Some(close) = stripped.find(')') else {
                continue;
            };
            rest = stripped[close + 1..].trim_start();
        }
        let Some(rest) = rest.strip_prefix("const ") else {
            continue;
        };
        let Some(end) = rest.find(|c: char| c.is_whitespace() || c == ':') else {
            continue;
        };
        let name = &rest[..end];
        let after = rest[end..].trim_start();
        if !after.starts_with(':') {
            continue;
        }
        let ty = after[1..].trim_start();
        if ty.starts_with("&str") || ty.starts_with("&'static str") {
            names.push(name);
        }
    }
    names
}

#[test]
fn sql_constant_inventory_is_complete() {
    let inventory_names: std::collections::HashSet<&str> =
        INVENTORY.iter().map(|entry| entry.name).collect();
    let non_sql: std::collections::HashSet<&str> =
        NON_SQL_CONSTS.iter().map(|(name, _)| *name).collect();
    let mut scanned = std::collections::HashSet::new();
    for (file, region) in production_regions() {
        let names = declared_str_consts(region);
        assert!(
            !names.is_empty(),
            "the production region scan for {file} found no const declarations"
        );
        for name in names {
            let listed = inventory_names.contains(name) || non_sql.contains(name);
            assert!(
                listed,
                "{name} in {file} is missing from the SQL constant inventory"
            );
            scanned.insert(name);
        }
    }
    for entry in INVENTORY {
        assert!(
            scanned.contains(entry.name),
            "inventory entry {} is stale: no const declaration remains",
            entry.name
        );
    }
    for (file, region) in production_regions() {
        for api in [
            "prepare",
            "prepare_cached",
            "execute",
            "execute_batch",
            "query_row",
            "query_map",
        ] {
            let needle = format!(".{api}(");
            let mut from = 0;
            while let Some(pos) = region[from..].find(&needle) {
                let at = from + pos + needle.len();
                let after = region[at..].trim_start();
                assert!(
                    !(after.starts_with('"')
                        || after.starts_with("r\"")
                        || after.starts_with("r#")),
                    "inline SQL literal passed to .{api}() in {file}"
                );
                from = at;
            }
        }
    }
}

#[test]
fn every_prepared_sql_constant_prepares_on_a_fresh_database() {
    for entry in INVENTORY {
        if entry.class == SqlClass::Prepared {
            assert!(
                !entry.sql.trim().is_empty(),
                "{} in {} is classed Prepared but its sql value is empty",
                entry.name,
                entry.file
            );
        } else {
            assert!(
                !entry.reason.is_empty(),
                "{} in {} is excluded but carries no reason",
                entry.name,
                entry.file
            );
        }
    }
    let root = scratch("sql-inventory");
    let path = create_empty(&root);
    let connection = raw(&path);
    for entry in INVENTORY {
        if entry.class != SqlClass::Prepared {
            continue;
        }
        match connection.prepare(entry.sql) {
            Ok(statement) => drop(statement),
            Err(err) => panic!(
                "{} in {} failed to prepare on a fresh database: {err}",
                entry.name, entry.file
            ),
        }
    }
}
