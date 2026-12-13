use super::*;
use std::cell::RefCell;
use std::path::PathBuf;

thread_local! {
    static SEEN_FOREIGN_KEYS: RefCell<Vec<i64>> = const { RefCell::new(Vec::new()) };
}

fn scratch(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("nitropied-upgrade-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    root.join("toy.db")
}

fn database_at(path: &Path, version: i64) {
    let connection = Connection::open(path).expect("create");
    connection
        .execute_batch("CREATE TABLE seed (x INTEGER);")
        .expect("seed");
    connection
        .pragma_update(None, "user_version", version)
        .expect("version");
}

fn version_of(path: &Path) -> i64 {
    Connection::open(path)
        .expect("open")
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user_version")
}

fn rows_of_t(path: &Path) -> Vec<i64> {
    let connection = Connection::open(path).expect("open");
    let mut statement = connection
        .prepare("SELECT x FROM t ORDER BY x")
        .expect("prepare");
    let rows = statement
        .query_map([], |row| row.get(0))
        .expect("query")
        .collect::<Result<Vec<i64>, _>>()
        .expect("rows");
    rows
}

fn record_foreign_keys(transaction: &Transaction) -> Result<(), Refusal> {
    let enforced: i64 = transaction
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .expect("foreign_keys");
    SEEN_FOREIGN_KEYS.with(|seen| seen.borrow_mut().push(enforced));
    Ok(())
}

fn refuse_with_text(_: &Transaction) -> Result<(), Refusal> {
    Err(Refusal("the hook said no".to_string()))
}

const TOY: Plan = Plan {
    subject: "toy",
    oldest: 1,
    steps: &[
        Step {
            sql: "CREATE TABLE t (x INTEGER);",
            hook: Some(record_foreign_keys),
            foreign_keys: ForeignKeys::Enforced,
        },
        Step {
            sql: "INSERT INTO t VALUES (1);",
            hook: Some(record_foreign_keys),
            foreign_keys: ForeignKeys::Suspended,
        },
        Step {
            sql: "INSERT INTO t VALUES (2);",
            hook: Some(record_foreign_keys),
            foreign_keys: ForeignKeys::Enforced,
        },
    ],
};

const REFUSING_HOOK: Plan = Plan {
    subject: "toy",
    oldest: 1,
    steps: &[
        Step {
            sql: "CREATE TABLE t (x INTEGER);",
            hook: None,
            foreign_keys: ForeignKeys::Enforced,
        },
        Step {
            sql: "INSERT INTO t VALUES (1);",
            hook: Some(refuse_with_text),
            foreign_keys: ForeignKeys::Enforced,
        },
    ],
};

const BROKEN_SQL: Plan = Plan {
    subject: "toy",
    oldest: 1,
    steps: &[
        Step {
            sql: "CREATE TABLE t (x INTEGER);",
            hook: None,
            foreign_keys: ForeignKeys::Enforced,
        },
        Step {
            sql: "THIS IS NOT SQL;",
            hook: None,
            foreign_keys: ForeignKeys::Enforced,
        },
    ],
};

/// Runs the plan and returns the (version, user_version at call time) pairs
/// the backup callback saw, in call order.
fn upgrade_recording_backups(plan: &Plan, path: &Path) -> (Result<(), Refusal>, Vec<(i64, i64)>) {
    let calls = RefCell::new(Vec::new());
    let result = plan.upgrade(path, &|_, connection, version| {
        let stored: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("user_version");
        calls.borrow_mut().push((version, stored));
        Ok(())
    });
    (result, calls.into_inner())
}

#[test]
fn the_current_version_is_the_oldest_plus_one_per_step() {
    assert_eq!(TOY.current(), 4);
    assert_eq!(REFUSING_HOOK.current(), 3);
}

#[test]
fn a_missing_file_is_left_alone_without_a_backup() {
    let path = scratch("missing").with_file_name("absent.db");
    let (result, calls) = upgrade_recording_backups(&TOY, &path);
    result.expect("a missing file is a no-op");
    assert!(calls.is_empty());
    assert!(!path.exists());
}

#[test]
fn a_current_database_is_left_alone_without_a_backup() {
    let path = scratch("current");
    database_at(&path, 4);
    let (result, calls) = upgrade_recording_backups(&TOY, &path);
    result.expect("a current database is a no-op");
    assert!(calls.is_empty());
    assert_eq!(version_of(&path), 4);
}

#[test]
fn versions_outside_the_supported_range_are_refused_before_any_backup() {
    let too_old = scratch("too-old");
    database_at(&too_old, 0);
    let (result, calls) = upgrade_recording_backups(&TOY, &too_old);
    let error = result.expect_err("version 0 is unsupported");
    assert_eq!(
        error.0,
        "unsupported toy database version 0; cannot migrate to 4"
    );
    assert!(calls.is_empty());

    let newer = scratch("newer");
    database_at(&newer, 5);
    let (result, calls) = upgrade_recording_backups(&TOY, &newer);
    let error = result.expect_err("a newer database is unsupported");
    assert_eq!(
        error.0,
        "unsupported toy database version 5; cannot migrate to 4"
    );
    assert!(calls.is_empty());
    assert_eq!(version_of(&newer), 5);
}

#[test]
fn every_step_is_backed_up_before_it_runs_and_the_steps_run_in_order() {
    let path = scratch("full");
    database_at(&path, 1);
    SEEN_FOREIGN_KEYS.with(|seen| seen.borrow_mut().clear());
    let (result, calls) = upgrade_recording_backups(&TOY, &path);
    result.expect("upgrade");
    assert_eq!(calls, vec![(1, 1), (2, 2), (3, 3)]);
    assert_eq!(version_of(&path), 4);
    assert_eq!(rows_of_t(&path), vec![1, 2]);
}

#[test]
fn foreign_keys_are_off_only_for_the_suspended_step_and_on_again_after_it() {
    let path = scratch("foreign-keys");
    database_at(&path, 1);
    SEEN_FOREIGN_KEYS.with(|seen| seen.borrow_mut().clear());
    let (result, _) = upgrade_recording_backups(&TOY, &path);
    result.expect("upgrade");
    let seen = SEEN_FOREIGN_KEYS.with(|seen| seen.borrow().clone());
    assert_eq!(seen, vec![1, 0, 1]);
}

#[test]
fn an_upgrade_from_the_middle_runs_only_the_remaining_steps() {
    let path = scratch("middle");
    database_at(&path, 3);
    Connection::open(&path)
        .expect("open")
        .execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1);")
        .expect("earlier steps");
    SEEN_FOREIGN_KEYS.with(|seen| seen.borrow_mut().clear());
    let (result, calls) = upgrade_recording_backups(&TOY, &path);
    result.expect("upgrade");
    assert_eq!(calls, vec![(3, 3)]);
    assert_eq!(version_of(&path), 4);
    assert_eq!(rows_of_t(&path), vec![1, 2]);
    assert_eq!(
        SEEN_FOREIGN_KEYS.with(|seen| seen.borrow().clone()),
        vec![1]
    );
}

#[test]
fn a_failing_backup_stops_the_upgrade_before_its_step() {
    let path = scratch("backup-fails");
    database_at(&path, 1);
    let error = TOY
        .upgrade(&path, &|_, _, version| {
            if version == 2 {
                Err(Refusal("no space for the backup".to_string()))
            } else {
                Ok(())
            }
        })
        .expect_err("the backup of version 2 fails");
    assert_eq!(error.0, "no space for the backup");
    assert_eq!(version_of(&path), 2);
    assert!(rows_of_t(&path).is_empty());
}

#[test]
fn a_hook_refusal_keeps_its_text_and_rolls_its_step_back() {
    let path = scratch("hook-refuses");
    database_at(&path, 1);
    let (result, calls) = upgrade_recording_backups(&REFUSING_HOOK, &path);
    let error = result.expect_err("the hook refuses");
    assert_eq!(error.0, "the hook said no");
    assert_eq!(calls, vec![(1, 1), (2, 2)]);
    assert_eq!(version_of(&path), 2);
    assert!(rows_of_t(&path).is_empty());
}

#[test]
fn a_failing_step_collapses_to_one_message_naming_its_target_version() {
    let path = scratch("broken-sql");
    database_at(&path, 1);
    let (result, _) = upgrade_recording_backups(&BROKEN_SQL, &path);
    let error = result.expect_err("the step is not SQL");
    assert!(
        error.0.starts_with("cannot run the v3 schema migration: "),
        "{}",
        error.0
    );
    assert_eq!(version_of(&path), 2);
}
