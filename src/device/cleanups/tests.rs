use crate::device::tests::{passcode_users, raw, scratch, ADMIN_ID, NOW, USER_ID};
use crate::device::Device;
use rusqlite::params;

#[test]
fn delete_user_records_cleanup_atomically_and_reloads_after_reopen() {
    let root = scratch("cleanup-delete");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let mut device = Device::open(&path).expect("open");
    let now = "2026-12-01T01:02:03Z";
    device
        .delete_user(ADMIN_ID, USER_ID, now)
        .expect("delete user");
    assert!(device.user_by_id(USER_ID).expect("read").is_none());
    let pending = device.pending_profile_cleanups().expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile_id, USER_ID);
    drop(device);

    let connection = raw(&path);
    let row: (i64, String, String) = connection
        .query_row(
            "SELECT id, profile_id, created_at FROM pending_profile_cleanups",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("pending row");
    assert_eq!(row, (pending[0].id, USER_ID.to_string(), now.to_string()));
    drop(connection);

    let reopened = Device::open(&path).expect("reopen");
    assert_eq!(
        reopened.pending_profile_cleanups().expect("pending"),
        pending
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn failed_delete_rolls_back_the_profile_and_the_cleanup_intent() {
    let root = scratch("cleanup-rollback");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let connection = raw(&path);
    connection
        .execute_batch(
            "CREATE TRIGGER fail_cleanup_insert BEFORE INSERT ON pending_profile_cleanups
             BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END;",
        )
        .expect("trigger");
    drop(connection);

    let mut device = Device::open(&path).expect("open");
    let error = device
        .delete_user(ADMIN_ID, USER_ID, NOW)
        .expect_err("the planted failure must roll back the deletion");
    assert!(
        error.0.contains("cannot record the profile cleanup") || error.0.contains("injected"),
        "unexpected refusal: {}",
        error.0
    );
    assert!(
        device.user_by_id(USER_ID).expect("read").is_some(),
        "the failed transaction must keep the user row"
    );
    let connection = raw(&path);
    let queued: i64 = connection
        .query_row("SELECT COUNT(*) FROM pending_profile_cleanups", [], |row| {
            row.get(0)
        })
        .expect("cleanup count");
    assert_eq!(queued, 0, "no cleanup row may commit with the failure");
    connection
        .execute("DROP TRIGGER fail_cleanup_insert", [])
        .expect("drop trigger");
    drop(connection);

    device
        .delete_user(ADMIN_ID, USER_ID, NOW)
        .expect("retry succeeds");
    assert!(device.user_by_id(USER_ID).expect("read").is_none());
    assert_eq!(device.pending_profile_cleanups().expect("pending").len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn create_admin_clears_a_stale_cleanup_row_for_the_new_id() {
    let root = scratch("cleanup-create-admin");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &[], NOW).expect("create");
    let connection = raw(&path);
    connection
        .execute_batch(
            "CREATE TRIGGER plant_stale_admin AFTER INSERT ON users
             BEGIN
                 INSERT INTO pending_profile_cleanups (profile_id, created_at)
                 VALUES (NEW.id, 'stale');
             END;",
        )
        .expect("trigger");
    drop(connection);

    let mut device = Device::open(&path).expect("open");
    let admin = device
        .create_admin("Ada", "dog", "123456", NOW)
        .expect("create admin");
    let connection = raw(&path);
    let stale: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pending_profile_cleanups WHERE profile_id = ?1",
            params![admin.id],
            |row| row.get(0),
        )
        .expect("stale count");
    assert_eq!(stale, 0, "create_admin must delete the stale cleanup row");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn create_user_clears_only_the_stale_cleanup_row_for_the_new_id() {
    let root = scratch("cleanup-create-user");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &[], NOW).expect("create");
    let mut device = Device::open(&path).expect("open");
    device
        .create_admin("Ada", "dog", "123456", NOW)
        .expect("create admin");
    let surviving = "33333333-3333-4333-8333-333333333333";
    let connection = raw(&path);
    connection
        .execute(
            "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, ?2)",
            params![surviving, NOW],
        )
        .expect("unrelated cleanup");
    connection
        .execute_batch(
            "CREATE TRIGGER plant_stale_user AFTER INSERT ON users
             WHEN NEW.display_name = 'Recreated'
             BEGIN
                 INSERT INTO pending_profile_cleanups (profile_id, created_at)
                 VALUES (NEW.id, 'stale');
             END;",
        )
        .expect("trigger");
    drop(connection);

    let user = device
        .create_user("Recreated", "cat", Some("123456"), NOW)
        .expect("create user");
    let connection = raw(&path);
    let remaining: Vec<(i64, String)> = {
        let mut statement = connection
            .prepare("SELECT id, profile_id FROM pending_profile_cleanups ORDER BY id")
            .expect("prepare");
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("rows");
        rows.collect::<Result<Vec<_>, _>>().expect("collect")
    };
    assert_eq!(remaining.len(), 1, "the stale row must be gone");
    assert_eq!(remaining[0].1, surviving);
    assert_ne!(remaining[0].1, user.id);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pending_cleanups_filter_profiles_still_in_users() {
    let root = scratch("cleanup-active-filter");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let connection = raw(&path);
    for id in [ADMIN_ID, USER_ID] {
        connection
            .execute(
                "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, ?2)",
                params![id, NOW],
            )
            .expect("stale row");
    }
    let device = Device::open(&path).expect("open");
    assert!(
        device
            .pending_profile_cleanups()
            .expect("pending")
            .is_empty(),
        "active profiles must never be delivered for cleanup"
    );
    let invalid = "../escape";
    connection
        .execute(
            "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, ?2)",
            params![invalid, NOW],
        )
        .expect("invalid row");
    let pending = device.pending_profile_cleanups().expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile_id, invalid);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn acknowledge_deletes_only_delivered_ids_and_keeps_later_rows() {
    let root = scratch("cleanup-ack-batch");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let mut device = Device::open(&path).expect("open");
    device
        .delete_user(ADMIN_ID, USER_ID, NOW)
        .expect("delete user");
    let later = "33333333-3333-4333-8333-333333333333";
    let connection = raw(&path);
    connection
        .execute(
            "INSERT INTO pending_profile_cleanups (profile_id, created_at) VALUES (?1, ?2)",
            params![later, "later"],
        )
        .expect("later cleanup");
    drop(connection);

    let pending = device.pending_profile_cleanups().expect("pending");
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].profile_id, USER_ID);
    assert_eq!(pending[1].profile_id, later);

    device
        .acknowledge_profile_cleanups(&[pending[0].id])
        .expect("acknowledge first batch");
    let left = device.pending_profile_cleanups().expect("pending");
    assert_eq!(left, vec![pending[1].clone()]);
    device
        .acknowledge_profile_cleanups(&[pending[0].id])
        .expect("duplicate acknowledgement is idempotent");
    assert_eq!(device.pending_profile_cleanups().expect("pending"), left);
    device
        .acknowledge_profile_cleanups(&[pending[1].id])
        .expect("acknowledge remaining");
    assert!(device
        .pending_profile_cleanups()
        .expect("pending")
        .is_empty());
    let _ = std::fs::remove_dir_all(&root);
}
