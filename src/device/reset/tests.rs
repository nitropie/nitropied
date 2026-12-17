use super::*;
use crate::device::tests::raw;
use crate::device::tests::{passcode_users, scratch, seed, ADMIN_ID, NOW, USER_ID};
use crate::domain::SCOPE_DEFAULTS;

fn reset_temp_files(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root)
        .expect("read reset root")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            name.starts_with(".device.db.")
                && (name.ends_with(".reset")
                    || name.ends_with(".reset-wal")
                    || name.ends_with(".reset-shm"))
        })
        .collect()
}

fn create_marked_for_test(path: &Path) -> PathBuf {
    let root = path.parent().expect("root").to_path_buf();
    Device::create(path, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
    Device::reset_to_factory(
        path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
    )
    .expect("reset database");
    root
}

#[test]
fn factory_reset_is_atomic_and_marked() {
    let root = scratch("reset-atomic");
    let path = Device::path_for(&root);
    Device::create(&path, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
    Device::reset_to_factory(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
    )
    .expect("reset");
    for suffix in ["-wal", "-shm"] {
        assert!(
            !path.with_file_name(format!("device.db{suffix}")).exists(),
            "stale {suffix} must be gone"
        );
    }
    let result = Device::reset_to_factory_with(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
        |step| {
            if step == ResetStep::AfterRename {
                Err(Refusal("injected after rename".to_string()))
            } else {
                Ok(())
            }
        },
    );
    assert!(result.is_err());
    let device = Device::open(&path).expect("reopen");
    assert_eq!(
        device.pending_wipe().expect("post-rename marker"),
        Some("factory-reset".to_string())
    );
    assert_eq!(device.user_count().expect("users"), 0);
    assert_eq!(
        device.settings(SCOPE_DEFAULTS).expect("defaults")[0].value_text,
        "factory"
    );
    assert_eq!(
        device.pending_wipe().expect("marker"),
        Some("factory-reset".to_string())
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reset_fault_boundaries_never_leave_an_unmarked_database() {
    for injected in [
        ResetStep::BeforeBuild,
        ResetStep::AfterBuild,
        ResetStep::AfterCheckpoint,
        ResetStep::AfterUnlink,
        ResetStep::AfterRename,
    ] {
        let root = scratch(&format!("reset-fault-{injected:?}"));
        let path = Device::path_for(&root);
        Device::create(&path, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
        let result = Device::reset_to_factory_with(
            &path,
            &[seed("Theme", "string", "factory")],
            NOW,
            Some("factory-reset"),
            |step| {
                if step == injected {
                    Err(Refusal("injected reset fault".to_string()))
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_err(), "{injected:?} must fail");
        assert!(path.exists(), "a database must always exist");
        assert!(
            reset_temp_files(&root).is_empty(),
            "{injected:?} leaves no reset temp behind"
        );
        if matches!(injected, ResetStep::AfterUnlink | ResetStep::AfterRename) {
            assert!(
                !path.with_file_name("device.db-wal").exists(),
                "{injected:?} leaves no stale -wal"
            );
            assert!(
                !path.with_file_name("device.db-shm").exists(),
                "{injected:?} leaves no stale -shm"
            );
        }
        let device = Device::open(&path).expect("database opens");
        if injected == ResetStep::AfterRename {
            assert_eq!(device.user_count().expect("users"), 0);
            assert_eq!(
                device.settings(SCOPE_DEFAULTS).expect("defaults")[0].value_text,
                "factory"
            );
            assert_eq!(
                device.pending_wipe().expect("marker"),
                Some("factory-reset".to_string())
            );
        } else {
            assert_eq!(
                device.settings(SCOPE_DEFAULTS).expect("defaults")[0].value_text,
                "old"
            );
            assert_eq!(device.pending_wipe().expect("marker"), None);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn stale_wal_and_shm_are_never_applied() {
    let root = scratch("reset-stale-journal");
    let path = Device::path_for(&root);
    Device::create(&path, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
    let wal = path.with_file_name("device.db-wal");
    let shm = path.with_file_name("device.db-shm");
    let reset = Device::reset_to_factory_with(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
        |step| {
            if step == ResetStep::AfterCheckpoint {
                std::fs::write(&wal, b"stale wal for the old database")
                    .map_err(|err| Refusal(format!("cannot plant wal: {err}")))?;
                std::fs::write(&shm, b"stale shm for the old database")
                    .map_err(|err| Refusal(format!("cannot plant shm: {err}")))?;
            }
            Ok(())
        },
    );
    reset.expect("reset removes the planted journals");
    assert!(!wal.exists(), "stale -wal must be unlinked");
    assert!(!shm.exists(), "stale -shm must be unlinked");
    let connection = raw(&path);
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("integrity");
    assert_eq!(integrity, "ok");
    drop(connection);
    let device = Device::open(&path).expect("reopen");
    assert_eq!(
        device.settings(SCOPE_DEFAULTS).expect("defaults")[0].value_text,
        "factory"
    );
    assert_eq!(
        device.pending_wipe().expect("marker"),
        Some("factory-reset".to_string())
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn stale_reset_temp_files_are_removed_by_the_next_reset() {
    let root = scratch("reset-stale-temp");
    let path = Device::path_for(&root);
    Device::create(&path, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
    for suffix in ["reset", "reset-wal", "reset-shm"] {
        std::fs::write(root.join(format!(".device.db.deadbeef.{suffix}")), b"stale")
            .expect("stale temp");
    }
    assert_eq!(reset_temp_files(&root).len(), 3);
    Device::reset_to_factory(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
    )
    .expect("reset");
    assert!(reset_temp_files(&root).is_empty());
    let device = Device::open(&path).expect("reopen");
    assert_eq!(
        device.pending_wipe().expect("marker"),
        Some("factory-reset".to_string())
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pending_wipe_is_read_from_the_database_every_call() {
    let root = scratch("marker-fresh-read");
    let path = Device::path_for(&root);
    create_marked_for_test(&path);
    let reader = Device::open(&path).expect("reader");
    assert_eq!(
        reader.pending_wipe().expect("first read"),
        Some("factory-reset".to_string())
    );
    let writer = raw(&path);
    writer
        .execute(
            "DELETE FROM device_state WHERE key = ?1",
            params![PENDING_WIPE_KEY],
        )
        .expect("clear through second connection");
    assert_eq!(reader.pending_wipe().expect("second read"), None);
    writer
        .execute(
            "INSERT INTO device_state (key, value_text) VALUES (?1, 'again')",
            params![PENDING_WIPE_KEY],
        )
        .expect("set through second connection");
    assert_eq!(
        reader.pending_wipe().expect("third read"),
        Some("again".to_string())
    );
    writer
        .execute(
            "DELETE FROM device_state WHERE key = ?1",
            params![PENDING_WIPE_KEY],
        )
        .expect("clear again");
    assert_eq!(reader.pending_wipe().expect("fourth read"), None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_busy_reader_blocks_the_checkpoint_and_preserves_committed_wal_data() {
    let root = scratch("reset-busy-reader");
    let path = Device::path_for(&root);
    Device::create(&path, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
    let configured = Device::open(&path).expect("configure WAL");
    drop(configured);
    let reader =
        Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).expect("reader");
    reader.execute_batch("BEGIN").expect("reader snapshot");
    let before: String = reader
        .query_row(
            "SELECT value_text FROM global_settings WHERE scope = 'defaults' AND key = 'Theme'",
            [],
            |row| row.get(0),
        )
        .expect("old snapshot value");
    assert_eq!(before, "old");
    let writer =
        Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).expect("writer");
    writer
        .execute(
            "UPDATE global_settings SET value_text = ?1 WHERE scope = 'defaults' AND key = 'Theme'",
            params!["latest"],
        )
        .expect("commit latest");
    let snapshot: String = reader
        .query_row(
            "SELECT value_text FROM global_settings WHERE scope = 'defaults' AND key = 'Theme'",
            [],
            |row| row.get(0),
        )
        .expect("reader snapshot value");
    assert_eq!(snapshot, "old", "the reader keeps its old snapshot");

    let error = Device::reset_to_factory(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
    )
    .expect_err("a busy checkpoint must fail closed");
    assert_eq!(
        error.0,
        format!("cannot checkpoint {}: database is locked", path.display())
    );
    assert!(
        reset_temp_files(&root).is_empty(),
        "the failed reset leaves no temp behind"
    );

    let preserved = Device::open(&path).expect("reopen the preserved database");
    assert_eq!(
        preserved.settings(SCOPE_DEFAULTS).expect("settings")[0].value_text,
        "latest",
        "the latest committed WAL data must survive the failed reset"
    );
    assert_eq!(preserved.pending_wipe().expect("marker"), None);
    drop(preserved);

    reader.execute_batch("ROLLBACK").expect("release reader");
    drop(reader);
    drop(writer);
    Device::reset_to_factory(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
    )
    .expect("retry succeeds after the reader closes");
    let factory = Device::open(&path).expect("factory database");
    assert_eq!(
        factory.settings(SCOPE_DEFAULTS).expect("settings")[0].value_text,
        "factory"
    );
    assert_eq!(
        factory.pending_wipe().expect("marker"),
        Some("factory-reset".to_string())
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn checkpointed_wal_data_survives_faults_around_unlink_and_rename() {
    for injected in [
        ResetStep::AfterCheckpoint,
        ResetStep::AfterUnlink,
        ResetStep::AfterRename,
    ] {
        let base = scratch(&format!("reset-wal-fault-{injected:?}"));
        let source_root = base.join("source");
        std::fs::create_dir_all(&source_root).expect("source root");
        let source = Device::path_for(&source_root);
        Device::create(&source, &[seed("Theme", "string", "old")], &[], NOW).expect("old database");
        let configured = Device::open(&source).expect("configure WAL");
        drop(configured);
        let writer = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .expect("writer");
        writer
            .execute(
                "UPDATE global_settings SET value_text = ?1 WHERE scope = 'defaults' AND key = 'Theme'",
                params!["latest"],
            )
            .expect("commit latest into the WAL");
        let target_root = base.join("target");
        std::fs::create_dir_all(&target_root).expect("target root");
        let path = Device::path_for(&target_root);
        std::fs::copy(&source, &path).expect("copy database");
        std::fs::copy(
            source.with_file_name("device.db-wal"),
            path.with_file_name("device.db-wal"),
        )
        .expect("copy wal");
        std::fs::copy(
            source.with_file_name("device.db-shm"),
            path.with_file_name("device.db-shm"),
        )
        .expect("copy shm");
        drop(writer);

        let result = Device::reset_to_factory_with(
            &path,
            &[seed("Theme", "string", "factory")],
            NOW,
            Some("factory-reset"),
            |step| {
                if step == injected {
                    Err(Refusal("injected reset fault".to_string()))
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_err(), "{injected:?} must fail");
        assert!(
            reset_temp_files(&target_root).is_empty(),
            "{injected:?} leaves no reset temp behind"
        );
        let device = Device::open(&path).expect("database opens");
        if injected == ResetStep::AfterRename {
            assert_eq!(
                device.settings(SCOPE_DEFAULTS).expect("settings")[0].value_text,
                "factory",
                "{injected:?} publishes the complete factory database"
            );
            assert_eq!(
                device.pending_wipe().expect("marker"),
                Some("factory-reset".to_string()),
                "{injected:?} keeps the pending marker"
            );
        } else {
            assert_eq!(
                device.settings(SCOPE_DEFAULTS).expect("settings")[0].value_text,
                "latest",
                "{injected:?} preserves the checkpointed committed WAL data"
            );
            assert_eq!(device.pending_wipe().expect("marker"), None);
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[test]
fn factory_reset_discards_pending_profile_cleanups_and_keeps_the_marker() {
    let root = scratch("reset-pending-cleanups");
    let path = Device::path_for(&root);
    Device::create(
        &path,
        &[seed("Theme", "string", "old")],
        &passcode_users(),
        NOW,
    )
    .expect("old database");
    let mut device = Device::open(&path).expect("open old");
    device
        .delete_user(ADMIN_ID, USER_ID, "2026-12-01T00:00:01Z")
        .expect("queue the profile cleanup");
    assert_eq!(device.pending_profile_cleanups().expect("cleanup").len(), 1);
    drop(device);

    Device::reset_to_factory(
        &path,
        &[seed("Theme", "string", "factory")],
        NOW,
        Some("factory-reset"),
    )
    .expect("factory reset");

    let fresh = Device::open(&path).expect("open fresh");
    assert_eq!(
        fresh.pending_profile_cleanups().expect("cleanups dropped"),
        Vec::new()
    );
    assert_eq!(fresh.user_count().expect("users"), 0);
    assert_eq!(
        fresh.pending_wipe().expect("marker"),
        Some("factory-reset".to_string())
    );
    assert_eq!(
        fresh.settings(SCOPE_DEFAULTS).expect("defaults")[0].value_text,
        "factory"
    );
    drop(fresh);
    let connection = raw(&path);
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("version");
    assert_eq!(version, crate::device::SCHEMA_VERSION);
    let _ = std::fs::remove_dir_all(&root);
}
