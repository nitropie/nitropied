use super::*;
use crate::device::tests::{create_empty, raw, scratch};

fn stored(output: &str, mode: &str, by: &str) -> StoredDisplay {
    StoredDisplay {
        output: output.to_string(),
        mode: mode.to_string(),
        updated_by: by.to_string(),
        updated_at: "2026-12-02T10:00:00Z".to_string(),
    }
}

#[test]
fn a_fresh_database_has_no_display_selection() {
    let root = scratch("display-empty");
    let path = create_empty(&root);
    assert_eq!(Device::open(&path).unwrap().display_config().unwrap(), None);
    assert_eq!(DeviceDisplayStore::new(path).load().unwrap(), None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_saved_selection_round_trips_through_a_reopened_database() {
    let root = scratch("display-roundtrip");
    let path = create_empty(&root);
    let selection = stored("HDMI-A-1", "1920x1080@60.00", "operator");
    DeviceDisplayStore::new(path.clone())
        .save(&selection)
        .unwrap();
    assert_eq!(
        DeviceDisplayStore::new(path).load().unwrap(),
        Some(selection)
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn saving_again_replaces_the_single_row() {
    let root = scratch("display-upsert");
    let path = create_empty(&root);
    let store = DeviceDisplayStore::new(path.clone());
    store
        .save(&stored("HDMI-A-1", "1920x1080@60.00", "operator"))
        .unwrap();
    let second = stored("HDMI-A-2", "1280x720@50.00", "admin-1");
    store.save(&second).unwrap();
    assert_eq!(store.load().unwrap(), Some(second));
    let rows: i64 = raw(&path)
        .query_row("SELECT COUNT(*) FROM display_config", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_table_refuses_a_second_row() {
    let root = scratch("display-check");
    let path = create_empty(&root);
    let err = raw(&path)
        .execute(
            "INSERT INTO display_config (id, output, mode, updated_by, updated_at)
             VALUES (2, 'a', 'b', 'c', 'd')",
            [],
        )
        .expect_err("only id 1 is allowed");
    assert!(err.to_string().contains("CHECK"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn an_unreadable_database_is_an_error_not_an_empty_selection() {
    let root = scratch("display-missing");
    let store = DeviceDisplayStore::new(root.join("absent").join("device.db"));
    assert!(store.load().is_err());
    assert!(store
        .save(&stored("HDMI-A-1", "1920x1080@60.00", "operator"))
        .is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_database_without_the_table_is_refused_when_read() {
    let root = scratch("display-notable");
    let path = create_empty(&root);
    raw(&path).execute("DROP TABLE display_config", []).unwrap();
    let err = Device::open(&path).err();
    assert!(err.is_some(), "verify_schema must notice the missing table");
    let _ = std::fs::remove_dir_all(&root);
}
