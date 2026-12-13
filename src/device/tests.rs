use super::*;
use crate::domain::ROLE_ADMIN;
use crate::passcode;
use std::os::unix::fs::MetadataExt;
#[test]
fn create_publishes_with_the_daemon_primary_group() {
    let root = std::env::temp_dir().join(format!("nitropied-device-group-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");
    let path = root.join(FILE_NAME);
    crate::sys::LAST_LCHOWN.with(|slot| *slot.borrow_mut() = None);
    Device::create(&path, &[], &[], "2026-12-12T00:00:00Z").expect("create");
    let recorded = crate::sys::LAST_LCHOWN.with(|slot| *slot.borrow_mut());
    assert_eq!(
        recorded,
        Some((crate::sys::geteuid(), crate::sys::getegid()))
    );
    let metadata = std::fs::metadata(&path).expect("stat");
    assert_eq!(metadata.uid(), crate::sys::geteuid());
    assert_eq!(metadata.gid(), crate::sys::getegid());
    assert_eq!(metadata.mode() & 0o777, FILE_MODE);
    let _ = std::fs::remove_dir_all(&root);
}

pub(super) const USER_ID: &str = "22222222-2222-4222-8222-222222222222";
pub(super) const ADMIN_ID: &str = "11111111-1111-4111-8111-111111111111";
pub(super) const NOW: &str = "2026-12-01T00:00:00Z";

pub(super) fn scratch(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("nitropie-device-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

pub(super) fn seed(name: &str, kind: &str, value: &str) -> SettingValue {
    SettingValue {
        name: name.to_string(),
        kind: kind.to_string(),
        value: value.to_string(),
    }
}

pub(super) fn create_empty(root: &Path) -> PathBuf {
    let path = Device::path_for(root);
    Device::create(&path, &[seed("Theme", "string", "linear")], &[], NOW)
        .expect("create the device database");
    path
}

pub(super) fn raw(path: &Path) -> Connection {
    let connection = Connection::open(path).expect("raw connection");
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .expect("foreign keys");
    connection
}

#[test]
fn the_schema_is_versioned_wal_foreign_keyed_and_private() {
    let root = scratch("pragmas");
    let path = create_empty(&root);
    let device = Device::open(&path).expect("open");
    let connection = raw(&path);
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("user_version");
    assert_eq!(version, SCHEMA_VERSION);
    let journal: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("journal mode");
    assert_eq!(journal.to_lowercase(), "wal");
    let foreign_keys: i64 = connection
        .pragma_query_value(None, "foreign_keys", |row| row.get(0))
        .expect("foreign keys");
    assert_eq!(foreign_keys, 1);
    let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    // The mode is part of the threat model, not just the constant.
    assert_eq!(mode, 0o600);
    assert_eq!(FILE_MODE, 0o600);
    assert_eq!(path.parent(), Some(root.as_path()));
    assert!(!path.starts_with(root.join("profiles")));
    drop(device);
}

#[test]
fn opening_a_0640_database_heals_it_to_0600() {
    let root = scratch("mode-heal");
    let path = create_empty(&root);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
        .expect("widen the database");
    let device = Device::open(&path).expect("open");
    let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    drop(device);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn creation_is_atomic_and_refuses_to_replace_a_database() {
    let root = scratch("atomic");
    let path = create_empty(&root);
    let original = std::fs::read(&path).expect("read");
    let error = Device::create(&path, &[], &[], NOW).expect_err("a second create must refuse");
    assert!(error.0.contains("already exists"), "{}", error.0);
    assert_eq!(std::fs::read(&path).expect("read"), original);
    // The temporary sibling never survives.
    let leftovers: Vec<_> = std::fs::read_dir(&root)
        .expect("list")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".device.db")
        })
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // A refused row leaves no database behind at all.
    let other = root.join("refused").join(FILE_NAME);
    std::fs::create_dir_all(other.parent().expect("parent")).expect("dir");
    let invalid = NewUser {
        id: ADMIN_ID.to_string(),
        display_name: "Broken".to_string(),
        avatar_id: "dog".to_string(),
        role: ROLE_ADMIN.to_string(),
        passcode_hash: None,
        require_for_login: false,
        require_for_kiosk: false,
        must_set_password: false,
        created_at: NOW.to_string(),
    };
    assert!(Device::create(&other, &[], &[invalid], NOW).is_err());
    assert!(!other.exists(), "a refused creation must publish nothing");
}

pub(super) fn passcode_users() -> Vec<NewUser> {
    let mut admin = NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW);
    admin.must_set_password = false;
    admin.passcode_hash = Some(passcode::hash("123456").expect("hash"));
    let mut user = NewUser::imported_user(USER_ID, "Beta", "cat", NOW);
    user.passcode_hash = Some(passcode::hash("654321").expect("hash"));
    user.require_for_login = true;
    user.require_for_kiosk = true;
    vec![admin, user]
}
