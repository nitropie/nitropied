#[cfg(target_os = "linux")]
use super::super::tests::{bare_root, temp_supervisor, tree_paths, try_supervisor_at_mode};
use super::super::tests::{last, one_profile, state, two_profiles};
use super::*;
#[cfg(target_os = "linux")]
use crate::runner::RunnerHost;

#[cfg(target_os = "linux")]
#[test]
fn daemon_first_boot_creates_an_empty_database_without_touching_the_profiles_root() {
    use std::os::unix::fs::PermissionsExt;
    assert_ne!(sys::geteuid(), 0, "this test must not run as root");
    let root = bare_root("daemon-first-boot");
    let profiles = root.join("P");
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o000))
        .expect("make the profiles root unreadable");
    let mut daemon =
        try_supervisor_at_mode(&root, "daemon-first-boot", true, true).expect("daemon first boot");
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o750))
        .expect("restore the profiles root");
    let database = root.join("R").join("device.db");
    assert!(database.exists());
    let mode = std::fs::metadata(&database)
        .expect("database metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let value = daemon.session_next().expect("session next");
    assert_eq!(value["route"]["kind"], "onboarding");
    assert!(tree_paths(&profiles).is_empty());
    drop(daemon);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_first_boot_with_a_legacy_catalog_refuses() {
    let root = bare_root("daemon-legacy-layout");
    std::fs::write(root.join("R").join(crate::layout::LEGACY_CATALOG), b"{}")
        .expect("legacy catalog");
    let error = try_supervisor_at_mode(&root, "daemon-legacy-layout", true, true)
        .err()
        .expect("legacy layout refusal");
    assert!(
        error.0.contains("the device predates the device database"),
        "{:?}",
        error
    );
    assert!(!root.join("R").join("device.db").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_lost_database_indicators_refuse_without_creating() {
    for indicator in [
        "session-state.json",
        "last-profile.json",
        "device.db-wal",
        "device.db-shm",
        "device.db.v1-backup",
        "device.db.v3-backup",
    ] {
        let root = bare_root(&format!("daemon-lost-{indicator}"));
        std::fs::write(root.join("R").join(indicator), b"x").expect("indicator");
        let error = try_supervisor_at_mode(&root, "daemon-lost", true, true)
            .err()
            .expect("lost database refusal");
        assert!(
            error
                .0
                .contains("the device database is missing on an initialised device"),
            "{indicator}: {:?}",
            error
        );
        assert!(!root.join("R").join("device.db").exists(), "{indicator}");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_profiles_json_with_daemon_state_is_lost_not_legacy() {
    let root = bare_root("daemon-profiles-and-state");
    std::fs::write(root.join("R").join(crate::layout::LEGACY_CATALOG), b"{}")
        .expect("legacy catalog");
    std::fs::write(root.join("R").join(crate::layout::STATE_FILE), b"{}").expect("state");
    let error = try_supervisor_at_mode(&root, "daemon-profiles-and-state", true, true)
        .err()
        .expect("lost classification");
    assert!(
        error
            .0
            .contains("the device database is missing on an initialised device"),
        "{:?}",
        error
    );
    assert!(!error.0.contains("predates the device database"));
    assert!(!root.join("R").join("device.db").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_database_classification_does_not_read_the_profiles_root() {
    use std::os::unix::fs::PermissionsExt;
    assert_ne!(sys::geteuid(), 0, "this test must not run as root");
    for (tag, files, expected) in [
        ("fresh", vec![], None),
        ("legacy", vec!["profiles.json"], Some("predates")),
        ("lost", vec!["session-state.json"], Some("missing")),
    ] {
        let root = bare_root(&format!("daemon-no-read-{tag}"));
        for name in files {
            std::fs::write(root.join("R").join(name), b"{}").expect("marker file");
        }
        let profiles = root.join("P");
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o000))
            .expect("make the profiles root unreadable");
        let result = try_supervisor_at_mode(&root, "daemon-no-read", true, true);
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o750))
            .expect("restore the profiles root");
        match expected {
            None => {
                let daemon = result.expect("fresh daemon");
                assert!(root.join("R").join("device.db").exists());
                drop(daemon);
            }
            Some(text) => {
                let error = result.err().expect("classification refusal");
                assert!(error.0.contains(text), "{tag}: {:?}", error);
                assert!(!root.join("R").join("device.db").exists());
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_initialize_only_with_an_existing_database_changes_nothing() {
    let (seed, root) = temp_supervisor("daemon-init-existing");
    drop(seed);
    let path = root.join("R").join("device.db");
    let before = std::fs::read(&path).expect("database bytes");
    let outcome = crate::device::initialize_only(&root.join("R"), &[], "2026-12-01T00:00:00Z")
        .expect("initialize only");
    assert!(!outcome);
    assert_eq!(std::fs::read(&path).expect("database bytes"), before);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn recovery_table() {
    let boot = "boot-a";
    let id = "bbb35f7a-a579-4721-8510-2f777c27225a";
    for phase in ["starting", "running", "switching"] {
        match decide_initial_route(
            Some(&state(phase, boot)),
            Some(&last(id)),
            boot,
            &two_profiles(),
        ) {
            Recovery::Resume(found) => assert_eq!(found, id),
            _ => panic!("{phase} must resume the last profile"),
        }
    }
    assert!(matches!(
        decide_initial_route(
            Some(&state("stopped", boot)),
            Some(&last(id)),
            boot,
            &two_profiles(),
        ),
        Recovery::Chooser
    ));
    assert!(matches!(
        decide_initial_route(
            Some(&state("running", "other")),
            Some(&last(id)),
            boot,
            &two_profiles(),
        ),
        Recovery::Chooser
    ));
    assert!(matches!(
        decide_initial_route(Some(&state("running", boot)), None, boot, &two_profiles(),),
        Recovery::Chooser
    ));
    // Cold boot with one profile is resolved by the supervisor's
    // cold_boot(), not by the recovery table.
    assert!(matches!(
        decide_initial_route(None, None, boot, &one_profile(),),
        Recovery::Chooser
    ));
}

#[test]
fn unknown_last_profile_is_treated_as_absent() {
    let boot = "boot-a";
    let known = "aaa11111-1111-4111-8111-111111111111";
    let unknown = "ccc33333-3333-4333-8333-333333333333";
    match decide_initial_route(
        Some(&state("running", boot)),
        Some(&last(unknown)),
        boot,
        &two_profiles(),
    ) {
        Recovery::UnknownLast(found) => assert_eq!(found, unknown),
        _ => panic!("an unknown last profile must not be resumed"),
    }
    match decide_initial_route(
        Some(&state("running", boot)),
        Some(&last(known)),
        boot,
        &two_profiles(),
    ) {
        Recovery::Resume(found) => assert_eq!(found, known),
        _ => panic!("a known last profile must resume"),
    }
    match decide_initial_route(
        Some(&state("running", boot)),
        Some(&last(unknown)),
        boot,
        &one_profile(),
    ) {
        Recovery::UnknownLast(found) => assert_eq!(found, unknown),
        _ => panic!("an unknown last profile must not be resumed"),
    }
}

#[test]
fn failed_auto_start_moves_to_the_chooser() {
    let mut failed = HashSet::new();
    failed.insert("aaa11111-1111-4111-8111-111111111111".to_string());
    let failed_id = "aaa11111-1111-4111-8111-111111111111".to_string();
    let healthy = "bbb35f7a-a579-4721-8510-2f777c27225a".to_string();
    assert!(matches!(
        fallback_route(2, Route::Profile(failed_id.clone()), &failed),
        Some(Route::Chooser)
    ));
    // A single-profile appliance keeps the unresolved screen.
    assert!(fallback_route(1, Route::Profile(failed_id), &failed).is_none());
    // A healthy profile and a chooser route are unchanged.
    assert!(fallback_route(2, Route::Profile(healthy), &failed).is_none());
    assert!(fallback_route(2, Route::Chooser, &failed).is_none());
}
