use super::*;
use crate::device::tests::{passcode_users, scratch, seed, ADMIN_ID, NOW, USER_ID};
use crate::domain::SCOPE_DEFAULTS;
use crate::passcode;

#[test]
fn profile_starts_assign_a_strictly_monotonic_usage_sequence() {
    let root = scratch("usage");
    let path = Device::path_for(&root);
    let users = [
        NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW),
        NewUser::imported_user(USER_ID, "Beta", "cat", NOW),
    ];
    Device::create(&path, &[], &users, NOW).expect("create");
    let mut device = Device::open(&path).expect("open");
    assert_eq!(
        device
            .mark_profile_started(ADMIN_ID, "2026-12-01T01:00:00Z")
            .expect("start admin"),
        1
    );
    assert_eq!(
        device
            .mark_profile_started(USER_ID, "2026-12-01T02:00:00Z")
            .expect("start user"),
        2
    );
    assert_eq!(
        device
            .mark_profile_started(ADMIN_ID, "2026-12-01T03:00:00Z")
            .expect("restart admin"),
        3
    );
    let rows = device.users().expect("users");
    let admin = rows.iter().find(|row| row.id == ADMIN_ID).expect("admin");
    let user = rows.iter().find(|row| row.id == USER_ID).expect("user");
    assert_eq!(admin.last_used_seq, 3);
    assert_eq!(admin.last_used_at.as_deref(), Some("2026-12-01T03:00:00Z"));
    assert_eq!(user.last_used_seq, 2);
    assert_eq!(user.last_used_at.as_deref(), Some("2026-12-01T02:00:00Z"));
    assert!(device
        .mark_profile_started("not-a-profile", "2026-12-01T04:00:00Z")
        .is_err());
    assert!(device
        .mark_profile_started("00000000-0000-4000-8000-000000000000", NOW)
        .is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reset_password_writes_the_authoritative_state_and_reads_it_back() {
    let root = scratch("reset");
    let path = Device::path_for(&root);
    Device::create(
        &path,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    )
    .expect("create");
    {
        let mut device = Device::open(&path).expect("open");
        let found = device.find_user("Alpha").expect("admin by name");
        assert!(found.is_admin());
        let ack = device.reset_password(&found.id).expect("reset the admin");
        assert_eq!(ack.profile_id, ADMIN_ID);
        assert_eq!(ack.role, ROLE_ADMIN);
        assert!(ack.require_for_login);
        assert!(!ack.require_for_kiosk);
        assert!(ack.must_set_password);
        assert!(ack.passcode_hash.is_none());

        let found = device.find_user(USER_ID).expect("user by id");
        assert!(!found.is_admin());
        let ack = device.reset_password(&found.id).expect("reset the user");
        assert_eq!(ack.role, ROLE_USER);
        assert!(!ack.require_for_login);
        assert!(!ack.require_for_kiosk);
        assert!(!ack.must_set_password);
        assert!(ack.passcode_hash.is_none());
    }
    // A new connection sees the committed state, not a cached value.
    let device = Device::open(&path).expect("reopen");
    let admin = device.user_by_id(ADMIN_ID).expect("read").expect("admin");
    assert!(admin.passcode_hash.is_none());
    assert!(admin.require_for_login);
    assert!(!admin.require_for_kiosk);
    assert!(admin.must_set_password);
    let user = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(user.passcode_hash.is_none());
    assert!(!user.require_for_login);
    assert!(!user.require_for_kiosk);
    assert!(!user.must_set_password);
    // Settings are untouched by a password reset.
    assert_eq!(device.settings(SCOPE_DEFAULTS).expect("seeds").len(), 1);
}

#[test]
fn update_passcode_commits_the_state_and_refuses_invariants() {
    let root = scratch("update-passcode");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let mut device = Device::open(&path).expect("open");

    // A new passcode keeps the existing flags and clears a pending
    // first-login setup only when digits were supplied.
    let committed = device
        .update_passcode(
            USER_ID,
            &PasscodeUpdate {
                passcode: Some("112233"),
                clear: false,
                require_for_login: None,
                require_for_kiosk: None,
            },
        )
        .expect("replace the passcode");
    assert!(!committed.must_set_password);
    assert!(committed.require_for_login);
    assert!(committed.require_for_kiosk);
    assert!(passcode::verify(
        committed.passcode_hash.as_deref().expect("hash"),
        "112233"
    ));

    // A user can turn the login requirement off and on without losing the
    // hash or the kiosk requirement. The admin lock is a role rule, not a
    // general store invariant.
    let login_off = device
        .update_passcode(
            USER_ID,
            &PasscodeUpdate {
                passcode: None,
                clear: false,
                require_for_login: Some(false),
                require_for_kiosk: None,
            },
        )
        .expect("turn login off");
    assert!(!login_off.require_for_login);
    assert!(login_off.require_for_kiosk);
    assert!(login_off.passcode_hash.is_some());
    let login_on = device
        .update_passcode(
            USER_ID,
            &PasscodeUpdate {
                passcode: None,
                clear: false,
                require_for_login: Some(true),
                require_for_kiosk: None,
            },
        )
        .expect("turn login on");
    assert!(login_on.require_for_login);
    assert!(login_on.require_for_kiosk);
    assert!(login_on.passcode_hash.is_some());

    // A flag-only change keeps the hash and reports the new state.
    let committed = device
        .update_passcode(
            USER_ID,
            &PasscodeUpdate {
                passcode: None,
                clear: false,
                require_for_login: None,
                require_for_kiosk: Some(false),
            },
        )
        .expect("turn the kiosk gate off");
    assert!(!committed.require_for_kiosk);
    assert!(committed.require_for_login);
    assert!(committed.passcode_hash.is_some());

    // Replaying the committed state is refused: no silent rebuilds.
    let again = device.update_passcode(
        USER_ID,
        &PasscodeUpdate {
            passcode: None,
            clear: false,
            require_for_login: None,
            require_for_kiosk: Some(false),
        },
    );
    let again = again.expect_err("no-op");
    assert!(again.0.contains("would not change"), "{}", again.0);

    // Clearing wipes the hash and both requirement flags.
    let cleared = device
        .update_passcode(
            USER_ID,
            &PasscodeUpdate {
                passcode: None,
                clear: true,
                require_for_login: None,
                require_for_kiosk: None,
            },
        )
        .expect("clear the passcode");
    assert!(cleared.passcode_hash.is_none());
    assert!(!cleared.require_for_login);
    assert!(!cleared.require_for_kiosk);
    assert!(!cleared.must_set_password);

    // Requiring either gate without a hash is refused.
    let kiosk = device.update_passcode(
        USER_ID,
        &PasscodeUpdate {
            passcode: None,
            clear: false,
            require_for_login: None,
            require_for_kiosk: Some(true),
        },
    );
    let kiosk = kiosk.expect_err("kiosk needs a hash");
    assert!(kiosk.0.contains("kiosk"), "{}", kiosk.0);
    let login = device.update_passcode(
        USER_ID,
        &PasscodeUpdate {
            passcode: None,
            clear: false,
            require_for_login: Some(true),
            require_for_kiosk: None,
        },
    );
    let login = login.expect_err("login needs a hash");
    assert!(login.0.contains("login"), "{}", login.0);

    // The admin login requirement cannot be cleared or disabled.
    let admin_clear = device.update_passcode(
        ADMIN_ID,
        &PasscodeUpdate {
            passcode: None,
            clear: true,
            require_for_login: None,
            require_for_kiosk: None,
        },
    );
    let admin_clear = admin_clear.expect_err("admin clear");
    assert!(admin_clear.0.contains("admin"), "{}", admin_clear.0);
    let admin_login_off = device.update_passcode(
        ADMIN_ID,
        &PasscodeUpdate {
            passcode: None,
            clear: false,
            require_for_login: Some(false),
            require_for_kiosk: None,
        },
    );
    let admin_login_off = admin_login_off.expect_err("admin login off");
    assert!(admin_login_off.0.contains("admin"), "{}", admin_login_off.0);

    // Non-digits never reach the hash.
    let invalid = device.update_passcode(
        USER_ID,
        &PasscodeUpdate {
            passcode: Some("12ab"),
            clear: false,
            require_for_login: None,
            require_for_kiosk: None,
        },
    );
    let invalid = invalid.expect_err("digits only");
    assert!(invalid.0.contains("digits"), "{}", invalid.0);

    // A new connection sees the committed state.
    drop(device);
    let device = Device::open(&path).expect("reopen");
    let user = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(user.passcode_hash.is_none());
    assert!(!user.require_for_login);
    assert!(!user.require_for_kiosk);
}

#[test]
fn update_profile_commits_name_and_avatar_and_refuses_no_ops() {
    let root = scratch("update-profile");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let mut device = Device::open(&path).expect("open");

    let renamed = device
        .update_profile(USER_ID, Some("Renamed"), None)
        .expect("rename");
    assert_eq!(renamed.display_name, "Renamed");
    assert_eq!(renamed.avatar_id, "cat", "the avatar is preserved");
    assert!(renamed.require_for_login);
    assert!(renamed.passcode_hash.is_some());

    let reavatared = device
        .update_profile(USER_ID, None, Some("dog"))
        .expect("change the avatar");
    assert_eq!(reavatared.display_name, "Renamed");
    assert_eq!(reavatared.avatar_id, "dog");

    let both = device
        .update_profile(USER_ID, Some("Gamma"), Some("fox"))
        .expect("change both");
    assert_eq!(both.display_name, "Gamma");
    assert_eq!(both.avatar_id, "fox");
    // The committed name is the same name the CLI resolves by.
    let by_name = device
        .find_user("Gamma")
        .expect("find by the committed name");
    assert_eq!(by_name.id, USER_ID);

    // Nothing to change, an empty field, and invalid values are refused.
    assert!(device
        .update_profile(USER_ID, Some("Gamma"), None)
        .expect_err("no-op")
        .0
        .contains("would not change"));
    assert!(device
        .update_profile(USER_ID, None, None)
        .expect_err("no fields")
        .0
        .contains("no profile change"));
    assert!(device
        .update_profile(USER_ID, Some(" leading"), None)
        .expect_err("invalid name")
        .0
        .contains("display name"));
    assert!(device
        .update_profile(USER_ID, None, Some("Not An Avatar"))
        .expect_err("invalid avatar")
        .0
        .contains("avatar"));

    drop(device);
    let device = Device::open(&path).expect("reopen");
    let user = device.user_by_id(USER_ID).expect("read").expect("user");
    assert_eq!(user.display_name, "Gamma");
    assert_eq!(user.avatar_id, "fox");
}

#[test]
fn lookup_refuses_unknown_and_ambiguous_identifiers() {
    let root = scratch("lookup");
    let path = Device::path_for(&root);
    let mut second = NewUser::imported_user(USER_ID, "Alpha", "cat", NOW);
    second.id = USER_ID.to_string();
    let users = vec![
        NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW),
        second,
    ];
    Device::create(&path, &[], &users, NOW).expect("create");
    let device = Device::open(&path).expect("open");
    assert_eq!(device.user_count().expect("count"), 2);
    // The id wins even when a name is shared.
    let by_id = device.find_user(USER_ID).expect("by id");
    assert_eq!(by_id.id, USER_ID);
    let ambiguous = device.find_user("Alpha").expect_err("ambiguous name");
    assert!(ambiguous.0.contains("more than one"), "{}", ambiguous.0);
    let missing = device.find_user("Nobody").expect_err("unknown name");
    assert!(missing.0.contains("no profile"), "{}", missing.0);
    let unknown_uuid = device
        .find_user("33333333-3333-4333-8333-333333333333")
        .expect_err("unknown id");
    assert!(unknown_uuid.0.contains("no profile"), "{}", unknown_uuid.0);
}

#[test]
fn role_changes_promote_login_and_guard_the_last_admin() {
    let root = scratch("roles");
    let path = Device::path_for(&root);
    let users = vec![
        NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW),
        NewUser::imported_user(USER_ID, "Beta", "cat", NOW),
    ];
    Device::create(&path, &[], &users, NOW).expect("create");
    let mut device = Device::open(&path).expect("open");

    let promoted = device
        .set_role(ADMIN_ID, USER_ID, ROLE_ADMIN)
        .expect("promote");
    assert_eq!(promoted.role, ROLE_ADMIN);
    assert!(promoted.require_for_login);
    assert!(promoted.must_set_password);
    assert!(promoted.passcode_hash.is_none());

    let demoted = device
        .set_role(ADMIN_ID, USER_ID, ROLE_USER)
        .expect("demote");
    assert_eq!(demoted.role, ROLE_USER);

    // The sole remaining admin cannot be demoted, not even by itself.
    let refused = device
        .set_role(ADMIN_ID, ADMIN_ID, ROLE_USER)
        .expect_err("last admin");
    assert_eq!(refused.0, "the last admin profile cannot be demoted");
    assert_eq!(
        device
            .user_by_id(ADMIN_ID)
            .expect("read")
            .expect("admin")
            .role,
        ROLE_ADMIN
    );

    // A non-admin actor cannot change a role.
    let refused = device
        .set_role(USER_ID, ADMIN_ID, ROLE_USER)
        .expect_err("actor");
    assert_eq!(refused.0, "only an admin may change a profile role");
}

#[test]
fn delete_user_enforces_actor_target_ownership_and_last_admin_in_transaction() {
    let root = scratch("delete-policy");
    let path = Device::path_for(&root);
    Device::create(&path, &[], &passcode_users(), NOW).expect("create");
    let mut device = Device::open(&path).expect("open");
    let missing = "33333333-3333-4333-8333-333333333333";

    let refused = device
        .delete_user(missing, USER_ID, NOW)
        .expect_err("missing actor");
    assert_eq!(refused.0, format!("no profile matches {missing:?}"));
    let refused = device
        .delete_user(ADMIN_ID, missing, NOW)
        .expect_err("missing target");
    assert_eq!(refused.0, format!("no profile matches {missing:?}"));
    let refused = device
        .delete_user(USER_ID, ADMIN_ID, NOW)
        .expect_err("non-admin deleting another profile");
    assert_eq!(refused.0, "a user may only delete their own profile");
    let refused = device
        .delete_user(ADMIN_ID, ADMIN_ID, NOW)
        .expect_err("last admin deleting itself");
    assert_eq!(refused.0, "the last admin profile cannot be deleted");

    assert!(device.user_by_id(ADMIN_ID).expect("admin").is_some());
    assert!(device.user_by_id(USER_ID).expect("user").is_some());
    assert!(device
        .pending_profile_cleanups()
        .expect("cleanups")
        .is_empty());

    device
        .delete_user(USER_ID, USER_ID, NOW)
        .expect("self delete");
    assert!(device.user_by_id(USER_ID).expect("user").is_none());
    let pending = device.pending_profile_cleanups().expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile_id, USER_ID);

    let refused = device
        .delete_user(ADMIN_ID, ADMIN_ID, NOW)
        .expect_err("last admin after user deletion");
    assert_eq!(refused.0, "the last admin profile cannot be deleted");
    assert!(device.user_by_id(ADMIN_ID).expect("admin").is_some());
    assert_eq!(device.pending_profile_cleanups().expect("pending").len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn role_changes_preserve_exact_refusals_and_last_admin_protection() {
    let root = scratch("role-policy");
    let path = Device::path_for(&root);
    let users = vec![
        NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW),
        NewUser::imported_user(USER_ID, "Beta", "cat", NOW),
    ];
    Device::create(&path, &[], &users, NOW).expect("create");
    let mut device = Device::open(&path).expect("open");
    let missing = "33333333-3333-4333-8333-333333333333";

    let refused = device
        .set_role(ADMIN_ID, USER_ID, "superuser")
        .expect_err("invalid role");
    assert_eq!(refused.0, "the role \"superuser\" is not admin or user");
    let refused = device
        .set_role(missing, USER_ID, ROLE_ADMIN)
        .expect_err("missing actor");
    assert_eq!(refused.0, format!("no profile matches {missing:?}"));
    let refused = device
        .set_role(ADMIN_ID, missing, ROLE_ADMIN)
        .expect_err("missing target");
    assert_eq!(refused.0, format!("no profile matches {missing:?}"));
    let refused = device
        .set_role(USER_ID, USER_ID, ROLE_ADMIN)
        .expect_err("non-admin actor");
    assert_eq!(refused.0, "only an admin may change a profile role");
    let refused = device
        .set_role(ADMIN_ID, ADMIN_ID, ROLE_ADMIN)
        .expect_err("unchanged role");
    assert_eq!(refused.0, "the profile already has that role");
    let refused = device
        .set_role(ADMIN_ID, ADMIN_ID, ROLE_USER)
        .expect_err("last admin demotion");
    assert_eq!(refused.0, "the last admin profile cannot be demoted");
    assert_eq!(
        device
            .user_by_id(ADMIN_ID)
            .expect("read")
            .expect("admin")
            .role,
        ROLE_ADMIN
    );
    assert_eq!(
        device
            .user_by_id(USER_ID)
            .expect("read")
            .expect("user")
            .role,
        ROLE_USER
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn users_keep_their_creation_order() {
    let root = scratch("order");
    let path = Device::path_for(&root);
    let users = vec![
        NewUser::imported_admin(ADMIN_ID, "Zed", "dog", NOW),
        NewUser::imported_user(USER_ID, "Amy", "cat", NOW),
    ];
    Device::create(&path, &[], &users, NOW).expect("create");
    let device = Device::open(&path).expect("open");
    let names: Vec<String> = device
        .users()
        .expect("users")
        .into_iter()
        .map(|user| user.display_name)
        .collect();
    // Order is insertion order (rowid), not alphabetical, so the legacy
    // chooser order survives the import.
    assert_eq!(names, vec!["Zed", "Amy"]);
}
