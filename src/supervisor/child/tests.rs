use super::super::tests::{entry, switch_request, NONCE};
use super::*;
use std::collections::HashSet;

fn test_context() -> Context {
    let config = serde_json::json!({
        "apiVersion": config::API_VERSION,
        "kind": config::KIND,
        "metadata": {"name": "ui-test"},
        "spec": {
            "libraryRoot": "/run/L",
            "profilesRoot": "/run/P",
            "sessionRoot": "/run/R",
            "backupRoot": "/run/B",
            "exec": ["/run/launcher"],
            "migratorExec": "/run/migrator/bin/es-de-migration",
            "mediaRoot": "/run/L/media",
            "romsRoot": "/run/L/roms",
            "settingsPolicy": [{"name": "UIMode", "type": "string", "value": "full"}],
            "seedDefaults": [],
            "templates": []
        }
    });
    let mut derived =
        config::Derived::from_json(serde_json::to_string(&config).unwrap().as_bytes())
            .expect("valid config");
    let user = |id: &str, name: &str, avatar: &str| crate::device::UserRow {
        id: id.to_string(),
        display_name: name.to_string(),
        avatar_id: avatar.to_string(),
        role: "user".to_string(),
        passcode_hash: None,
        require_for_login: false,
        require_for_kiosk: false,
        must_set_password: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        last_used_seq: 0,
        last_used_at: None,
    };
    derived
        .bind_users(&[
            user("aaa11111-1111-4111-8111-111111111111", "A", "dog"),
            user("bbb35f7a-a579-4721-8510-2f777c27225a", "B", "cat"),
        ])
        .expect("bind users");
    let catalog_path = derived.runtime_catalog_path();
    let session_root = derived.session_root.clone();
    let profiles: Vec<ProfileEntry> = derived
        .profiles
        .iter()
        .map(|profile| profile.entry.clone())
        .collect();
    Context {
        derived,
        catalog_path,
        session_root,
        profiles,
        failed_migrations: HashSet::new(),
    }
}

const ID_A: &str = "aaa11111-1111-4111-8111-111111111111";
const ID_B: &str = "bbb22222-2222-4222-8222-222222222222";
const ID_C: &str = "ccc33333-3333-4333-8333-333333333333";

#[test]
fn child_ready_event_keeps_the_legacy_mode_profile_and_pid_fields() {
    assert_eq!(
        child_ready_event("profile", Some("11111111-1111-4111-8111-111111111111"), 42),
        json!({
            "mode": "profile",
            "profileId": "11111111-1111-4111-8111-111111111111",
            "pid": 42
        })
    );
    assert_eq!(
        child_ready_event("chooser", None, 7),
        json!({"mode": "chooser", "profileId": null, "pid": 7})
    );
}

#[test]
fn parse_live_request_accepts_the_matching_switch_and_refuses_mismatches() {
    let profiles = vec![entry(ID_A), entry(ID_B)];
    let history = crate::rpc::RequestHistory::new();
    let raw = switch_request(NONCE, ID_A, ID_B, "0123456789abcdef0123456789abcdef");
    assert!(matches!(
        parse_live_request(&raw, "profile", Some(ID_A), NONCE, &profiles, &history),
        Ok(LiveRequest::Switch(_))
    ));
    assert!(parse_live_request(
        &raw,
        "profile",
        Some(ID_A),
        "00000000000000000000000000000000",
        &profiles,
        &history
    )
    .is_err());
    assert!(parse_live_request(&raw, "profile", Some(ID_B), NONCE, &profiles, &history).is_err());
    let unknown = switch_request(NONCE, ID_A, ID_C, "1123456789abcdef0123456789abcdef");
    assert!(
        parse_live_request(&unknown, "profile", Some(ID_A), NONCE, &profiles, &history).is_err()
    );
    let mut consumed = crate::rpc::RequestHistory::new();
    assert_eq!(
        consumed.accept(NONCE, "0123456789abcdef0123456789abcdef"),
        crate::rpc::RequestReplay::Fresh
    );
    assert!(parse_live_request(&raw, "profile", Some(ID_A), NONCE, &profiles, &consumed).is_err());
}

#[test]
fn exit_transition_pins_ready_quit_crash_and_switch_outcomes() {
    let profiles = vec![entry(ID_A), entry(ID_B)];
    let history = crate::rpc::RequestHistory::new();
    let no_request = decide_exit(CHOOSER_ID, None, NONCE, true, 0, None, &profiles, &history);
    assert!(matches!(no_request.outcome, Outcome::Quit));

    let crashed = decide_exit(
        "profile",
        Some(ID_A),
        NONCE,
        true,
        7,
        None,
        &profiles,
        &history,
    );
    assert!(matches!(crashed.outcome, Outcome::Exit(7)));
    assert_eq!(crashed.crashed, Some(7));

    let status_70 = decide_exit(
        "profile",
        Some(ID_A),
        NONCE,
        true,
        70,
        None,
        &profiles,
        &history,
    );
    assert!(matches!(status_70.outcome, Outcome::Exit(70)));
    assert_eq!(status_70.crashed, Some(70));

    let before_ready = decide_exit(
        "profile",
        Some(ID_A),
        NONCE,
        false,
        0,
        None,
        &profiles,
        &history,
    );
    assert!(matches!(before_ready.outcome, Outcome::StartupFailure(_)));

    let missing = decide_exit(
        "profile",
        Some(ID_A),
        NONCE,
        true,
        protocol::SWITCH_EXIT,
        None,
        &profiles,
        &history,
    );
    assert!(matches!(missing.outcome, Outcome::Exit(70)));
    assert!(missing
        .rejected
        .as_deref()
        .unwrap_or("")
        .contains("without a request"));

    let raw = switch_request(NONCE, ID_A, ID_B, "2123456789abcdef0123456789abcdef");
    let accepted = decide_exit(
        "profile",
        Some(ID_A),
        NONCE,
        true,
        protocol::SWITCH_EXIT,
        Some(&raw),
        &profiles,
        &history,
    );
    assert!(matches!(accepted.outcome, Outcome::Switch(_)));
    assert!(!accepted.clear_request);

    let stray = decide_exit(
        "profile",
        Some(ID_A),
        NONCE,
        true,
        1,
        Some(&raw),
        &profiles,
        &history,
    );
    assert!(matches!(stray.outcome, Outcome::Exit(1)));
    assert!(stray.clear_request);
    assert!(stray
        .rejected
        .as_deref()
        .unwrap_or("")
        .contains("exit status 1"));
}

#[test]
fn child_env_profile_exports_settings_bundle() {
    let ctx = test_context();
    let env = child_env_for(
        &ctx,
        "profile",
        Some(&ctx.derived.profiles[0]),
        "nonce",
        3,
        ChildGates::default(),
    );
    assert!(env.contains(&(
        "NITROPIE_PROFILE_SETTINGS".to_string(),
        "/run/R/profile-settings.json".to_string()
    )));
}

#[test]
fn child_env_chooser_has_no_settings_bundle() {
    let ctx = test_context();
    let env = child_env_for(&ctx, "chooser", None, "nonce", 3, ChildGates::default());
    assert!(!env
        .iter()
        .any(|(key, _)| key == "NITROPIE_PROFILE_SETTINGS"));
}

#[test]
fn chooser_removals_include_the_removed_power_menu_variable() {
    assert!(CHOOSER_ENV_REMOVALS.contains(&"NITROPIE_CHOOSER_POWER_MENU"));
}

#[test]
fn chooser_removals_include_settings_bundle() {
    assert!(CHOOSER_ENV_REMOVALS.contains(&"NITROPIE_PROFILE_SETTINGS"));
}

#[test]
fn chooser_removals_include_the_profile_authority_env() {
    for name in [
        "NITROPIE_PROFILE_ROLE",
        "NITROPIE_MUST_SET_PASSWORD",
        "NITROPIE_DEVICE_DB",
    ] {
        assert!(CHOOSER_ENV_REMOVALS.contains(&name), "{name}");
    }
}

#[test]
fn profile_env_exports_the_authority_context_and_the_chooser_does_not() {
    let ctx = test_context();
    let profile = child_env_for(
        &ctx,
        "profile",
        Some(&ctx.derived.profiles[0]),
        "nonce",
        3,
        ChildGates::default(),
    );
    assert!(profile.contains(&("NITROPIE_PROFILE_ROLE".to_string(), "user".to_string())));
    assert!(profile.contains(&("NITROPIE_MUST_SET_PASSWORD".to_string(), "0".to_string())));
    assert!(!profile.iter().any(|(key, _)| key == "NITROPIE_DEVICE_DB"));
    for mode in ["chooser", "onboarding"] {
        let env = child_env_for(&ctx, mode, None, "nonce", 3, ChildGates::default());
        for name in [
            "NITROPIE_PROFILE_ROLE",
            "NITROPIE_MUST_SET_PASSWORD",
            "NITROPIE_DEVICE_DB",
        ] {
            assert!(
                !env.iter().any(|(key, _)| key == name),
                "{mode} must not receive {name}"
            );
        }
    }
}

#[test]
fn the_daemon_socket_is_exported_to_every_session_source() {
    let ctx = test_context();
    let socket = ctx
        .session_root
        .join(rpc::SOCKET_FILE)
        .to_string_lossy()
        .to_string();
    for mode in ["chooser", "onboarding"] {
        let env = child_env_for(&ctx, mode, None, "nonce", 3, ChildGates::default());
        assert!(
            env.contains(&("NITROPIE_DAEMON_SOCKET".to_string(), socket.clone())),
            "{mode} must receive NITROPIE_DAEMON_SOCKET"
        );
        // The chooser still gets no profile authority.
        assert!(!env.iter().any(|(key, _)| key == "NITROPIE_PROFILE_ROLE"));
    }
    let profile = child_env_for(
        &ctx,
        "profile",
        Some(&ctx.derived.profiles[0]),
        "nonce",
        3,
        ChildGates::default(),
    );
    assert!(profile.contains(&("NITROPIE_DAEMON_SOCKET".to_string(), socket)));
    assert!(!CHOOSER_ENV_REMOVALS.contains(&"NITROPIE_DAEMON_SOCKET"));
}

#[test]
fn guest_env_carries_only_the_exit_gate_and_no_device_database() {
    let mut ctx = test_context();
    ctx.derived.bind_guest().expect("bind guest");
    let guest = ctx
        .derived
        .profiles
        .iter()
        .find(|profile| profile.id == domain::GUEST_PROFILE_ID)
        .expect("guest profile")
        .clone();

    let gate = GuestPasscodeEnv {
        required: true,
        hash: Some("stored-hash".to_string()),
    };
    let env = child_env_for(
        &ctx,
        "profile",
        Some(&guest),
        "nonce",
        3,
        ChildGates {
            guest_passcode: Some(&gate),
            kiosk_gate: None,
            display: None,
        },
    );
    assert!(env.contains(&(
        "NITROPIE_GUEST_REQUIRE_PASSCODE".to_string(),
        "1".to_string()
    )));
    assert!(env.contains(&(
        "NITROPIE_GUEST_PASSCODE_HASH".to_string(),
        "stored-hash".to_string()
    )));
    assert!(!env.iter().any(|(key, _)| key == "NITROPIE_DEVICE_DB"));

    // Disabled: the flag is exported, never the hash.
    let gate = GuestPasscodeEnv {
        required: false,
        hash: Some("stored-hash".to_string()),
    };
    let env = child_env_for(
        &ctx,
        "profile",
        Some(&guest),
        "nonce",
        3,
        ChildGates {
            guest_passcode: Some(&gate),
            kiosk_gate: None,
            display: None,
        },
    );
    assert!(env.contains(&(
        "NITROPIE_GUEST_REQUIRE_PASSCODE".to_string(),
        "0".to_string()
    )));
    assert!(!env
        .iter()
        .any(|(key, _)| key == "NITROPIE_GUEST_PASSCODE_HASH"));

    // A permanent profile never receives the database or the gate.
    let profile = child_env_for(
        &ctx,
        "profile",
        Some(&ctx.derived.profiles[0]),
        "nonce",
        3,
        ChildGates::default(),
    );
    assert!(!profile.iter().any(|(key, _)| key == "NITROPIE_DEVICE_DB"));
    for name in [
        "NITROPIE_GUEST_REQUIRE_PASSCODE",
        "NITROPIE_GUEST_PASSCODE_HASH",
    ] {
        assert!(!profile.iter().any(|(key, _)| key == name), "{name}");
    }

    // Chooser and onboarding never receive the gate either.
    for mode in ["chooser", "onboarding"] {
        let env = child_env_for(&ctx, mode, None, "nonce", 3, ChildGates::default());
        for name in [
            "NITROPIE_GUEST_REQUIRE_PASSCODE",
            "NITROPIE_GUEST_PASSCODE_HASH",
        ] {
            assert!(
                !env.iter().any(|(key, _)| key == name),
                "{mode} must not receive {name}"
            );
        }
    }
}

#[test]
fn child_env_uses_the_runtime_root_for_chooser_home_and_switch_request() {
    let ctx = test_context();
    let mut runtime = ctx;
    runtime.derived.runtime_root = PathBuf::from("/run/runtime");
    let chooser = child_env_for(&runtime, "chooser", None, "nonce", 3, ChildGates::default());
    assert!(chooser.contains(&(
        "NITROPIE_SWITCH_REQUEST".to_string(),
        "/run/runtime/switch-request.json".to_string()
    )));
    assert!(chooser.contains(&("HOME".to_string(), "/run/runtime/chooser-home".to_string())));
    let profile = child_env_for(
        &runtime,
        "profile",
        Some(&runtime.derived.profiles[0]),
        "nonce",
        3,
        ChildGates::default(),
    );
    assert!(profile.contains(&(
        "NITROPIE_SWITCH_REQUEST".to_string(),
        "/run/runtime/switch-request.json".to_string()
    )));
    assert!(profile.contains(&(
        "NITROPIE_PROFILE_SETTINGS".to_string(),
        "/run/R/profile-settings.json".to_string()
    )));
}

#[test]
fn no_child_route_receives_the_device_database_path() {
    let mut ctx = test_context();
    ctx.derived.bind_guest().expect("bind guest");
    let guest = ctx
        .derived
        .profiles
        .iter()
        .find(|profile| profile.id == domain::GUEST_PROFILE_ID)
        .expect("guest profile")
        .clone();
    let permanent = ctx.derived.profiles[0].clone();
    for (mode, profile) in [
        ("chooser", None),
        ("onboarding", None),
        ("profile", Some(&permanent)),
        ("profile", Some(&guest)),
    ] {
        let env = child_env_for(&ctx, mode, profile, "nonce", 3, ChildGates::default());
        assert!(
            !env.iter().any(|(key, _)| key == "NITROPIE_DEVICE_DB"),
            "{mode} must not receive NITROPIE_DEVICE_DB"
        );
    }
}

#[test]
fn an_inherited_device_database_path_is_scrubbed() {
    let mut cmd = Command::new("env");
    cmd.env("NITROPIE_DEVICE_DB", "/run/R/device.db");
    cmd.env("NITROPIE_PASSCODE_HASH", "stored-hash");
    scrub_child_inherited_env(&mut cmd);
    for name in [
        "NITROPIE_DEVICE_DB",
        "NITROPIE_GUEST_REQUIRE_PASSCODE",
        "NITROPIE_GUEST_PASSCODE_HASH",
        "NITROPIE_REQUIRE_KIOSK",
        "NITROPIE_PASSCODE_HASH",
    ] {
        assert!(
            cmd.get_envs()
                .any(|(key, value)| key == name && value.is_none()),
            "{name} must be removed from the inherited environment"
        );
    }
}

#[test]
fn kiosk_env_carries_the_gate_only_for_the_permanent_profile() {
    let mut ctx = test_context();
    ctx.derived.bind_guest().expect("bind guest");
    let guest = ctx
        .derived
        .profiles
        .iter()
        .find(|profile| profile.id == domain::GUEST_PROFILE_ID)
        .expect("guest profile")
        .clone();
    let permanent = ctx
        .derived
        .profiles
        .iter()
        .find(|profile| profile.id != domain::GUEST_PROFILE_ID)
        .expect("permanent profile")
        .clone();

    let gate = KioskGateEnv {
        required: true,
        hash: Some("kiosk-hash".to_string()),
    };
    let env = child_env_for(
        &ctx,
        "profile",
        Some(&permanent),
        "nonce",
        3,
        ChildGates {
            guest_passcode: None,
            kiosk_gate: Some(&gate),
            display: None,
        },
    );
    assert!(env.contains(&("NITROPIE_REQUIRE_KIOSK".to_string(), "1".to_string())));
    assert!(env.contains(&(
        "NITROPIE_PASSCODE_HASH".to_string(),
        "kiosk-hash".to_string()
    )));

    // Disabled: the flag is exported, never the hash.
    let gate = KioskGateEnv {
        required: false,
        hash: Some("kiosk-hash".to_string()),
    };
    let env = child_env_for(
        &ctx,
        "profile",
        Some(&permanent),
        "nonce",
        3,
        ChildGates {
            guest_passcode: None,
            kiosk_gate: Some(&gate),
            display: None,
        },
    );
    assert!(env.contains(&("NITROPIE_REQUIRE_KIOSK".to_string(), "0".to_string())));
    assert!(!env.iter().any(|(key, _)| key == "NITROPIE_PASSCODE_HASH"));

    // Guest never receives the permanent gate, even when one is supplied.
    let gate = KioskGateEnv {
        required: true,
        hash: Some("kiosk-hash".to_string()),
    };
    let env = child_env_for(
        &ctx,
        "profile",
        Some(&guest),
        "nonce",
        3,
        ChildGates {
            guest_passcode: None,
            kiosk_gate: Some(&gate),
            display: None,
        },
    );
    for name in ["NITROPIE_REQUIRE_KIOSK", "NITROPIE_PASSCODE_HASH"] {
        assert!(
            !env.iter().any(|(key, _)| key == name),
            "Guest must not get {name}"
        );
    }

    // Chooser and onboarding never receive the gate either.
    for (mode, profile) in [("chooser", None), ("onboarding", None)] {
        let env = child_env_for(
            &ctx,
            mode,
            profile,
            "nonce",
            3,
            ChildGates {
                guest_passcode: None,
                kiosk_gate: Some(&gate),
                display: None,
            },
        );
        for name in ["NITROPIE_REQUIRE_KIOSK", "NITROPIE_PASSCODE_HASH"] {
            assert!(
                !env.iter().any(|(key, _)| key == name),
                "{mode} must not get {name}"
            );
        }
    }
}

#[test]
fn kiosk_gate_env_reads_the_live_state_and_refuses_unknown_profiles() {
    let root = std::env::temp_dir().join(format!("nitropie-kiosk-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("device.db");
    let mut user = crate::device::NewUser::imported_user(
        "aaa11111-1111-4111-8111-111111111111",
        "A",
        "dog",
        "2026-12-01T00:00:00Z",
    );
    user.passcode_hash = Some(crate::passcode::hash("123456").expect("hash"));
    user.require_for_kiosk = true;
    crate::device::Device::create(&path, &[], &[user], "2026-12-01T00:00:00Z")
        .expect("device database");

    let gate = kiosk_gate_env(&path, "aaa11111-1111-4111-8111-111111111111").expect("gate");
    assert!(gate.required);
    assert!(gate
        .hash
        .as_deref()
        .map(|hash| hash.starts_with("pbkdf2_sha256$100000$"))
        .unwrap_or(false));

    // The gate is read live: turning it off withholds the hash too.
    let connection = rusqlite::Connection::open(&path).expect("open");
    connection
        .execute(
            "UPDATE users SET require_for_kiosk = 0 WHERE id = ?1",
            rusqlite::params!["aaa11111-1111-4111-8111-111111111111"],
        )
        .expect("disable");
    drop(connection);
    let gate = kiosk_gate_env(&path, "aaa11111-1111-4111-8111-111111111111").expect("gate");
    assert!(!gate.required);
    assert!(gate.hash.is_none());

    // An unknown profile is refused rather than opened ungated.
    match kiosk_gate_env(&path, "bbb35f7a-a579-4721-8510-2f777c27225a") {
        Err(Refusal(message)) => {
            assert!(message.contains("not in the device database"), "{message}")
        }
        other => panic!("an unknown profile must be refused: {other:?}"),
    }

    // A corrupt database is an error, not an ungated session.
    std::fs::write(&path, b"not a database").unwrap();
    assert!(kiosk_gate_env(&path, "aaa11111-1111-4111-8111-111111111111").is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn onboarding_env_has_no_catalog_and_is_marked() {
    let ctx = test_context();
    let env = child_env_for(&ctx, "onboarding", None, "nonce", 3, ChildGates::default());
    assert!(env.contains(&("NITROPIE_ONBOARDING".to_string(), "1".to_string())));
    assert!(env.contains(&("NITROPIE_SESSION_MODE".to_string(), "chooser".to_string())));
    assert!(!env.iter().any(|(key, _)| key == "NITROPIE_PROFILE_CATALOG"));
    // The avatar set is baked into the frontend; the supervisor passes no manifest.
    assert!(!env.iter().any(|(key, _)| key == "NITROPIE_AVATAR_MANIFEST"));
    let chooser = child_env_for(&ctx, "chooser", None, "nonce", 3, ChildGates::default());
    assert!(chooser
        .iter()
        .any(|(key, _)| key == "NITROPIE_PROFILE_CATALOG"));
    assert!(!chooser
        .iter()
        .any(|(key, _)| key == "NITROPIE_AVATAR_MANIFEST"));
}

#[test]
fn guest_passcode_env_is_live_and_fails_closed() {
    let root = std::env::temp_dir().join(format!("nitropie-guest-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("device.db");
    crate::device::Device::create(&path, &[], &[], "2026-12-01T00:00:00Z")
        .expect("device database");

    let gate = guest_passcode_env(&path).expect("factory gate");
    assert!(gate.required);
    assert!(gate
        .hash
        .as_deref()
        .map(|hash| hash.starts_with("pbkdf2_sha256$100000$"))
        .unwrap_or(false));

    // Disabled: the flag is read live and the hash is not returned.
    let connection = rusqlite::Connection::open(&path).expect("open");
    connection
        .execute(
            "UPDATE global_settings SET value_text = 'false'
                 WHERE scope = 'global_privileged' AND key = 'GuestRequirePasscode'",
            [],
        )
        .expect("disable");
    drop(connection);
    let gate = guest_passcode_env(&path).expect("open gate");
    assert!(!gate.required);
    assert!(gate.hash.is_none());

    // Required without a hash refuses instead of opening a Guest session.
    let connection = rusqlite::Connection::open(&path).expect("open");
    connection
        .execute(
            "UPDATE global_settings SET value_text = 'true'
                 WHERE scope = 'global_privileged' AND key = 'GuestRequirePasscode'",
            [],
        )
        .expect("enable");
    connection
        .execute(
            "DELETE FROM global_settings
                 WHERE scope = 'global_privileged' AND key = 'GuestPasscodeHash'",
            [],
        )
        .expect("delete hash");
    drop(connection);
    match guest_passcode_env(&path) {
        Err(crate::error::Refusal(message)) => {
            assert!(message.contains("GuestPasscodeHash"), "{message}")
        }
        _ => panic!("a missing Guest hash must refuse"),
    }

    // A corrupt database is an error, not an open Guest session.
    std::fs::write(&path, b"not a database").unwrap();
    assert!(guest_passcode_env(&path).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn parse_live_request_rejects_full_history_and_stale_nonce_switch_requests() {
    let profiles = vec![entry(ID_A), entry(ID_B)];
    let raw = switch_request(NONCE, ID_A, ID_B, "00000000000000000000000000000001");
    let mut history = crate::rpc::RequestHistory::new();
    history.begin_session(NONCE);
    for index in 1..=crate::rpc::MAX_SESSION_REQUEST_IDS {
        assert_eq!(
            history.accept(NONCE, &format!("{index:032x}")),
            crate::rpc::RequestReplay::Fresh
        );
    }
    let duplicate = parse_live_request(&raw, "profile", Some(ID_A), NONCE, &profiles, &history);
    match duplicate {
        Err(error) => assert_eq!(error.0, "switch request requestId was already consumed"),
        Ok(_) => panic!("duplicate switch request was accepted"),
    }
    let fresh_id = "ffffffffffffffffffffffffffffffff";
    let overflow = switch_request(NONCE, ID_A, ID_B, fresh_id);
    let full = parse_live_request(&overflow, "profile", Some(ID_A), NONCE, &profiles, &history);
    match full {
        Err(error) => assert_eq!(
            error.0,
            "session request history is full; restart the session to accept new requests"
        ),
        Ok(_) => panic!("full history accepted a new switch request"),
    }
    assert_eq!(
        history.check(NONCE, fresh_id),
        crate::rpc::RequestReplay::Full
    );

    let stale_nonce = "00000000000000000000000000000000";
    let stale = switch_request(stale_nonce, ID_A, ID_B, fresh_id);
    let stale_error = parse_live_request(&stale, "profile", Some(ID_A), NONCE, &profiles, &history);
    match stale_error {
        Err(error) => assert_eq!(
            error.0,
            "switch request nonce does not match the live child"
        ),
        Ok(_) => panic!("stale nonce switch request was accepted"),
    }
}

fn sample_display() -> DisplayEnv {
    let display = crate::display::fakes::live(
        crate::display::DisplayConfig::default(),
        crate::display::fakes::FakeDrm(Ok(vec![crate::display::fakes::monitor()])),
    );
    use crate::display::DisplayControl;
    let (env, _) = super::super::display_env::display_env_for(display.status());
    env.expect("a display")
}

#[test]
fn child_env_exports_the_display_to_every_kind_of_session() {
    let ctx = test_context();
    let display = sample_display();
    let gates = ChildGates {
        display: Some(&display),
        ..ChildGates::default()
    };
    for (mode, profile) in [
        ("chooser", None),
        ("onboarding", None),
        ("profile", Some(&ctx.derived.profiles[0])),
    ] {
        let env = child_env_for(&ctx, mode, profile, "nonce", 3, gates);
        for key in DISPLAY_ENV_KEYS {
            let count = env.iter().filter(|(name, _)| name == key).count();
            assert_eq!(count, 1, "{mode} must carry {key} once");
        }
        assert!(env.contains(&(
            "NITROPIE_DISPLAY_MODE".to_string(),
            "1920x1080@60".to_string()
        )));
        assert!(env.contains(&(
            "NITROPIE_DISPLAY_CARD".to_string(),
            "/dev/dri/card1".to_string()
        )));
    }
}

#[test]
fn child_env_without_a_display_carries_no_display_variable() {
    let ctx = test_context();
    let env = child_env_for(&ctx, "chooser", None, "nonce", 3, ChildGates::default());
    assert!(!env
        .iter()
        .any(|(key, _)| DISPLAY_ENV_KEYS.contains(&key.as_str())));
}

#[test]
fn the_inherited_display_variables_are_scrubbed_before_the_child_starts() {
    let mut cmd = Command::new("/bin/true");
    for key in DISPLAY_ENV_KEYS {
        cmd.env(key, "stale");
    }
    scrub_child_inherited_env(&mut cmd);
    for key in DISPLAY_ENV_KEYS {
        let entry = cmd
            .get_envs()
            .find(|(name, _)| *name == std::ffi::OsStr::new(key));
        assert_eq!(entry, Some((std::ffi::OsStr::new(key), None)), "{key}");
    }
}
