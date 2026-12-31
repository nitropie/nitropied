use crate::protocol::Action;
use crate::rpc::auth::{
    authorize, authorize_device_settings_with_cgroup, authorize_display_admin_with_cgroup,
    authorize_hardware_with_cgroup, authorize_subscribe, authorize_with_cgroup, cgroup_is_inside,
    cgroup_text_is_inside, check_live_identity, requested_topics, LiveAuthority, SessionTrust,
};
use crate::rpc::dispatch::{dispatch, Dispatched, LiveContext};
use crate::rpc::wire::{Op, RpcPayload, RpcRequest, Status, Topic};
use std::path::Path;

use crate::rpc::tests::{
    cred, device_settings_db, device_settings_request, live_with, request, subscribe_request,
    trust, DS_ADMIN, DS_USER,
};

fn distinct_trust() -> SessionTrust {
    SessionTrust {
        daemon_uid: 1000,
        session_uid: 2000,
        session_cgroup: Some("/system.slice/es-de.service".to_string()),
    }
}

#[test]
fn authority_requires_the_live_child_for_mutations() {
    let live = LiveAuthority {
        pid: Some(4242),
        source: Some("aaa11111-1111-4111-8111-111111111111".to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let op = Op::Live(Action::SetPasscode);
    assert!(authorize(&cred(1000, 4242), &trust(1000), &live, op).is_ok());
    assert!(authorize(&cred(1000, 4243), &trust(1000), &live, op).is_err());
    assert!(authorize(&cred(1000, 4241), &trust(1000), &live, op).is_err());
    assert!(authorize(&cred(1001, 4242), &trust(1000), &live, op).is_err());
    assert!(authorize(&cred(0, 4242), &trust(1000), &live, op).is_err());
    // With no live child, even the right uid and pid is refused.
    let none = LiveAuthority::default();
    assert!(authorize(&cred(1000, 4242), &trust(1000), &none, op).is_err());
}

#[test]
fn live_identity_rejects_a_wrong_nonce_profile_or_missing_live_child() {
    let live = LiveAuthority {
        pid: Some(4242),
        source: Some("aaa11111-1111-4111-8111-111111111111".to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let source = live.source.as_deref().unwrap();
    let nonce = live.nonce.as_deref().unwrap();
    assert!(check_live_identity(&live, source, nonce).is_ok());
    assert!(check_live_identity(&live, source, "00000000000000000000000000000000").is_err());
    assert!(check_live_identity(&live, "bbb22222-2222-4222-8222-222222222222", nonce).is_err());
    assert!(check_live_identity(&LiveAuthority::default(), source, nonce).is_err());
}

#[test]
fn the_operator_policy_separates_the_service_from_a_login_scope() {
    let own = "/system.slice/es-de.service";
    assert!(cgroup_is_inside(own, own));
    assert!(cgroup_is_inside(own, "/system.slice/es-de.service/child"));
    assert!(!cgroup_is_inside(
        own,
        "/user.slice/user-1001.slice/session-2.scope"
    ));
    assert!(!cgroup_is_inside(own, "/system.slice/es-de.service2"));
    assert!(cgroup_is_inside("/", "/system.slice/es-de.service"));
    assert_eq!(
        cgroup_text_is_inside("0::/system.slice/es-de.service", own),
        Some(true)
    );
    assert_eq!(
        cgroup_text_is_inside("0::/system.slice/es-de.service/child", own),
        Some(true)
    );
    assert_eq!(
        cgroup_text_is_inside("0::/system.slice/es-de.service-x", own),
        Some(false)
    );
    assert_eq!(
        cgroup_text_is_inside("0::/user.slice/session-2.scope", own),
        Some(false)
    );
    assert_eq!(
        cgroup_text_is_inside("1::/system.slice/es-de.service", own),
        None
    );
    assert_eq!(cgroup_text_is_inside("0::/", "/"), Some(true));
}

#[test]
fn the_authorization_matrix_uses_the_session_uid_and_the_session_cgroup() {
    let trust = distinct_trust();
    let live = LiveAuthority {
        pid: Some(4242),
        source: Some(DS_ADMIN.to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let live_op = Op::Live(Action::SetPasscode);
    assert!(
        authorize_with_cgroup(&cred(2000, 4242), &trust, &live, live_op, true).is_ok(),
        "the session user at the live pid is the child"
    );
    assert!(
        authorize_with_cgroup(&cred(3000, 4242), &trust, &live, live_op, true).is_err(),
        "a third uid is never the child"
    );
    assert!(
        authorize_with_cgroup(&cred(1000, 4242), &trust, &live, live_op, true).is_err(),
        "the daemon uid at the live pid is not the child"
    );
    assert!(
        authorize_with_cgroup(&cred(0, 4242), &trust, &live, live_op, true).is_err(),
        "root at the live pid is not the child"
    );
    assert!(authorize_with_cgroup(
        &cred(1000, 4243),
        &trust,
        &LiveAuthority::default(),
        Op::ProfileList,
        false
    )
    .is_ok());
    assert!(authorize_with_cgroup(
        &cred(2000, 4243),
        &trust,
        &LiveAuthority::default(),
        Op::ProfileList,
        false
    )
    .is_ok());
    assert!(
        authorize_with_cgroup(&cred(2000, 4243), &trust, &live, Op::ProfileList, true).is_err(),
        "an emulator inside the session cgroup is refused"
    );
    assert!(
        authorize_with_cgroup(&cred(1000, 4243), &trust, &live, Op::ProfileList, true).is_err(),
        "the daemon uid inside the session cgroup is refused"
    );
    assert!(authorize_with_cgroup(&cred(0, 9999), &trust, &live, Op::ProfileList, true).is_ok());
    assert!(
        authorize_with_cgroup(
            &cred(3000, 4243),
            &trust,
            &LiveAuthority::default(),
            Op::ProfileList,
            false
        )
        .is_err(),
        "a third uid is refused even outside the cgroup"
    );

    let chooser_live = LiveAuthority {
        pid: Some(4242),
        source: Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let request = RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        "bluetooth-snapshot",
        Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        Some("ffffffffffffffffffffffffffffffff".to_string()),
        RpcPayload::default(),
    );
    assert!(authorize_hardware_with_cgroup(
        &cred(2000, 4242),
        &trust,
        &chooser_live,
        &request,
        Path::new("/nonexistent/device.db"),
        true
    )
    .is_ok());
    assert!(authorize_hardware_with_cgroup(
        &cred(1000, 4242),
        &trust,
        &chooser_live,
        &request,
        Path::new("/nonexistent/device.db"),
        true
    )
    .is_err());

    let (root, database) = device_settings_db("matrix");
    let settings = device_settings_request(
        "device-settings-scope",
        DS_ADMIN,
        Some(crate::domain::SCOPE_GLOBAL_UNPRIVILEGED),
    );
    assert!(authorize_device_settings_with_cgroup(
        &cred(2000, 4242),
        &trust,
        &live,
        &settings,
        &database,
        true
    )
    .is_ok());
    assert!(authorize_device_settings_with_cgroup(
        &cred(1000, 4242),
        &trust,
        &live,
        &settings,
        &database,
        true
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn root_may_use_the_operator_surface_even_inside_the_service() {
    let live = LiveAuthority::default();
    assert!(authorize(
        &cred(0, std::process::id() as i32),
        &trust(1000),
        &live,
        Op::ProfileList
    )
    .is_ok());
    // The daemon user inside the service cgroup is not an operator.
    assert!(authorize(
        &cred(1000, std::process::id() as i32),
        &trust(1000),
        &live,
        Op::ProfileList
    )
    .is_err());
}

#[test]
fn subscribe_refuses_empty_and_unknown_topics() {
    assert!(requested_topics(&subscribe_request(&[])).is_err());
    assert!(requested_topics(&subscribe_request(&["zigbee"])).is_err());
    assert!(requested_topics(&request("profile-list")).is_err());
    assert_eq!(
        requested_topics(&subscribe_request(&["bluetooth", "bluetooth"])).expect("topics"),
        vec![Topic::Bluetooth]
    );
    assert_eq!(
        requested_topics(&subscribe_request(&["wifi"])).expect("topics"),
        vec![Topic::Wifi]
    );
    assert_eq!(
        requested_topics(&subscribe_request(&["bluetooth", "wifi"])).expect("topics"),
        vec![Topic::Bluetooth, Topic::Wifi]
    );
}

#[test]
fn guest_and_wrong_pid_peers_are_refused_subscribe() {
    let database = Path::new("/nonexistent/device.db");

    let mut guest = subscribe_request(&["bluetooth"]);
    guest.source_profile_id = Some(crate::domain::GUEST_PROFILE_ID.to_string());
    let live = live_with(crate::domain::GUEST_PROFILE_ID, 4242);
    let err = authorize_subscribe(&cred(1000, 4242), &trust(1000), &live, &guest, database)
        .expect_err("Guest must not subscribe");
    assert!(err.0.contains("Guest"), "{}", err.0);

    // A peer that is not the live child (an emulator in the service
    // cgroup) is refused even when the source looks right.
    let mut chooser = subscribe_request(&["bluetooth"]);
    chooser.source_profile_id = Some(crate::protocol::CHOOSER_SOURCE.to_string());
    let live = live_with(crate::protocol::CHOOSER_SOURCE, 4242);
    let err = authorize_subscribe(&cred(1000, 4243), &trust(1000), &live, &chooser, database)
        .expect_err("an emulator child must not subscribe");
    assert!(err.0.contains("live session child"), "{}", err.0);
}

#[test]
fn chooser_and_onboarding_may_subscribe_but_not_mutate() {
    let database = Path::new("/nonexistent/device.db");
    for source in [
        crate::protocol::CHOOSER_SOURCE,
        crate::protocol::ONBOARDING_SOURCE,
    ] {
        let mut subscribe = subscribe_request(&["bluetooth"]);
        subscribe.source_profile_id = Some(source.to_string());
        let live = live_with(source, 4242);
        assert_eq!(
            authorize_subscribe(&cred(1000, 4242), &trust(1000), &live, &subscribe, database)
                .expect("the session source may subscribe"),
            vec![Topic::Bluetooth],
            "{source}"
        );

        // The same source is still refused a profile mutation, both by the
        // action validator and by the rpc dispatcher the daemon calls.
        let mut mutation = subscribe_request(&["bluetooth"]);
        mutation.action = Action::SetPasscode.as_str().to_string();
        mutation.source_profile_id = Some(source.to_string());
        mutation.payload.passcode = Some("123456".to_string());
        let err = crate::protocol::validate_action(
            mutation.clone().into_action_request(Action::SetPasscode),
        )
        .expect_err("a session source must not mutate profiles");
        assert!(
            err.0.contains("live permanent profile"),
            "{source}: {}",
            err.0
        );

        let mut history = crate::rpc::RequestHistory::new();
        let context = LiveContext {
            device_db: database,
            session_root: Path::new("/nonexistent/session"),
            runtime_root: Path::new("/nonexistent/session"),
            profiles_root: Path::new("/nonexistent/profiles"),
            backup_root: Path::new("/nonexistent/backups"),
            seed_defaults: &[],
            settings_policy: &[],
            runner: &crate::system_ops::SystemRunner::new(),
            now: "2026-01-01T00:00:00Z",
            bluetooth: &crate::bluetooth::NoBluetooth,
            wifi: &crate::wifi::NoWifi,
            display: &crate::display::NoDisplay,
        };
        let dispatched = dispatch(
            &cred(1000, 4242),
            &mutation,
            &trust(1000),
            &live,
            &mut history,
            &context,
        )
        .expect("dispatch answers with a refusal, not a fatal error");
        let response = match dispatched {
            Dispatched::Reply { response, .. } => response,
            Dispatched::Applied { .. } => panic!("{source} must not apply a mutation"),
        };
        assert_eq!(response.status, Status::Refused, "{source}");
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or("")
                .contains("live permanent profile"),
            "{source}: {:?}",
            response.error
        );
    }
}

#[test]
fn a_permanent_profile_may_subscribe_and_an_unknown_one_may_not() {
    let root = std::env::temp_dir().join(format!(
        "nitropied-subscribe-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let database = root.join("device.db");
    let user = crate::device::NewUser::imported_user(
        "aaa11111-1111-4111-8111-111111111111",
        "Alpha",
        "dog",
        "2026-01-01T00:00:00Z",
    );
    crate::device::Device::create(
        &database,
        &[],
        std::slice::from_ref(&user),
        "2026-01-01T00:00:00Z",
    )
    .expect("create the device database");

    let mut request = subscribe_request(&["bluetooth"]);
    request.source_profile_id = Some(user.id.clone());
    let live = live_with(&user.id, 4242);
    assert_eq!(
        authorize_subscribe(&cred(1000, 4242), &trust(1000), &live, &request, &database)
            .expect("a permanent profile may subscribe"),
        vec![Topic::Bluetooth]
    );

    let unknown = "ccc33333-3333-4333-8333-333333333333";
    request.source_profile_id = Some(unknown.to_string());
    let live = live_with(unknown, 4242);
    let err = authorize_subscribe(&cred(1000, 4242), &trust(1000), &live, &request, &database)
        .expect_err("an unknown profile must not subscribe");
    assert!(err.0.contains("not a permanent profile"), "{}", err.0);

    let _ = std::fs::remove_dir_all(&root);
}

fn display_apply_request(source: &str) -> RpcRequest {
    let mut request = device_settings_request("display-apply", source, None);
    request.payload.output = Some("HDMI-A-1".to_string());
    request.payload.mode = Some("1280x720@60.00".to_string());
    request
}

fn display_admin(
    uid: u32,
    pid: i32,
    live: &LiveAuthority,
    request: &RpcRequest,
    database: &Path,
    inside: bool,
) -> Result<String, String> {
    authorize_display_admin_with_cgroup(
        &cred(uid, pid),
        &distinct_trust(),
        live,
        request,
        database,
        inside,
    )
    .map_err(|err| err.0)
}

#[test]
fn display_changes_are_admin_only_inside_the_session_and_operator_outside() {
    let (root, database) = device_settings_db("display-admin");
    let live = live_with(DS_ADMIN, 4242);
    let admin = display_apply_request(DS_ADMIN);

    assert_eq!(
        display_admin(2000, 4242, &live, &admin, &database, true),
        Ok(DS_ADMIN.to_string()),
        "a session admin is recorded by profile id"
    );
    assert_eq!(
        display_admin(0, 1, &LiveAuthority::default(), &admin, &database, true),
        Ok("operator".to_string()),
        "root is the operator even inside the service"
    );
    assert_eq!(
        display_admin(1000, 1, &LiveAuthority::default(), &admin, &database, false),
        Ok("operator".to_string()),
        "the daemon user outside the session cgroup is an operator"
    );

    let refused = [
        (
            2000,
            4242,
            live_with(DS_USER, 4242),
            display_apply_request(DS_USER),
            "only an admin profile may change the display",
        ),
        (
            2000,
            4242,
            live_with(crate::domain::GUEST_PROFILE_ID, 4242),
            display_apply_request(crate::domain::GUEST_PROFILE_ID),
            "the Guest profile may not change the display",
        ),
        (
            2000,
            4242,
            live_with(crate::protocol::CHOOSER_SOURCE, 4242),
            display_apply_request(crate::protocol::CHOOSER_SOURCE),
            "the chooser may not change the display",
        ),
        (
            2000,
            4242,
            live_with(crate::protocol::ONBOARDING_SOURCE, 4242),
            display_apply_request(crate::protocol::ONBOARDING_SOURCE),
            "onboarding may not change the display",
        ),
        (
            2000,
            4243,
            live.clone(),
            admin.clone(),
            "rpc peer pid is not the live session child",
        ),
        (
            2000,
            4242,
            LiveAuthority::default(),
            admin.clone(),
            "no live session child is running",
        ),
        (
            1000,
            4242,
            live.clone(),
            admin.clone(),
            "rpc peer uid is not the session user",
        ),
        (
            3000,
            4242,
            live.clone(),
            admin.clone(),
            "rpc peer uid is not the daemon user, the session user or root",
        ),
        (
            2000,
            4242,
            live_with("99999999-9999-4999-8999-999999999999", 4242),
            display_apply_request("99999999-9999-4999-8999-999999999999"),
            "the display source is not a permanent profile",
        ),
    ];
    for (uid, pid, live, request, expected) in refused {
        assert_eq!(
            display_admin(uid, pid, &live, &request, &database, true),
            Err(expected.to_string()),
            "{expected}"
        );
    }

    let mut wrong_nonce = display_apply_request(DS_ADMIN);
    wrong_nonce.session_nonce = Some("0".repeat(32));
    assert!(display_admin(2000, 4242, &live, &wrong_nonce, &database, true).is_err());
    let mut wrong_source = display_apply_request(DS_USER);
    wrong_source.source_profile_id = Some(DS_USER.to_string());
    assert!(
        display_admin(2000, 4242, &live, &wrong_source, &database, true).is_err(),
        "a live child registered as the admin cannot act as another profile"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn only_display_topics_need_just_the_uid_gate_to_subscribe() {
    let distinct = distinct_trust();
    let database = Path::new("/nonexistent/device.db");
    let display = subscribe_request(&["display"]);
    assert_eq!(
        authorize_subscribe(
            &cred(2000, 1),
            &distinct,
            &LiveAuthority::default(),
            &display,
            database
        )
        .unwrap(),
        vec![Topic::Display]
    );
    assert!(authorize_subscribe(
        &cred(3000, 1),
        &distinct,
        &LiveAuthority::default(),
        &display,
        database
    )
    .is_err());
    let inside = trust(2000);
    let mixed = subscribe_request(&["display", "wifi"]);
    let live = LiveAuthority::default();
    assert!(
        authorize_subscribe(&cred(2000, 1), &inside, &live, &display, database).is_ok(),
        "a display-only subscription needs no live child"
    );
    assert!(
        authorize_subscribe(&cred(2000, 1), &inside, &live, &mixed, database).is_err(),
        "a mixed subscription needs the hardware gate"
    );
}
