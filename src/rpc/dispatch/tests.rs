use crate::domain::SettingValue;
use crate::rpc::auth::{
    authorize_device_settings, authorize_device_settings_with_cgroup, authorize_subscribe,
    LiveAuthority, PeerCred,
};
use crate::rpc::dispatch::{
    device_settings_head_response, device_settings_response, dispatch, is_valid_device_path,
    Dispatched, LiveContext, RequestHistory, RequestReplay, MAX_SESSION_REQUEST_IDS,
};
use crate::rpc::wire::{
    unavailable_wifi_snapshot, DeviceSettingsAction, DeviceSettingsHeadResult,
    DeviceSettingsRevisionsResult, DeviceSettingsScopeResult, Op, RpcEvent, RpcPayload, RpcRequest,
    RpcResponse, Status, Topic, WifiAction,
};
use std::path::Path;
use std::path::PathBuf;

use crate::rpc::tests::{
    cred, device_settings_db, device_settings_request, live_with, subscribe_request, trust,
    DS_ADMIN, DS_LATER, DS_NOW, DS_USER, SUBSCRIBE_NONCE,
};

fn session_status(context: &LiveContext<'_>, live: &LiveAuthority) -> RpcResponse {
    let request = RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        "session-status",
        None,
        None,
        RpcPayload::default(),
    );
    match dispatch(
        &cred(0, 4242),
        &request,
        &trust(1000),
        live,
        &mut RequestHistory::new(),
        context,
    )
    .expect("dispatch")
    {
        Dispatched::Reply { response, refresh } => {
            assert!(!refresh);
            response
        }
        _ => panic!("session-status must be a reply"),
    }
}

#[test]
fn session_status_reports_the_live_child_and_the_empty_state() {
    let context = LiveContext {
        device_db: Path::new("/nonexistent/device.db"),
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
    let response = session_status(&context, &LiveAuthority::default());
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("result");
    assert_eq!(result["live"], false);
    assert!(result["pid"].is_null());
    assert!(result["source"].is_null());

    let live = LiveAuthority {
        pid: Some(4242),
        source: Some("aaa11111-1111-4111-8111-111111111111".to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let response = session_status(&context, &live);
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("result");
    assert_eq!(result["live"], true);
    assert_eq!(result["pid"], 4242);
    assert_eq!(result["source"], "aaa11111-1111-4111-8111-111111111111");
}

#[test]
fn device_settings_scope_orders_and_redacts_the_guest_hash() {
    let (root, database) = device_settings_golden_db("scope");
    let request = device_settings_request(
        "device-settings-scope",
        DS_ADMIN,
        Some(crate::domain::SCOPE_GLOBAL_PRIVILEGED),
    );
    let scope = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &request,
        &database,
    )
    .expect("the admin may read the privileged scope");
    let response =
        device_settings_response(&request, DeviceSettingsAction::Scope, &scope, &database)
            .expect("scope response");
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("scope result");
    let parsed: DeviceSettingsScopeResult =
        serde_json::from_value(result.clone()).expect("scope result");
    assert_eq!(parsed.scope, crate::domain::SCOPE_GLOBAL_PRIVILEGED);
    assert_eq!(
        parsed
            .settings
            .iter()
            .map(|setting| setting.name.as_str())
            .collect::<Vec<_>>(),
        vec![
            "AllowSelfSignup",
            "EnableGuestProfile",
            "GuestRequirePasscode"
        ]
    );
    assert!(parsed.settings.iter().all(|setting| setting.kind == "bool"));
    assert!(parsed
        .settings
        .iter()
        .all(|setting| setting.value == "true"));
    assert!(parsed.settings.iter().all(|setting| !setting.enforced));
    let serialized = serde_json::to_string(&result).expect("serialize");
    assert!(!serialized.contains("GuestPasscodeHash"));
    let device = crate::device::Device::open(&database).expect("open");
    let hash = device
        .settings(crate::domain::SCOPE_GLOBAL_PRIVILEGED)
        .expect("database settings")
        .into_iter()
        .find(|row| row.key == "GuestPasscodeHash")
        .expect("the database holds the guest hash");
    assert!(!serialized.contains(&hash.value_text));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_revisions_are_newest_first_and_omit_snapshots() {
    let (root, database) = device_settings_golden_db("revisions");
    let request = device_settings_request(
        "device-settings-revisions",
        DS_ADMIN,
        Some(crate::domain::SCOPE_DEFAULTS),
    );
    let scope = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &request,
        &database,
    )
    .expect("the admin may read defaults");
    let response =
        device_settings_response(&request, DeviceSettingsAction::Revisions, &scope, &database)
            .expect("revisions response");
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("revisions result");
    let parsed: DeviceSettingsRevisionsResult =
        serde_json::from_value(result.clone()).expect("revisions result");
    assert_eq!(parsed.scope, crate::domain::SCOPE_DEFAULTS);
    assert_eq!(
        parsed
            .revisions
            .iter()
            .map(|revision| revision.id)
            .collect::<Vec<_>>(),
        vec![4, 3]
    );
    assert_eq!(parsed.revisions[0].parent_id, Some(3));
    assert_eq!(parsed.revisions[0].actor_id, DS_ADMIN);
    assert_eq!(parsed.revisions[0].summary, "Changed the theme");
    assert_eq!(parsed.revisions[0].created_at, DS_LATER);
    assert_eq!(parsed.revisions[1].parent_id, None);
    assert_eq!(parsed.revisions[1].actor_id, "system");
    assert_eq!(parsed.revisions[1].summary, "factory defaults");
    assert_eq!(parsed.revisions[1].created_at, DS_NOW);
    let serialized = serde_json::to_string(&result).expect("serialize");
    assert!(!serialized.contains("snapshot"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_head_reports_the_current_revision() {
    let (root, database) = device_settings_golden_db("head");
    let request = device_settings_request(
        "device-settings-head",
        DS_ADMIN,
        Some(crate::domain::SCOPE_DEFAULTS),
    );
    let scope = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &request,
        &database,
    )
    .expect("the admin may read the head");
    let response =
        device_settings_response(&request, DeviceSettingsAction::Head, &scope, &database)
            .expect("head response");
    assert_eq!(response.status, Status::Ok);
    let parsed: DeviceSettingsHeadResult =
        serde_json::from_value(response.result.expect("head result")).expect("head result");
    assert_eq!(parsed.scope, crate::domain::SCOPE_DEFAULTS);
    assert_eq!(parsed.revision.id, 4);
    assert_eq!(parsed.revision.parent_id, Some(3));
    assert_eq!(parsed.revision.actor_id, DS_ADMIN);
    assert_eq!(parsed.revision.summary, "Changed the theme");
    assert_eq!(parsed.revision.created_at, DS_LATER);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_scope_rejects_unknown_and_missing_scopes() {
    let (root, database) = device_settings_db("scope-validation");
    let unknown = device_settings_request("device-settings-scope", DS_ADMIN, Some("other"));
    let error = authorize_device_settings(
        &cred(0, 4242),
        &trust(1000),
        &LiveAuthority::default(),
        &unknown,
        &database,
    )
    .expect_err("an unknown scope must be refused");
    assert!(
        error.0.contains("unknown device-settings scope"),
        "{error:?}"
    );
    assert!(!error.0.contains("other"), "{error:?}");

    let missing = device_settings_request("device-settings-scope", DS_ADMIN, None);
    let error = authorize_device_settings(
        &cred(0, 4242),
        &trust(1000),
        &LiveAuthority::default(),
        &missing,
        &database,
    )
    .expect_err("a missing scope must be refused");
    assert!(
        error.0.contains("device-settings requires a scope"),
        "{error:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_head_refuses_a_scope_without_a_head() {
    let request = device_settings_request(
        "device-settings-head",
        DS_ADMIN,
        Some(crate::domain::SCOPE_DEFAULTS),
    );
    let response = device_settings_head_response(&request, crate::domain::SCOPE_DEFAULTS, None)
        .expect("head response");
    assert_eq!(response.status, Status::Refused);
    assert!(
        response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("has no head"),
        "{:?}",
        response.error
    );
}

#[test]
fn device_settings_live_admin_reads_all_scopes() {
    let (root, database) = device_settings_db("admin-scopes");
    for scope in crate::domain::SCOPES {
        let request = device_settings_request("device-settings-scope", DS_ADMIN, Some(scope));
        assert_eq!(
            authorize_device_settings(
                &cred(1000, 4242),
                &trust(1000),
                &live_with(DS_ADMIN, 4242),
                &request,
                &database
            )
            .expect("the admin may read every scope"),
            scope
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_live_user_reads_only_global_unprivileged() {
    let (root, database) = device_settings_db("user-scopes");
    let request = device_settings_request(
        "device-settings-scope",
        DS_USER,
        Some(crate::domain::SCOPE_GLOBAL_UNPRIVILEGED),
    );
    assert_eq!(
        authorize_device_settings(
            &cred(1000, 4242),
            &trust(1000),
            &live_with(DS_USER, 4242),
            &request,
            &database
        )
        .expect("a user may read the unprivileged scope"),
        crate::domain::SCOPE_GLOBAL_UNPRIVILEGED
    );
    for scope in [
        crate::domain::SCOPE_GLOBAL_PRIVILEGED,
        crate::domain::SCOPE_DEFAULTS,
    ] {
        let request = device_settings_request("device-settings-scope", DS_USER, Some(scope));
        let error = authorize_device_settings(
            &cred(1000, 4242),
            &trust(1000),
            &live_with(DS_USER, 4242),
            &request,
            &database,
        )
        .expect_err("a user may not read an admin scope");
        assert!(error.0.contains("profile role"), "{error:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_guest_chooser_and_onboarding_are_refused() {
    let (root, database) = device_settings_db("non-permanent");
    let cases = [
        (crate::domain::GUEST_PROFILE_ID, "Guest"),
        (crate::protocol::CHOOSER_SOURCE, "chooser"),
        (crate::protocol::ONBOARDING_SOURCE, "onboarding"),
    ];
    for (source, needle) in cases {
        let request =
            device_settings_request("device-settings-scope", source, Some("global_unprivileged"));
        let error = authorize_device_settings(
            &cred(1000, 4242),
            &trust(1000),
            &live_with(source, 4242),
            &request,
            &database,
        )
        .expect_err("a non-permanent source must be refused");
        assert!(error.0.contains(needle), "{source}: {error:?}");
    }
    let unknown = "ccc33333-3333-4333-8333-333333333333";
    let request = device_settings_request(
        "device-settings-scope",
        unknown,
        Some("global_unprivileged"),
    );
    let error = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &live_with(unknown, 4242),
        &request,
        &database,
    )
    .expect_err("an unknown source must be refused");
    assert!(error.0.contains("not a permanent profile"), "{error:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_wrong_pid_and_missing_live_child_are_refused() {
    let (root, database) = device_settings_db("wrong-pid");
    let request = device_settings_request(
        "device-settings-scope",
        DS_ADMIN,
        Some(crate::domain::SCOPE_GLOBAL_UNPRIVILEGED),
    );
    let error = authorize_device_settings(
        &cred(1000, 4243),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &request,
        &database,
    )
    .expect_err("an emulator child must be refused");
    assert!(error.0.contains("live session child"), "{error:?}");
    let error = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &LiveAuthority::default(),
        &request,
        &database,
    )
    .expect_err("a missing live child must be refused");
    assert!(error.0.contains("no live session child"), "{error:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_operator_and_root_read_all_scopes() {
    let (root, database) = device_settings_db("operator-root");
    for scope in crate::domain::SCOPES {
        let request = device_settings_request("device-settings-scope", DS_ADMIN, Some(scope));
        assert_eq!(
            authorize_device_settings_with_cgroup(
                &cred(1000, 4242),
                &trust(1000),
                &LiveAuthority::default(),
                &request,
                &database,
                false
            )
            .expect("an operator outside the service cgroup may read every scope"),
            scope
        );
        assert_eq!(
            authorize_device_settings(
                &cred(0, 4242),
                &trust(1000),
                &LiveAuthority::default(),
                &request,
                &database
            )
            .expect("root may read every scope"),
            scope
        );
    }
    let error = authorize_device_settings(
        &cred(1001, 4242),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &device_settings_request(
            "device-settings-scope",
            DS_ADMIN,
            Some(crate::domain::SCOPE_GLOBAL_UNPRIVILEGED),
        ),
        &database,
    )
    .expect_err("a foreign uid must be refused");
    assert!(error.0.contains("peer uid"), "{error:?}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn device_settings_golden_fixtures_round_trip() {
    let (root, database) = device_settings_golden_db("golden");
    let scope_request = device_settings_request(
        "device-settings-scope",
        DS_ADMIN,
        Some(crate::domain::SCOPE_GLOBAL_PRIVILEGED),
    );
    let scope = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &scope_request,
        &database,
    )
    .expect("scope authorization");
    let scope_result: DeviceSettingsScopeResult = serde_json::from_value(
        device_settings_response(
            &scope_request,
            DeviceSettingsAction::Scope,
            &scope,
            &database,
        )
        .expect("scope response")
        .result
        .expect("scope result"),
    )
    .expect("scope type");
    let scope_golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/device-settings-scope.golden.json"
    ))
    .expect("scope golden");
    assert_eq!(
        serde_json::to_value(&scope_result).expect("scope json"),
        scope_golden
    );
    assert_eq!(
        serde_json::from_value::<DeviceSettingsScopeResult>(scope_golden)
            .expect("scope golden parses"),
        scope_result
    );

    let revisions_request = device_settings_request(
        "device-settings-revisions",
        DS_ADMIN,
        Some(crate::domain::SCOPE_DEFAULTS),
    );
    let revisions_scope = authorize_device_settings(
        &cred(1000, 4242),
        &trust(1000),
        &live_with(DS_ADMIN, 4242),
        &revisions_request,
        &database,
    )
    .expect("revisions authorization");
    let revisions_result: DeviceSettingsRevisionsResult = serde_json::from_value(
        device_settings_response(
            &revisions_request,
            DeviceSettingsAction::Revisions,
            &revisions_scope,
            &database,
        )
        .expect("revisions response")
        .result
        .expect("revisions result"),
    )
    .expect("revisions type");
    let revisions_golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/device-settings-revisions.golden.json"
    ))
    .expect("revisions golden");
    assert_eq!(
        serde_json::to_value(&revisions_result).expect("revisions json"),
        revisions_golden
    );
    assert_eq!(
        serde_json::from_value::<DeviceSettingsRevisionsResult>(revisions_golden)
            .expect("revisions golden parses"),
        revisions_result
    );

    let head_request = device_settings_request(
        "device-settings-head",
        DS_ADMIN,
        Some(crate::domain::SCOPE_DEFAULTS),
    );
    let head_result: DeviceSettingsHeadResult = serde_json::from_value(
        device_settings_response(
            &head_request,
            DeviceSettingsAction::Head,
            &revisions_scope,
            &database,
        )
        .expect("head response")
        .result
        .expect("head result"),
    )
    .expect("head type");
    let head_golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/device-settings-head.golden.json"
    ))
    .expect("head golden");
    assert_eq!(
        serde_json::to_value(&head_result).expect("head json"),
        head_golden
    );
    assert_eq!(
        serde_json::from_value::<DeviceSettingsHeadResult>(head_golden)
            .expect("head golden parses"),
        head_result
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn device_settings_golden_db(label: &str) -> (PathBuf, PathBuf) {
    let (root, database) = device_settings_db(label);
    let mut device = crate::device::Device::open(&database).expect("open the database");
    let settings = [SettingValue {
        name: "Theme".to_string(),
        kind: "string".to_string(),
        value: "dark".to_string(),
    }];
    device
        .update_device_settings(
            DS_ADMIN,
            crate::domain::SCOPE_DEFAULTS,
            &crate::device::DeviceSettingsUpdate {
                settings: &settings,
                enforced: None,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Changed the theme",
            },
            DS_LATER,
        )
        .expect("append the golden revision");
    (root, database)
}

struct RecordingBluetooth {
    commands: std::sync::Mutex<Vec<crate::bluetooth::BluetoothCommand>>,
    snapshot: crate::bluetooth::BluetoothSnapshot,
    refuse: Option<String>,
}

impl RecordingBluetooth {
    fn new() -> Self {
        Self {
            commands: std::sync::Mutex::new(Vec::new()),
            snapshot: crate::bluetooth::BluetoothSnapshot {
                adapter_name: "recorder".to_string(),
                sequence: 3,
                ..crate::bluetooth::BluetoothSnapshot::default()
            },
            refuse: None,
        }
    }

    fn full() -> Self {
        Self {
            refuse: Some("the Bluetooth worker queue is full".to_string()),
            ..Self::new()
        }
    }

    fn commands(&self) -> Vec<crate::bluetooth::BluetoothCommand> {
        self.commands.lock().expect("commands").clone()
    }
}

impl crate::bluetooth::BluetoothControl for RecordingBluetooth {
    fn snapshot(&self) -> crate::bluetooth::BluetoothSnapshot {
        self.snapshot.clone()
    }

    fn try_command(&self, command: crate::bluetooth::BluetoothCommand) -> Result<(), String> {
        if let Some(error) = &self.refuse {
            return Err(error.clone());
        }
        self.commands.lock().expect("commands").push(command);
        Ok(())
    }

    fn clear_all_devices(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

fn bluetooth_request(action: &str, payload: RpcPayload) -> RpcRequest {
    RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        action,
        Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        Some(SUBSCRIBE_NONCE.to_string()),
        payload,
    )
}

fn chooser_live(pid: i32) -> LiveAuthority {
    LiveAuthority {
        pid: Some(pid),
        source: Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        nonce: Some(SUBSCRIBE_NONCE.to_string()),
    }
}

fn dispatch_bluetooth(
    request: &RpcRequest,
    control: &RecordingBluetooth,
    cred: &PeerCred,
    live: &LiveAuthority,
) -> RpcResponse {
    dispatch_bluetooth_at(
        request,
        control,
        cred,
        live,
        Path::new("/nonexistent/device.db"),
    )
}

fn dispatch_bluetooth_at(
    request: &RpcRequest,
    control: &RecordingBluetooth,
    cred: &PeerCred,
    live: &LiveAuthority,
    database: &Path,
) -> RpcResponse {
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
        bluetooth: control,
        wifi: &crate::wifi::NoWifi,
        display: &crate::display::NoDisplay,
    };
    let dispatched = dispatch(
        cred,
        request,
        &trust(1000),
        live,
        &mut RequestHistory::new(),
        &context,
    )
    .expect("dispatch returns a reply");
    match dispatched {
        Dispatched::Reply { response, .. } => response,
        Dispatched::Applied { .. } => panic!("a bluetooth action is never applied"),
    }
}

#[test]
fn bluetooth_device_paths_are_validated_strictly() {
    for valid in [
        "/org/bluez/hci0/dev_AA_BB",
        "/org/bluez/hci0",
        "/a",
        "/a1/B_2",
    ] {
        assert!(is_valid_device_path(valid), "{valid}");
    }
    for invalid in [
        "",
        "/",
        "relative/path",
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/a/",
        "/a b",
        "/a\tb",
        "/a-b",
        "/a.b",
    ] {
        assert!(!is_valid_device_path(invalid), "{invalid:?}");
    }
}

#[test]
fn every_bluetooth_action_reaches_the_worker() {
    use crate::bluetooth::BluetoothCommand;
    let control = RecordingBluetooth::new();
    let cred = cred(1000, 4242);
    let live = chooser_live(4242);

    let payload = RpcPayload {
        powered: Some(true),
        enabled: Some(true),
        device_path: Some("/org/bluez/hci0/dev_AA_BB".to_string()),
        ..RpcPayload::default()
    };

    for action in [
        "bluetooth-set-powered",
        "bluetooth-set-pairing-enabled",
        "bluetooth-start-discovery",
        "bluetooth-stop-discovery",
        "bluetooth-pair",
        "bluetooth-connect",
        "bluetooth-disconnect",
        "bluetooth-forget",
    ] {
        let request = bluetooth_request(action, payload.clone());
        let response = dispatch_bluetooth(&request, &control, &cred, &live);
        assert_eq!(
            response.status,
            Status::Ok,
            "{action}: {:?}",
            response.error
        );
        assert_eq!(response.result, Some(serde_json::json!({"accepted": true})));
    }

    assert_eq!(
        control.commands(),
        vec![
            BluetoothCommand::SetPowered(true),
            BluetoothCommand::SetPairingEnabled(true),
            BluetoothCommand::StartDiscovery,
            BluetoothCommand::StopDiscovery,
            BluetoothCommand::Pair("/org/bluez/hci0/dev_AA_BB".to_string()),
            BluetoothCommand::Connect("/org/bluez/hci0/dev_AA_BB".to_string()),
            BluetoothCommand::Disconnect("/org/bluez/hci0/dev_AA_BB".to_string()),
            BluetoothCommand::Forget("/org/bluez/hci0/dev_AA_BB".to_string()),
        ]
    );
}

#[test]
fn the_bluetooth_snapshot_action_returns_the_published_snapshot() {
    let control = RecordingBluetooth::new();
    let response = dispatch_bluetooth(
        &bluetooth_request("bluetooth-snapshot", RpcPayload::default()),
        &control,
        &cred(1000, 4242),
        &chooser_live(4242),
    );
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("result");
    assert_eq!(
        result["snapshot"]["adapterName"],
        serde_json::json!("recorder")
    );
    assert_eq!(result["snapshot"]["sequence"], serde_json::json!(3));
    assert!(control.commands().is_empty(), "a snapshot is not a command");
}

#[test]
fn invalid_bluetooth_arguments_are_refused_before_the_worker() {
    let control = RecordingBluetooth::new();
    let cred = cred(1000, 4242);
    let live = chooser_live(4242);

    for path in ["", "/", "/a//b", "/a/../b", "/a/"] {
        let payload = RpcPayload {
            device_path: Some(path.to_string()),
            ..RpcPayload::default()
        };
        let response = dispatch_bluetooth(
            &bluetooth_request("bluetooth-forget", payload),
            &control,
            &cred,
            &live,
        );
        assert_eq!(response.status, Status::Refused, "{path:?}");
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or("")
                .contains("invalid Bluetooth device path"),
            "{path:?}: {:?}",
            response.error
        );
    }

    // Missing fields are refused too.
    for action in ["bluetooth-forget", "bluetooth-pair"] {
        let response = dispatch_bluetooth(
            &bluetooth_request(action, RpcPayload::default()),
            &control,
            &cred,
            &live,
        );
        assert_eq!(response.status, Status::Refused, "{action}");
    }
    let response = dispatch_bluetooth(
        &bluetooth_request("bluetooth-set-powered", RpcPayload::default()),
        &control,
        &cred,
        &live,
    );
    assert_eq!(response.status, Status::Refused);
    let response = dispatch_bluetooth(
        &bluetooth_request("bluetooth-set-pairing-enabled", RpcPayload::default()),
        &control,
        &cred,
        &live,
    );
    assert_eq!(response.status, Status::Refused);
    assert!(control.commands().is_empty(), "nothing reached the worker");
}

#[test]
fn a_full_bluetooth_queue_is_refused_without_blocking() {
    let control = RecordingBluetooth::full();
    let payload = RpcPayload {
        powered: Some(true),
        ..RpcPayload::default()
    };
    let response = dispatch_bluetooth(
        &bluetooth_request("bluetooth-set-powered", payload),
        &control,
        &cred(1000, 4242),
        &chooser_live(4242),
    );
    assert_eq!(response.status, Status::Refused);
    assert!(
        response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("queue is full"),
        "{:?}",
        response.error
    );
}

#[test]
fn bluetooth_authorization_matches_the_hardware_policy() {
    let control = RecordingBluetooth::new();
    let payload = RpcPayload::default();
    let request = bluetooth_request("bluetooth-snapshot", payload);

    // Operator: root anywhere, the daemon user outside the service cgroup.
    assert_eq!(
        dispatch_bluetooth(
            &request,
            &control,
            &cred(0, 4243),
            &LiveAuthority::default()
        )
        .status,
        Status::Ok
    );

    // The live child as chooser and onboarding.
    for source in [
        crate::protocol::CHOOSER_SOURCE,
        crate::protocol::ONBOARDING_SOURCE,
    ] {
        let mut request = bluetooth_request("bluetooth-snapshot", RpcPayload::default());
        request.source_profile_id = Some(source.to_string());
        let live = LiveAuthority {
            pid: Some(4242),
            source: Some(source.to_string()),
            nonce: Some(SUBSCRIBE_NONCE.to_string()),
        };
        assert_eq!(
            dispatch_bluetooth(&request, &control, &cred(1000, 4242), &live).status,
            Status::Ok,
            "{source}"
        );
    }

    // Guest is refused even when it is the live child.
    let mut guest = bluetooth_request("bluetooth-snapshot", RpcPayload::default());
    guest.source_profile_id = Some(crate::domain::GUEST_PROFILE_ID.to_string());
    let guest_live = LiveAuthority {
        pid: Some(4242),
        source: Some(crate::domain::GUEST_PROFILE_ID.to_string()),
        nonce: Some(SUBSCRIBE_NONCE.to_string()),
    };
    let response = dispatch_bluetooth(&guest, &control, &cred(1000, 4242), &guest_live);
    assert_eq!(response.status, Status::Refused);
    assert!(
        response.error.as_deref().unwrap_or("").contains("Guest"),
        "{:?}",
        response.error
    );

    // A wrong pid (an emulator in the service cgroup) is refused.
    let response = dispatch_bluetooth(
        &bluetooth_request("bluetooth-snapshot", RpcPayload::default()),
        &control,
        &cred(1000, 4243),
        &chooser_live(4242),
    );
    assert_eq!(response.status, Status::Refused);
    assert!(
        response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("live session child"),
        "{:?}",
        response.error
    );
}

#[test]
fn a_permanent_profile_may_use_bluetooth_and_an_unknown_one_may_not() {
    let root = std::env::temp_dir().join(format!(
        "nitropied-bluetooth-{}-{}",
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

    let control = RecordingBluetooth::new();
    let mut request = bluetooth_request("bluetooth-snapshot", RpcPayload::default());
    request.source_profile_id = Some(user.id.clone());
    let live = LiveAuthority {
        pid: Some(4242),
        source: Some(user.id.clone()),
        nonce: Some(SUBSCRIBE_NONCE.to_string()),
    };
    assert_eq!(
        dispatch_bluetooth_at(&request, &control, &cred(1000, 4242), &live, &database).status,
        Status::Ok
    );

    let unknown = "ccc33333-3333-4333-8333-333333333333";
    request.source_profile_id = Some(unknown.to_string());
    let live = LiveAuthority {
        pid: Some(4242),
        source: Some(unknown.to_string()),
        nonce: Some(SUBSCRIBE_NONCE.to_string()),
    };
    let response = dispatch_bluetooth_at(&request, &control, &cred(1000, 4242), &live, &database);
    assert_eq!(response.status, Status::Refused);
    assert!(
        response
            .error
            .as_deref()
            .unwrap_or("")
            .contains("not a permanent profile"),
        "{:?}",
        response.error
    );

    let _ = std::fs::remove_dir_all(&root);
}

struct RecordingWifi {
    commands: std::sync::Mutex<Vec<crate::wifi::WifiCommand>>,
    snapshot: crate::wifi::WifiSnapshot,
    refuse: Option<String>,
}

impl RecordingWifi {
    fn new() -> Self {
        Self {
            commands: std::sync::Mutex::new(Vec::new()),
            snapshot: crate::wifi::WifiSnapshot::default(),
            refuse: None,
        }
    }

    fn command_count(&self) -> usize {
        self.commands.lock().expect("commands").len()
    }

    fn with_last<T>(&self, inspect: impl FnOnce(&crate::wifi::WifiCommand) -> T) -> T {
        let commands = self.commands.lock().expect("commands");
        inspect(commands.last().expect("a command"))
    }
}

impl crate::wifi::WifiControl for RecordingWifi {
    fn snapshot(&self) -> crate::wifi::WifiSnapshot {
        self.snapshot.clone()
    }

    fn try_command(&self, command: crate::wifi::WifiCommand) -> Result<(), String> {
        if let Some(error) = &self.refuse {
            return Err(error.clone());
        }
        self.commands.lock().expect("commands").push(command);
        Ok(())
    }

    fn clear_all_networks(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

fn wifi_request(action: &str, payload: RpcPayload) -> RpcRequest {
    RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        action,
        Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        Some(SUBSCRIBE_NONCE.to_string()),
        payload,
    )
}

fn dispatch_wifi(request: &RpcRequest, control: &RecordingWifi) -> RpcResponse {
    let context = LiveContext {
        device_db: Path::new("/nonexistent/device.db"),
        session_root: Path::new("/nonexistent/session"),
        runtime_root: Path::new("/nonexistent/session"),
        profiles_root: Path::new("/nonexistent/profiles"),
        backup_root: Path::new("/nonexistent/backups"),
        seed_defaults: &[],
        settings_policy: &[],
        runner: &crate::system_ops::SystemRunner::new(),
        now: "2026-01-01T00:00:00Z",
        bluetooth: &crate::bluetooth::NoBluetooth,
        wifi: control,
        display: &crate::display::NoDisplay,
    };
    let dispatched = dispatch(
        &cred(1000, 4242),
        request,
        &trust(1000),
        &chooser_live(4242),
        &mut RequestHistory::new(),
        &context,
    )
    .expect("dispatch returns a reply");
    match dispatched {
        Dispatched::Reply { response, .. } => response,
        Dispatched::Applied { .. } => panic!("a wifi action is never applied"),
    }
}

#[test]
fn wifi_actions_parse_and_name() {
    let actions = [
        (WifiAction::Snapshot, "wifi-snapshot"),
        (WifiAction::SetPowered, "wifi-set-powered"),
        (WifiAction::StartScan, "wifi-start-scan"),
        (WifiAction::Connect, "wifi-connect"),
        (
            WifiAction::ConnectWithPassword,
            "wifi-connect-with-password",
        ),
        (WifiAction::Disconnect, "wifi-disconnect"),
        (WifiAction::Forget, "wifi-forget"),
    ];
    for (action, name) in actions {
        assert_eq!(action.name(), name);
        assert_eq!(WifiAction::parse(name), Some(action));
        assert_eq!(Op::parse(name), Some(Op::Wifi(action)));
    }
    assert_eq!(WifiAction::parse("wifi-pair"), None);
}

#[test]
fn wifi_snapshot_returns_the_control_snapshot() {
    let mut control = RecordingWifi::new();
    control.snapshot.available = true;
    control.snapshot.powered = true;
    control.snapshot.interface_name = "wlan0".to_string();
    let response = dispatch_wifi(
        &wifi_request("wifi-snapshot", RpcPayload::default()),
        &control,
    );
    assert_eq!(response.status, Status::Ok);
    let result = response.result.expect("result");
    assert_eq!(result["snapshot"]["available"], serde_json::json!(true));
    assert_eq!(
        result["snapshot"]["interfaceName"],
        serde_json::json!("wlan0")
    );
    assert_eq!(control.command_count(), 0, "a snapshot is not a command");
}

#[test]
fn wifi_commands_are_enqueued() {
    let control = RecordingWifi::new();

    let response = dispatch_wifi(
        &wifi_request(
            "wifi-set-powered",
            RpcPayload {
                powered: Some(true),
                ..RpcPayload::default()
            },
        ),
        &control,
    );
    assert_eq!(response.status, Status::Ok);
    assert_eq!(control.with_last(|command| command.name()), "set-powered");

    for (action, name) in [
        ("wifi-start-scan", "start-scan"),
        ("wifi-disconnect", "disconnect"),
    ] {
        let response = dispatch_wifi(&wifi_request(action, RpcPayload::default()), &control);
        assert_eq!(response.status, Status::Ok);
        assert_eq!(control.with_last(|command| command.name()), name);
    }

    let response = dispatch_wifi(
        &wifi_request(
            "wifi-connect",
            RpcPayload {
                ssid: Some("Cafe".to_string()),
                ..RpcPayload::default()
            },
        ),
        &control,
    );
    assert_eq!(response.status, Status::Ok);
    assert_eq!(
        control.with_last(|command| command.ssid().map(|ssid| ssid.to_vec())),
        Some(b"Cafe".to_vec())
    );

    let response = dispatch_wifi(
        &wifi_request(
            "wifi-forget",
            RpcPayload {
                ssid: Some("Cafe".to_string()),
                ..RpcPayload::default()
            },
        ),
        &control,
    );
    assert_eq!(response.status, Status::Ok);
    assert_eq!(control.with_last(|command| command.name()), "forget");
    assert_eq!(control.command_count(), 5);
}

#[test]
fn wifi_connect_with_password_keeps_the_secret_redacted() {
    let control = RecordingWifi::new();
    let passphrase = crate::wifi::Secret::new("correct horse battery");
    let response = dispatch_wifi(
        &wifi_request(
            "wifi-connect-with-password",
            RpcPayload {
                ssid: Some("Cafe".to_string()),
                passphrase: Some(passphrase),
                ..RpcPayload::default()
            },
        ),
        &control,
    );
    assert_eq!(response.status, Status::Ok);
    assert_eq!(
        control.with_last(|command| command.name()),
        "connect-with-password"
    );
    control.with_last(|command| match command {
        crate::wifi::WifiCommand::ConnectWithPassword { passphrase, .. } => {
            assert_eq!(passphrase.as_bytes(), b"correct horse battery");
        }
        other => panic!("unexpected command: {other:?}"),
    });
    let rendered = control.with_last(|command| format!("{command:?}"));
    assert!(rendered.contains("redacted"), "{rendered}");
    assert!(!rendered.contains("correct horse"), "{rendered}");
}

#[test]
fn wifi_requests_validate_the_ssid_and_passphrase() {
    let control = RecordingWifi::new();
    for payload in [
        RpcPayload::default(),
        RpcPayload {
            ssid: Some(String::new()),
            ..RpcPayload::default()
        },
        RpcPayload {
            ssid: Some("x".repeat(33)),
            ..RpcPayload::default()
        },
    ] {
        let response = dispatch_wifi(&wifi_request("wifi-connect", payload), &control);
        assert_eq!(response.status, Status::Refused);
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or("")
                .contains("1..=32 bytes"),
            "{:?}",
            response.error
        );
    }

    let response = dispatch_wifi(
        &wifi_request(
            "wifi-connect-with-password",
            RpcPayload {
                ssid: Some("Cafe".to_string()),
                ..RpcPayload::default()
            },
        ),
        &control,
    );
    assert_eq!(response.status, Status::Refused);
    assert!(response
        .error
        .as_deref()
        .unwrap_or("")
        .contains("needs a passphrase"));
    assert_eq!(control.command_count(), 0);
}

#[test]
fn wifi_commands_are_refused_when_the_worker_is_unavailable() {
    let mut control = RecordingWifi::new();
    control.refuse = Some("the Wi-Fi worker is not running".to_string());
    let response = dispatch_wifi(
        &wifi_request(
            "wifi-connect",
            RpcPayload {
                ssid: Some("Cafe".to_string()),
                ..RpcPayload::default()
            },
        ),
        &control,
    );
    assert_eq!(response.status, Status::Refused);
    assert_eq!(
        response.error.as_deref(),
        Some("the Wi-Fi worker is not running")
    );
}

#[test]
fn wifi_guest_is_refused_by_the_hardware_authority() {
    let database = Path::new("/nonexistent/device.db");
    let mut guest = subscribe_request(&["wifi"]);
    guest.source_profile_id = Some(crate::domain::GUEST_PROFILE_ID.to_string());
    let guest_live = live_with(crate::domain::GUEST_PROFILE_ID, 4242);
    let error = authorize_subscribe(
        &cred(1000, 4242),
        &trust(1000),
        &guest_live,
        &guest,
        database,
    )
    .expect_err("Guest must be refused");
    assert_eq!(error.0, "the Guest profile may not use hardware services");

    let mut chooser = subscribe_request(&["wifi"]);
    chooser.source_profile_id = Some(crate::protocol::CHOOSER_SOURCE.to_string());
    let chooser_live = live_with(crate::protocol::CHOOSER_SOURCE, 4242);
    assert!(authorize_subscribe(
        &cred(1000, 4242),
        &trust(1000),
        &chooser_live,
        &chooser,
        database
    )
    .is_ok());
}

#[test]
fn the_wifi_unavailable_snapshot_is_the_canonical_default() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/wifi-unavailable.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    assert_eq!(unavailable_wifi_snapshot(), golden);
}

#[test]
fn the_wifi_event_golden_fixture_matches_the_wire_contract() {
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/data/wifi-event.golden.json"))
            .expect("golden fixture is valid JSON");
    let snapshot = crate::wifi::WifiSnapshot::default();
    let event = RpcEvent::new(
        Topic::Wifi,
        serde_json::to_value(&snapshot).expect("snapshot"),
    );
    assert_eq!(serde_json::to_value(&event).expect("event"), golden);
}

#[test]
fn request_history_scopes_ids_to_the_live_nonce_and_keeps_durable_last() {
    let mut history = RequestHistory::new();
    history.begin_session("nonce-a");
    assert_eq!(history.accept("nonce-a", "seen-a"), RequestReplay::Fresh);
    assert_eq!(history.check("nonce-a", "seen-a"), RequestReplay::Duplicate);
    assert_eq!(
        history.accept("nonce-a", "seen-a"),
        RequestReplay::Duplicate
    );
    history.mark_last_request_id("durable");
    history.end_session();
    assert_eq!(history.check("nonce-a", "seen-a"), RequestReplay::Fresh);
    assert_eq!(
        history.check("nonce-a", "durable"),
        RequestReplay::Duplicate
    );
    history.begin_session("nonce-b");
    assert_eq!(history.check("nonce-b", "seen-a"), RequestReplay::Fresh);
    assert_eq!(
        history.check("nonce-b", "durable"),
        RequestReplay::Duplicate
    );
    assert_eq!(
        history.accept("nonce-b", "durable"),
        RequestReplay::Duplicate
    );
    assert_eq!(history.accept("nonce-b", "seen-a"), RequestReplay::Fresh);
    assert_eq!(history.check("nonce-b", "seen-a"), RequestReplay::Duplicate);
}

#[test]
fn request_history_caps_a_session_and_fails_closed_without_eviction() {
    let mut history = RequestHistory::new();
    let nonce = "cap-nonce";
    let first = "00000000000000000000000000000001";
    history.begin_session(nonce);
    assert_eq!(history.accept(nonce, first), RequestReplay::Fresh);
    for index in 2..=MAX_SESSION_REQUEST_IDS {
        assert_eq!(
            history.accept(nonce, &format!("{index:032x}")),
            RequestReplay::Fresh
        );
    }
    assert_eq!(history.request_ids.len(), MAX_SESSION_REQUEST_IDS);
    assert_eq!(history.check(nonce, first), RequestReplay::Duplicate);
    assert_eq!(history.accept(nonce, first), RequestReplay::Duplicate);
    let overflow = format!("{:032x}", MAX_SESSION_REQUEST_IDS + 1);
    assert_eq!(history.check(nonce, &overflow), RequestReplay::Full);
    assert_eq!(history.accept(nonce, &overflow), RequestReplay::Full);
    assert_eq!(history.request_ids.len(), MAX_SESSION_REQUEST_IDS);
    assert_eq!(history.check(nonce, first), RequestReplay::Duplicate);

    history.end_session();
    assert!(history.request_ids.is_empty());
    assert_eq!(
        history.accept("next-nonce", &overflow),
        RequestReplay::Fresh
    );
    assert_eq!(history.accept("next-nonce", first), RequestReplay::Fresh);
}

#[test]
fn dispatch_refuses_duplicate_and_full_rpc_history_before_mutating() {
    let (root, database) = device_settings_db("replay-rpc");
    let mut history = RequestHistory::new();
    history.begin_session(SUBSCRIBE_NONCE);
    let live = live_with(DS_ADMIN, 4242);
    let context = LiveContext {
        device_db: &database,
        session_root: database.parent().expect("session root"),
        runtime_root: database.parent().expect("runtime root"),
        profiles_root: Path::new("/nonexistent/profiles"),
        backup_root: Path::new("/nonexistent/backups"),
        seed_defaults: &[],
        settings_policy: &[],
        runner: &crate::system_ops::SystemRunner::new(),
        now: DS_NOW,
        bluetooth: &crate::bluetooth::NoBluetooth,
        wifi: &crate::wifi::NoWifi,
        display: &crate::display::NoDisplay,
    };
    let request = RpcRequest::new(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        "update-profile",
        Some(DS_ADMIN.to_string()),
        Some(SUBSCRIBE_NONCE.to_string()),
        RpcPayload {
            display_name: Some("Renamed".to_string()),
            avatar: Some("cat".to_string()),
            ..RpcPayload::default()
        },
    );
    let first = dispatch(
        &cred(1000, 4242),
        &request,
        &trust(1000),
        &live,
        &mut history,
        &context,
    )
    .expect("first dispatch");
    match first {
        Dispatched::Applied { response, .. } => assert_eq!(response.status, Status::Ok),
        Dispatched::Reply { response, .. } => panic!("unexpected reply: {response:?}"),
    }
    let duplicate = dispatch(
        &cred(1000, 4242),
        &request,
        &trust(1000),
        &live,
        &mut history,
        &context,
    )
    .expect("duplicate dispatch");
    match duplicate {
        Dispatched::Reply { response, .. } => {
            assert_eq!(response.status, Status::Refused);
            assert_eq!(
                response.error.as_deref(),
                Some("rpc requestId was already consumed")
            );
        }
        Dispatched::Applied { .. } => panic!("duplicate must not apply"),
    }

    for index in 1..MAX_SESSION_REQUEST_IDS {
        assert_eq!(
            history.accept(SUBSCRIBE_NONCE, &format!("{index:032x}")),
            RequestReplay::Fresh
        );
    }
    assert_eq!(history.request_ids.len(), MAX_SESSION_REQUEST_IDS);
    let full = RpcRequest::new(
        format!("{:032x}", MAX_SESSION_REQUEST_IDS),
        "update-profile",
        Some(DS_ADMIN.to_string()),
        Some(SUBSCRIBE_NONCE.to_string()),
        RpcPayload {
            display_name: Some("Overflow".to_string()),
            avatar: Some("cat".to_string()),
            ..RpcPayload::default()
        },
    );
    let refused = dispatch(
        &cred(1000, 4242),
        &full,
        &trust(1000),
        &live,
        &mut history,
        &context,
    )
    .expect("full dispatch");
    match refused {
        Dispatched::Reply { response, .. } => {
            assert_eq!(response.status, Status::Refused);
            assert_eq!(
                response.error.as_deref(),
                Some("session request history is full; restart the session to accept new requests")
            );
        }
        Dispatched::Applied { .. } => panic!("a full history must fail closed"),
    }
    let duplicate_again = dispatch(
        &cred(1000, 4242),
        &request,
        &trust(1000),
        &live,
        &mut history,
        &context,
    )
    .expect("duplicate at cap");
    match duplicate_again {
        Dispatched::Reply { response, .. } => {
            assert_eq!(
                response.error.as_deref(),
                Some("rpc requestId was already consumed")
            );
        }
        Dispatched::Applied { .. } => panic!("duplicate at cap must not apply"),
    }
    assert_eq!(history.request_ids.len(), MAX_SESSION_REQUEST_IDS);
    let device = crate::device::Device::open(&database).expect("open");
    assert_eq!(
        device
            .user_by_id(DS_ADMIN)
            .expect("read")
            .expect("admin")
            .display_name,
        "Renamed"
    );
    let _ = std::fs::remove_dir_all(&root);
}
