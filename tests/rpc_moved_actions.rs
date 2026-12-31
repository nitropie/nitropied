//! Every moved action is exercised over a real Unix socket against a temporary
//! device database. The policy under test is `rpc::dispatch`, the same entry
//! point `nitropied` uses; only the in-place republish (`sync_view`) is the
//! daemon's own step.

use nitropied::bluetooth::{BluetoothCommand, BluetoothControl, BluetoothSnapshot};
use nitropied::device::{self, Device, NewUser};
use nitropied::domain;
use nitropied::domain::SettingValue;
use nitropied::passcode;
use nitropied::rpc::{
    self, Dispatched, Handled, LiveAuthority, LiveContext, PeerCred, RpcPayload, RpcRequest,
    RpcResponse, RpcServer, Status,
};
use nitropied::system_ops::SystemRunner;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const ADMIN_ID: &str = "11111111-1111-4111-8111-111111111111";
const USER_ID: &str = "22222222-2222-4222-8222-222222222222";
const NONCE: &str = "ffffffffffffffffffffffffffffffff";
const NOW: &str = "2026-12-01T00:00:00Z";

/// The moved-action tests never touch Bluetooth.
struct NoBluetooth;

impl BluetoothControl for NoBluetooth {
    fn snapshot(&self) -> BluetoothSnapshot {
        BluetoothSnapshot::default()
    }

    fn try_command(&self, _command: BluetoothCommand) -> Result<(), String> {
        Err("the Bluetooth service is unavailable".to_string())
    }

    fn clear_all_devices(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

fn scratch(label: &str) -> PathBuf {
    // A Unix socket path is limited to ~104 bytes; keep the fixture root short.
    let short: String = label.chars().filter(|c| *c != '-').take(8).collect();
    let root = PathBuf::from("/tmp").join(format!("np{}-{short}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

fn setting(name: &str, kind: &str, value: &str) -> SettingValue {
    SettingValue {
        name: name.to_string(),
        kind: kind.to_string(),
        value: value.to_string(),
    }
}

fn users() -> Vec<NewUser> {
    let mut admin = NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW);
    admin.must_set_password = false;
    admin.passcode_hash = Some(passcode::hash("123456").expect("hash"));
    let mut user = NewUser::imported_user(USER_ID, "Beta", "cat", NOW);
    user.passcode_hash = Some(passcode::hash("654321").expect("hash"));
    user.require_for_login = true;
    vec![admin, user]
}

struct Fixture {
    root: PathBuf,
    session: PathBuf,
    profiles: PathBuf,
    backups: PathBuf,
    db: PathBuf,
    live: LiveAuthority,
    history: rpc::RequestHistory,
    seed_defaults: Vec<SettingValue>,
    runner: SystemRunner,
    next_id: u64,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = scratch(label);
        let session = root.join("session");
        let profiles = root.join("profiles");
        let backups = root.join("backups");
        for path in [&session, &profiles, &backups] {
            std::fs::create_dir_all(path).expect("directory");
        }
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o750))
            .expect("profiles mode");
        let db = Device::path_for(&session);
        Device::create(&db, &[setting("Theme", "string", "linear")], &users(), NOW)
            .expect("create the device database");
        Self {
            root,
            session,
            profiles,
            backups,
            db,
            live: LiveAuthority {
                pid: Some(std::process::id() as i32),
                source: Some(ADMIN_ID.to_string()),
                nonce: Some(NONCE.to_string()),
            },
            history: rpc::RequestHistory::new(),
            seed_defaults: vec![setting("Theme", "string", "linear")],
            runner: SystemRunner::new(),
            next_id: 0,
        }
    }

    fn request(&mut self, action: &str, payload: RpcPayload) -> RpcRequest {
        self.next_id += 1;
        RpcRequest::new(
            format!("{:032x}", self.next_id),
            action,
            Some(ADMIN_ID.to_string()),
            Some(NONCE.to_string()),
            payload,
        )
    }

    fn open(&self) -> Device {
        Device::open(&self.db).expect("open the device database")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // The RpcServer is declared after the fixture in every test, so it is
        // dropped first and this can remove the socket directory.
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Serves exactly one client request over a real socket. Operator calls use a
/// synthetic root credential so the temporary test process can exercise the
/// operator surface; the kernel-credential path itself is covered by the
/// `authorize` tests.
fn round_trip(server: &mut RpcServer, request: &RpcRequest, fixture: &mut Fixture) -> RpcResponse {
    let path = server.path().to_path_buf();
    let outbound = request.clone();
    let client = std::thread::spawn(move || {
        rpc::call(&path, &outbound, Duration::from_secs(10)).expect("rpc call")
    });
    let mut history = std::mem::take(&mut fixture.history);
    let live = fixture.live.clone();
    let context = LiveContext {
        device_db: &fixture.db,
        session_root: &fixture.session,
        runtime_root: &fixture.session,
        profiles_root: &fixture.profiles,
        backup_root: &fixture.backups,
        seed_defaults: &fixture.seed_defaults,
        settings_policy: &[],
        runner: &fixture.runner,
        now: NOW,
        bluetooth: &NoBluetooth,
        wifi: &nitropied::wifi::NoWifi,
        display: &nitropied::display::NoDisplay,
    };
    let mut served = false;
    for _ in 0..300 {
        let mut fds = Vec::new();
        let slots = server.append_poll(&mut fds);
        let mut wait = fds.clone();
        for entry in &mut wait {
            entry.revents = 0;
        }
        nitropied::sys::poll(&mut wait, 50).expect("poll");
        let mut reply: Option<RpcResponse> = None;
        server.service(&wait, &slots, Instant::now(), &mut |cred, request| {
            let op = request.op().expect("op");
            let effective = if op.is_operator() {
                PeerCred { uid: 0, ..*cred }
            } else {
                *cred
            };
            let dispatched = rpc::dispatch(
                &effective,
                request,
                &rpc::SessionTrust::legacy(nitropied::sys::geteuid()),
                &live,
                &mut history,
                &context,
            )
            .expect("dispatch");
            served = true;
            let response = match dispatched {
                Dispatched::Reply { response, .. } => response,
                Dispatched::Applied { response, .. } => response,
            };
            reply = Some(response.clone());
            Handled::Reply(response)
        });
        if served {
            let handler = reply.expect("handler reply");
            let client_response = client.join().expect("client thread");
            assert_eq!(client_response.request_id, request.request_id);
            assert_eq!(client_response.status, handler.status);
            assert_eq!(client_response.error, handler.error);
            fixture.history = history;
            return client_response;
        }
    }
    fixture.history = history;
    panic!("the daemon never served {request:?}");
}

#[test]
fn update_profile_over_the_socket() {
    let mut fixture = Fixture::new("update-profile");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "update-profile",
        RpcPayload {
            display_name: Some("Alpha Two".to_string()),
            avatar: Some("cat".to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok);
    let user = fixture
        .open()
        .user_by_id(ADMIN_ID)
        .expect("user")
        .expect("row");
    assert_eq!(user.display_name, "Alpha Two");
    assert_eq!(user.avatar_id, "cat");
}

#[test]
fn set_passcode_returns_the_live_gate_over_the_socket() {
    let mut fixture = Fixture::new("set-passcode");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "set-passcode",
        RpcPayload {
            passcode: Some("987654".to_string()),
            require_for_login: Some(true),
            require_for_kiosk: Some(true),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let result = response.result.expect("result");
    let gates = &result["gates"];
    assert_eq!(gates["requireForLogin"], true);
    assert_eq!(gates["requireForKiosk"], true);
    assert_eq!(gates["hasPasscode"], true);
    let hash = gates["passcodeHash"].as_str().expect("hash");
    assert!(passcode::verify(hash, "987654"));
}

#[test]
fn update_user_role_over_the_socket() {
    let mut fixture = Fixture::new("update-role");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "update-user-role",
        RpcPayload {
            target_user_id: Some(USER_ID.to_string()),
            role: Some("admin".to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let user = fixture
        .open()
        .user_by_id(USER_ID)
        .expect("user")
        .expect("row");
    assert!(user.is_admin());
}

#[test]
fn delete_a_non_self_user_over_the_socket() {
    let mut fixture = Fixture::new("delete-user");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "delete-user",
        RpcPayload {
            target_user_id: Some(USER_ID.to_string()),
            passcode: Some("123456".to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    assert_eq!(fixture.open().user_count().expect("count"), 1);
    assert!(fixture.open().user_by_id(USER_ID).expect("query").is_none());
    let pending = fixture
        .open()
        .pending_profile_cleanups()
        .expect("pending cleanups");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile_id, USER_ID);
}

#[test]
fn duplicate_and_stale_rpc_requests_are_rejected_over_the_socket() {
    let mut fixture = Fixture::new("replay-rpc-socket");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "update-profile",
        RpcPayload {
            display_name: Some("Once".to_string()),
            avatar: Some("cat".to_string()),
            ..RpcPayload::default()
        },
    );
    let first = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(first.status, Status::Ok, "{:?}", first.error);
    let duplicate = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(duplicate.status, Status::Refused);
    assert_eq!(
        duplicate.error.as_deref(),
        Some("rpc requestId was already consumed")
    );
    assert_eq!(
        fixture
            .open()
            .user_by_id(ADMIN_ID)
            .expect("user")
            .expect("row")
            .display_name,
        "Once"
    );

    let mut stale = fixture.request(
        "update-profile",
        RpcPayload {
            display_name: Some("Stale".to_string()),
            avatar: Some("cat".to_string()),
            ..RpcPayload::default()
        },
    );
    stale.session_nonce = Some("00000000000000000000000000000000".to_string());
    let refused = round_trip(&mut server, &stale, &mut fixture);
    assert_eq!(refused.status, Status::Refused);
    assert_eq!(
        refused.error.as_deref(),
        Some("rpc nonce does not match the live child")
    );
    assert_eq!(
        fixture
            .open()
            .user_by_id(ADMIN_ID)
            .expect("user")
            .expect("row")
            .display_name,
        "Once"
    );
    stale.session_nonce = Some(NONCE.to_string());
    let retried = round_trip(&mut server, &stale, &mut fixture);
    assert_eq!(retried.status, Status::Ok, "{:?}", retried.error);
    assert_eq!(
        fixture
            .open()
            .user_by_id(ADMIN_ID)
            .expect("user")
            .expect("row")
            .display_name,
        "Stale"
    );
}

#[test]
fn update_device_settings_over_the_socket() {
    let mut fixture = Fixture::new("update-settings");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "update-device-settings",
        RpcPayload {
            scope: Some(domain::SCOPE_DEFAULTS.to_string()),
            summary: Some("Dark theme".to_string()),
            settings: Some(vec![setting("Theme", "string", "dark")]),
            enforced: Some(true),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let rows = fixture
        .open()
        .settings(domain::SCOPE_DEFAULTS)
        .expect("settings");
    assert!(rows
        .iter()
        .any(|row| row.key == "Theme" && row.value_text == "dark" && row.enforced));
}

#[test]
fn rollback_device_settings_over_the_socket() {
    let mut fixture = Fixture::new("rollback-settings");
    let factory = fixture
        .open()
        .head_revision(domain::SCOPE_DEFAULTS)
        .expect("head")
        .id;
    let enforced_revision = {
        let mut device = fixture.open();
        device
            .update_device_settings(
                ADMIN_ID,
                domain::SCOPE_DEFAULTS,
                &device::DeviceSettingsUpdate {
                    enforced: Some(true),
                    settings: &[setting("Theme", "string", "dark")],
                    unset_keys: &[],
                    guest_passcode: None,
                    summary: "Dark theme",
                },
                NOW,
            )
            .expect("seed update")
            .expect("revision")
            .id
    };
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "rollback-device-settings",
        RpcPayload {
            scope: Some(domain::SCOPE_DEFAULTS.to_string()),
            target_revision_id: Some(factory),
            summary: Some("Restore the factory theme".to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let rows = fixture
        .open()
        .settings(domain::SCOPE_DEFAULTS)
        .expect("settings");
    assert!(rows
        .iter()
        .any(|row| row.key == "Theme" && row.value_text == "linear" && !row.enforced));
    let request = fixture.request(
        "rollback-device-settings",
        RpcPayload {
            scope: Some(domain::SCOPE_DEFAULTS.to_string()),
            target_revision_id: Some(enforced_revision),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    assert!(fixture
        .open()
        .settings(domain::SCOPE_DEFAULTS)
        .expect("settings")
        .iter()
        .any(|row| row.key == "Theme" && row.value_text == "dark" && row.enforced));
    let reset = fixture.request(
        "update-device-settings",
        RpcPayload {
            scope: Some(domain::SCOPE_DEFAULTS.to_string()),
            summary: Some("Reset theme".to_string()),
            unset_keys: Some(vec!["Theme".to_string()]),
            ..RpcPayload::default()
        },
    );
    assert_eq!(
        round_trip(&mut server, &reset, &mut fixture).status,
        Status::Ok
    );
    assert!(!fixture
        .open()
        .settings(domain::SCOPE_DEFAULTS)
        .expect("settings")
        .iter()
        .any(|row| row.key == "Theme"));
}

#[test]
fn reset_guest_passcode_over_the_socket() {
    let mut fixture = Fixture::new("guest-passcode");
    {
        let mut device = fixture.open();
        device
            .update_device_settings(
                ADMIN_ID,
                domain::SCOPE_GLOBAL_PRIVILEGED,
                &device::DeviceSettingsUpdate {
                    enforced: None,
                    settings: &[],
                    unset_keys: &[],
                    guest_passcode: Some("654321"),
                    summary: "Change the Guest passcode",
                },
                NOW,
            )
            .expect("guest update");
    }
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request("reset-guest-passcode", RpcPayload::default());
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let rows = fixture
        .open()
        .settings(domain::SCOPE_GLOBAL_PRIVILEGED)
        .expect("settings");
    let hash = rows
        .iter()
        .find(|row| row.key == "GuestPasscodeHash")
        .expect("hash")
        .value_text
        .clone();
    assert!(passcode::verify(&hash, passcode::DEFAULT_GUEST_PASSCODE));
    assert!(!passcode::verify(&hash, "654321"));
}

#[test]
fn profile_list_and_password_reset_over_the_socket() {
    let mut fixture = Fixture::new("operator");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let list = fixture.request(
        "profile-list",
        RpcPayload {
            name: Some("bet".to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &list, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let profiles = response.result.expect("result")["profiles"].clone();
    let profiles: Vec<rpc::ProfileSummary> = serde_json::from_value(profiles).expect("profiles");
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, USER_ID);

    let reset = fixture.request(
        "profile-password-reset",
        RpcPayload {
            target_user_id: Some(USER_ID.to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &reset, &mut fixture);
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let user = fixture
        .open()
        .user_by_id(USER_ID)
        .expect("user")
        .expect("row");
    assert!(user.passcode_hash.is_none());
    assert!(!user.require_for_login);
}

#[test]
fn a_wrong_nonce_is_refused_over_the_socket() {
    let mut fixture = Fixture::new("wrong-nonce");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let mut request = fixture.request(
        "update-profile",
        RpcPayload {
            display_name: Some("Intruder".to_string()),
            ..RpcPayload::default()
        },
    );
    request.session_nonce = Some("00000000000000000000000000000000".to_string());
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Refused);
    assert!(response
        .error
        .as_deref()
        .unwrap_or("")
        .contains("nonce does not match"));
    let user = fixture
        .open()
        .user_by_id(ADMIN_ID)
        .expect("user")
        .expect("row");
    assert_eq!(user.display_name, "Alpha");
}

#[test]
fn a_wrong_pid_is_refused_over_the_socket() {
    let mut fixture = Fixture::new("wrong-pid");
    fixture.live.pid = Some(std::process::id() as i32 + 1);
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    let request = fixture.request(
        "update-profile",
        RpcPayload {
            display_name: Some("Intruder".to_string()),
            ..RpcPayload::default()
        },
    );
    let response = round_trip(&mut server, &request, &mut fixture);
    assert_eq!(response.status, Status::Refused);
    let user = fixture
        .open()
        .user_by_id(ADMIN_ID)
        .expect("user")
        .expect("row");
    assert_eq!(user.display_name, "Alpha");
}

#[test]
fn device_settings_actions_over_the_socket() {
    let mut fixture = Fixture::new("device-settings-socket");
    let mut server = RpcServer::bind(
        &fixture.session,
        (nitropied::sys::geteuid(), nitropied::sys::getegid()),
    )
    .expect("bind");
    for action in [
        "device-settings-scope",
        "device-settings-revisions",
        "device-settings-head",
    ] {
        let request = fixture.request(
            action,
            RpcPayload {
                scope: Some(domain::SCOPE_DEFAULTS.to_string()),
                ..RpcPayload::default()
            },
        );
        let response = round_trip(&mut server, &request, &mut fixture);
        assert_eq!(
            response.status,
            Status::Ok,
            "{action}: {:?}",
            response.error
        );
        assert_eq!(
            response.result.expect("result")["scope"],
            domain::SCOPE_DEFAULTS
        );
    }
}
