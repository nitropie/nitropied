//! `nitropiectl` output and exit codes against a real Unix socket.

use nitropied::bluetooth::{BluetoothCommand, BluetoothControl, BluetoothSnapshot};
use nitropied::rpc::{
    self, Dispatched, Handled, LiveAuthority, LiveContext, PeerCred, RpcRequest, RpcResponse,
    RpcServer,
};
use nitropied::sys;
use nitropied::system_ops::SystemRunner;
use nitropied::wifi::{WifiCommand, WifiControl, WifiSnapshot};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const USER_ID: &str = "22222222-2222-4222-8222-222222222222";

fn scratch(label: &str) -> PathBuf {
    let root = PathBuf::from("/tmp").join(format!("npctl-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

struct Harness {
    root: PathBuf,
    server: RpcServer,
}

impl Harness {
    fn new(label: &str) -> Self {
        let root = scratch(label);
        let server = RpcServer::bind(&root, (sys::geteuid(), sys::getegid())).expect("bind");
        Self { root, server }
    }

    /// Runs the real binary against the socket and answers its one request with
    /// `result`.
    fn run(&mut self, args: &[&str], result: Value, label: &str) -> Output {
        let socket = self.server.path().to_path_buf();
        let mut command = Command::new(env!("CARGO_BIN_EXE_nitropiectl"));
        command
            .args(args)
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().expect("spawn nitropiectl");
        let mut served = false;
        for _ in 0..300 {
            let mut fds = Vec::new();
            let slots = self.server.append_poll(&mut fds);
            let mut wait = fds.clone();
            for entry in &mut wait {
                entry.revents = 0;
            }
            sys::poll(&mut wait, 50).expect("poll");
            self.server
                .service(&wait, &slots, Instant::now(), &mut |_cred, request| {
                    served = true;
                    nitropied::rpc::Handled::Reply(RpcResponse::ok(
                        &request.request_id,
                        result.clone(),
                    ))
                });
            if served {
                break;
            }
        }
        assert!(served, "{label}: the CLI never connected");
        child.wait_with_output().expect("wait")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn profiles() -> Value {
    json!({"profiles": [
        {"id": "11111111-1111-4111-8111-111111111111", "displayName": "Root",
         "role": "admin", "requireForLogin": true, "requireForKiosk": false,
         "mustSetPassword": true, "hasPasscode": false},
        {"id": USER_ID, "displayName": "Beta", "role": "user",
         "requireForLogin": true, "requireForKiosk": true,
         "mustSetPassword": false, "hasPasscode": true}
    ]})
}

#[test]
fn json_is_the_default_when_stdout_is_not_a_tty() {
    let mut harness = Harness::new("json");
    let output = harness.run(&["profile", "list"], profiles(), "json");
    assert!(output.status.success(), "{:?}", output.status);
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.contains("\"profiles\""), "{stdout}");
    assert!(
        stdout.contains("Root") && stdout.contains("Beta"),
        "{stdout}"
    );
    assert!(!stdout.contains("passcodeHash"), "{stdout}");
    assert!(!stdout.contains("pbkdf2"), "{stdout}");
}

#[test]
fn the_table_has_the_documented_columns() {
    let mut harness = Harness::new("table");
    let output = harness.run(&["profile", "list", "-F", "table"], profiles(), "table");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let header = stdout.lines().next().expect("header");
    for column in [
        "ID", "NAME", "ROLE", "LOGIN", "KIOSK", "MUST_SET", "PASSCODE",
    ] {
        assert!(header.contains(column), "missing {column}: {header}");
    }
    let beta = stdout
        .lines()
        .find(|line| line.contains("Beta"))
        .expect("Beta row");
    assert!(beta.contains("user"), "{beta}");
    assert!(beta.contains("yes"), "{beta}");
}

#[test]
fn password_reset_prints_the_committed_row() {
    let mut harness = Harness::new("reset");
    let result = json!({"profile": {
        "id": USER_ID, "displayName": "Beta", "role": "user",
        "requireForLogin": false, "requireForKiosk": false,
        "mustSetPassword": false, "hasPasscode": false
    }});
    let output = harness.run(&["profile", "password", "reset", USER_ID], result, "reset");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.contains("\"profile\""), "{stdout}");
    assert!(stdout.contains("\"hasPasscode\":false"), "{stdout}");
}

#[test]
fn a_display_name_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .args(["profile", "password", "reset", "Root"])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(stderr.contains("UUIDv4"), "{stderr}");
}

#[test]
fn an_unknown_command_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .args(["profile", "delete"])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_missing_daemon_exits_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .args([
            "profile",
            "list",
            "--socket",
            "/tmp/nitropied-does-not-exist.sock",
        ])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(stderr.contains("cannot connect to nitropied"), "{stderr}");
}

// ------------------------------------------------------------ bluetooth CLI

const SNAPSHOT_ADDRESS: &str = "AA:BB:CC:DD:EE:01";

/// The canonical `bluetooth-snapshot` result the CLI resolves addresses
/// against. Two devices so a case-insensitive address picks one row.
fn bluetooth_snapshot() -> Value {
    json!({"snapshot": {
        "available": true,
        "powered": true,
        "adapterPath": "/org/bluez/hci0",
        "adapterName": "nitropie",
        "adapterAddress": "00:11:22:33:44:55",
        "discovering": false,
        "lastError": "",
        "sequence": 3,
        "devices": [
            {"path": "/org/bluez/hci0/dev_AA", "address": SNAPSHOT_ADDRESS,
             "name": "Pad", "icon": "input-gaming", "kind": "controller",
             "paired": true, "trusted": true, "connected": true,
             "battery": -1, "rssi": -40, "pending": "none"},
            {"path": "/org/bluez/hci0/dev_BB", "address": "AA:BB:CC:DD:EE:02",
             "name": "Speaker", "icon": "audio-card", "kind": "speaker",
             "paired": false, "trusted": false, "connected": false,
             "battery": 55, "rssi": -55, "pending": "pairing"}
        ]
    }})
}

/// A snapshot where two adapters see the same address: resolution must refuse.
fn ambiguous_snapshot() -> Value {
    let mut snapshot = bluetooth_snapshot();
    snapshot["snapshot"]["devices"]
        .as_array_mut()
        .expect("devices")
        .push(json!({
            "path": "/org/bluez/hci1/dev_CC", "address": SNAPSHOT_ADDRESS,
            "name": "Pad (second adapter)", "kind": "controller", "pending": "none"
        }));
    snapshot
}

struct CannedBluetooth {
    snapshot: Value,
}

impl BluetoothControl for CannedBluetooth {
    fn snapshot(&self) -> BluetoothSnapshot {
        serde_json::from_value(self.snapshot["snapshot"].clone()).expect("canned snapshot")
    }

    fn try_command(&self, _command: BluetoothCommand) -> Result<(), String> {
        Ok(())
    }

    fn clear_all_devices(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Recorded {
    action: String,
    device_path: Option<String>,
    powered: Option<bool>,
    enabled: Option<bool>,
}

/// Serves the CLI's requests over a real socket. In canned mode a snapshot
/// request returns `snapshot` and every action is accepted; in dispatch mode
/// the production `rpc::dispatch` runs, so the real hardware authorization
/// decides.
struct BluetoothDaemon {
    root: PathBuf,
    server: RpcServer,
    snapshot: Value,
    requests: Vec<Recorded>,
    live: LiveAuthority,
    dispatch: bool,
    seen: rpc::RequestHistory,
    bluetooth: CannedBluetooth,
}

impl BluetoothDaemon {
    fn new(label: &str, snapshot: Value) -> Self {
        let root = scratch(label);
        let server = RpcServer::bind(&root, (sys::geteuid(), sys::getegid())).expect("bind");
        Self {
            root,
            server,
            bluetooth: CannedBluetooth {
                snapshot: snapshot.clone(),
            },
            snapshot,
            requests: Vec::new(),
            live: LiveAuthority::default(),
            dispatch: false,
            seen: rpc::RequestHistory::new(),
        }
    }

    /// Runs the real binary against the socket until it exits.
    fn run(&mut self, args: &[&str]) -> Output {
        let socket = self.server.path().to_path_buf();
        let mut child = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
            .args(args)
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn nitropiectl");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let mut fds = Vec::new();
            let slots = self.server.append_poll(&mut fds);
            let mut wait = fds.clone();
            for entry in &mut wait {
                entry.revents = 0;
            }
            sys::poll(&mut wait, 20).expect("poll");
            self.service(&wait, &slots);
            if child.try_wait().expect("try_wait").is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("nitropiectl did not exit for {args:?}");
            }
        }
        child.wait_with_output().expect("wait")
    }

    fn service(&mut self, fds: &[libc::pollfd], slots: &rpc::Slots) {
        let Self {
            server,
            snapshot,
            requests,
            live,
            dispatch,
            seen,
            bluetooth,
            ..
        } = self;
        let control: &dyn BluetoothControl = &*bluetooth;
        let mut handler = |cred: &PeerCred, request: &RpcRequest| {
            requests.push(Recorded {
                action: request.action.clone(),
                device_path: request.payload.device_path.clone(),
                powered: request.payload.powered,
                enabled: request.payload.enabled,
            });
            if *dispatch {
                let context = LiveContext {
                    device_db: Path::new("/nonexistent/device.db"),
                    session_root: Path::new("/tmp"),
                    runtime_root: Path::new("/tmp"),
                    profiles_root: Path::new("/tmp"),
                    backup_root: Path::new("/tmp"),
                    seed_defaults: &[],
                    settings_policy: &[],
                    runner: &SystemRunner::new(),
                    now: "2026-12-09T00:00:00Z",
                    bluetooth: control,
                    wifi: &nitropied::wifi::NoWifi,
                    display: &nitropied::display::NoDisplay,
                };
                match rpc::dispatch(
                    cred,
                    request,
                    &rpc::SessionTrust::legacy(sys::geteuid()),
                    live,
                    &mut *seen,
                    &context,
                ) {
                    Ok(Dispatched::Reply { response, .. })
                    | Ok(Dispatched::Applied { response, .. }) => Handled::Reply(response),
                    Err(error) => Handled::Reply(RpcResponse::fatal(&request.request_id, error.0)),
                }
            } else if request.action == "bluetooth-snapshot" {
                Handled::Reply(RpcResponse::ok(&request.request_id, snapshot.clone()))
            } else {
                Handled::Reply(RpcResponse::ok(
                    &request.request_id,
                    json!({"accepted": true}),
                ))
            }
        };
        server.service(fds, slots, Instant::now(), &mut handler);
    }
}

impl Drop for BluetoothDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

fn assert_ok(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "{label}: status {:?}, stderr {}",
        output.status,
        stderr(output)
    );
}

fn snapshot_request() -> Recorded {
    Recorded {
        action: "bluetooth-snapshot".to_string(),
        device_path: None,
        powered: None,
        enabled: None,
    }
}

#[test]
fn bluetooth_status_renders_json_and_table() {
    let mut daemon = BluetoothDaemon::new("btstatus", bluetooth_snapshot());

    let output = daemon.run(&["bluetooth", "status"]);
    assert_ok(&output, "status json");
    let text = stdout(&output);
    assert!(text.contains("\"snapshot\""), "{text}");
    assert!(
        text.contains("\"Pad\"") && text.contains("\"Speaker\""),
        "{text}"
    );

    // `list` is the documented alias and the table carries every column.
    let output = daemon.run(&["bluetooth", "list", "--format", "table"]);
    assert_ok(&output, "list table");
    let table = stdout(&output);
    let header = table.lines().next().expect("header");
    for column in ["ADAPTER", "POWERED", "DISCOVERING", "NAME", "ADDRESS"] {
        assert!(header.contains(column), "missing {column}: {header}");
    }
    let devices = table
        .lines()
        .find(|line| line.starts_with("PATH"))
        .expect("device header");
    for column in [
        "PATH",
        "NAME",
        "ADDRESS",
        "KIND",
        "PAIRED",
        "TRUSTED",
        "CONNECTED",
        "BATTERY",
        "RSSI",
        "PENDING",
    ] {
        assert!(devices.contains(column), "missing {column}: {devices}");
    }
    assert!(table.contains("controller"), "{table}");
    assert!(table.contains("/org/bluez/hci0/dev_AA"), "{table}");
    assert!(table.contains("pairing"), "{table}");
    assert_eq!(
        daemon.requests,
        vec![snapshot_request(), snapshot_request()]
    );
}

#[test]
fn bluetooth_power_and_scan_commands_render_both_formats() {
    let mut daemon = BluetoothDaemon::new("btpower", bluetooth_snapshot());
    let cases: [(&[&str], &str, Option<bool>); 4] = [
        (
            &["bluetooth", "power", "on"],
            "bluetooth-set-powered",
            Some(true),
        ),
        (
            &["bluetooth", "power", "off"],
            "bluetooth-set-powered",
            Some(false),
        ),
        (
            &["bluetooth", "scan", "start"],
            "bluetooth-start-discovery",
            None,
        ),
        (
            &["bluetooth", "scan", "stop"],
            "bluetooth-stop-discovery",
            None,
        ),
    ];
    for (args, action, powered) in cases {
        let output = daemon.run(args);
        assert_ok(&output, action);
        assert!(
            stdout(&output).contains("\"accepted\":true"),
            "{action}: {}",
            stdout(&output)
        );
        let mut table_args: Vec<&str> = args.to_vec();
        table_args.extend(["--format", "table"]);
        let output = daemon.run(&table_args);
        assert_ok(&output, action);
        assert_eq!(stdout(&output).trim(), "accepted", "{action} table");
        let recorded = daemon.requests.last().expect("recorded").clone();
        assert_eq!(
            recorded,
            Recorded {
                action: action.to_string(),
                device_path: None,
                powered,
                enabled: None,
            }
        );
    }
}

#[test]
fn bluetooth_device_actions_accept_paths_and_addresses() {
    for (verb, action) in [
        ("pair", "bluetooth-pair"),
        ("connect", "bluetooth-connect"),
        ("disconnect", "bluetooth-disconnect"),
        ("forget", "bluetooth-forget"),
    ] {
        let mut daemon = BluetoothDaemon::new(&format!("bt{verb}"), bluetooth_snapshot());

        // A lowercase MAC resolves case-insensitively to the canonical path.
        let output = daemon.run(&["bluetooth", verb, "aa:bb:cc:dd:ee:02"]);
        assert_ok(&output, verb);
        assert!(stdout(&output).contains("\"accepted\":true"));
        assert_eq!(
            daemon.requests,
            vec![
                snapshot_request(),
                Recorded {
                    action: action.to_string(),
                    device_path: Some("/org/bluez/hci0/dev_BB".to_string()),
                    powered: None,
                    enabled: None,
                },
            ]
        );

        // The table form of the same action.
        let output = daemon.run(&["bluetooth", verb, "AA:BB:CC:DD:EE:02", "--format", "table"]);
        assert_ok(&output, verb);
        assert_eq!(stdout(&output).trim(), "accepted");
        assert_eq!(daemon.requests.last().expect("recorded").action, action);

        // A canonical path is sent verbatim without a snapshot round trip.
        let output = daemon.run(&["bluetooth", verb, "/org/bluez/hci0/dev_AA"]);
        assert_ok(&output, verb);
        assert_eq!(
            daemon.requests.last().expect("recorded"),
            &Recorded {
                action: action.to_string(),
                device_path: Some("/org/bluez/hci0/dev_AA".to_string()),
                powered: None,
                enabled: None,
            }
        );
        assert_eq!(
            daemon
                .requests
                .iter()
                .filter(|request| request.action == "bluetooth-snapshot")
                .count(),
            2,
            "only the two MAC invocations resolve"
        );
    }
}

#[test]
fn an_unknown_address_exits_two_before_acting() {
    let mut daemon = BluetoothDaemon::new("btunknown", bluetooth_snapshot());
    let output = daemon.run(&["bluetooth", "pair", "AA:BB:CC:DD:EE:99"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("no Bluetooth device has address AA:BB:CC:DD:EE:99"),
        "{}",
        stderr(&output)
    );
    assert_eq!(daemon.requests, vec![snapshot_request()]);
}

#[test]
fn an_ambiguous_address_exits_two_before_acting() {
    let mut daemon = BluetoothDaemon::new("btambig", ambiguous_snapshot());
    let output = daemon.run(&["bluetooth", "connect", "aa:bb:cc:dd:ee:01"]);
    assert_eq!(output.status.code(), Some(2));
    let message = stderr(&output);
    assert!(message.contains("matches multiple devices"), "{message}");
    assert!(message.contains("/org/bluez/hci0/dev_AA"), "{message}");
    assert!(message.contains("/org/bluez/hci1/dev_CC"), "{message}");
    assert_eq!(daemon.requests, vec![snapshot_request()]);
}

#[test]
fn malformed_bluetooth_arguments_exit_two_without_using_the_socket() {
    let mut daemon = BluetoothDaemon::new("btbad", bluetooth_snapshot());
    let cases: &[&[&str]] = &[
        &["bluetooth"],
        &["bluetooth", "power"],
        &["bluetooth", "power", "maybe"],
        &["bluetooth", "scan"],
        &["bluetooth", "scan", "pause"],
        &["bluetooth", "pair"],
        &["bluetooth", "pair", "nonsense"],
        &["bluetooth", "pair", "AA:BB:CC:DD:EE"],
        &["bluetooth", "pair", "AA:BB:CC:DD:EE:GG"],
        &["bluetooth", "pair", "/org/bluez/../etc"],
        &["bluetooth", "pair", "/org/bluez/hci0/"],
        &["bluetooth", "status", "--format", "yaml"],
        &["bluetooth", "status", "extra"],
        &["--name", "x", "bluetooth", "status"],
        &["bluetooth", "pair", "/org/bluez/hci0/dev_AA", "extra"],
    ];
    for args in cases {
        let output = daemon.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            daemon.requests.is_empty(),
            "{args:?} must not reach the socket"
        );
    }
    assert_eq!(daemon.requests.len(), 0);
}

#[test]
fn bluetooth_without_a_daemon_exits_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .args([
            "bluetooth",
            "status",
            "--socket",
            "/tmp/nitropied-bluetooth-does-not-exist.sock",
        ])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("cannot connect to nitropied"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_service_cgroup_peer_is_refused() {
    let mut daemon = BluetoothDaemon::new("btauth", bluetooth_snapshot());
    daemon.dispatch = true;
    daemon.live = LiveAuthority {
        pid: Some(999_999),
        source: Some(nitropied::protocol::CHOOSER_SOURCE.to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let output = daemon.run(&["bluetooth", "status"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("rpc peer pid is not the live session child"),
        "{}",
        stderr(&output)
    );
    assert_eq!(daemon.requests, vec![snapshot_request()]);
}

fn wifi_snapshot() -> Value {
    json!({"snapshot": {
        "available": true,
        "powered": true,
        "hardBlocked": false,
        "interfacePath": "/fi/w1/wpa_supplicant1/Interfaces/1",
        "interfaceName": "wlan0",
        "state": "completed",
        "scanning": false,
        "connected": true,
        "activeSsid": "Cafe",
        "ipAddress": "192.0.2.7",
        "lastError": "",
        "failedSsid": "",
        "lastErrorNeedsPasswordRetry": false,
        "errorSequence": 0,
        "sequence": 4,
        "networks": [
            {"ssid": "Cafe", "security": "personal", "preferredKeyMgmt": "wpaPsk",
             "visible": true, "saved": true, "connected": true,
             "rssi": -40, "signal": 100, "pending": "none"},
            {"ssid": "Home", "security": "personal", "preferredKeyMgmt": "wpaPsk",
             "visible": false, "saved": true, "connected": false,
             "rssi": -100, "signal": 0, "pending": "none"}
        ]
    }})
}

struct CannedWifi {
    snapshot: Value,
}

impl WifiControl for CannedWifi {
    fn snapshot(&self) -> WifiSnapshot {
        serde_json::from_value(self.snapshot["snapshot"].clone()).expect("canned wifi snapshot")
    }

    fn try_command(&self, _command: WifiCommand) -> Result<(), String> {
        Ok(())
    }

    fn clear_all_networks(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

struct RecordedWifi {
    action: String,
    ssid: Option<String>,
    passphrase: Option<Vec<u8>>,
    powered: Option<bool>,
}

impl std::fmt::Debug for RecordedWifi {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecordedWifi")
            .field("action", &self.action)
            .field("ssid", &self.ssid)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[redacted]"),
            )
            .field("powered", &self.powered)
            .finish()
    }
}

struct WifiDaemon {
    root: PathBuf,
    server: RpcServer,
    snapshot: Value,
    requests: Vec<RecordedWifi>,
    live: LiveAuthority,
    dispatch: bool,
    seen: rpc::RequestHistory,
    wifi: CannedWifi,
    bluetooth: CannedBluetooth,
    refuse: Option<String>,
}

impl WifiDaemon {
    fn new(label: &str) -> Self {
        let root = scratch(label);
        let server = RpcServer::bind(&root, (sys::geteuid(), sys::getegid())).expect("bind");
        let snapshot = wifi_snapshot();
        Self {
            root,
            server,
            wifi: CannedWifi {
                snapshot: snapshot.clone(),
            },
            bluetooth: CannedBluetooth {
                snapshot: bluetooth_snapshot(),
            },
            snapshot,
            requests: Vec::new(),
            live: LiveAuthority::default(),
            dispatch: false,
            seen: rpc::RequestHistory::new(),
            refuse: None,
        }
    }

    fn run(&mut self, args: &[&str], stdin: Option<&[u8]>) -> Output {
        let socket = self.server.path().to_path_buf();
        let mut command = Command::new(env!("CARGO_BIN_EXE_nitropiectl"));
        command
            .args(args)
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().expect("spawn nitropiectl");
        if let Some(input) = stdin {
            let mut pipe = child.stdin.take().expect("stdin pipe");
            pipe.write_all(input).expect("write stdin");
            drop(pipe);
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let mut fds = Vec::new();
            let slots = self.server.append_poll(&mut fds);
            let mut wait = fds.clone();
            for entry in &mut wait {
                entry.revents = 0;
            }
            sys::poll(&mut wait, 20).expect("poll");
            self.service(&wait, &slots);
            if child.try_wait().expect("try_wait").is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("nitropiectl did not exit for {args:?}");
            }
        }
        child.wait_with_output().expect("wait")
    }

    fn service(&mut self, fds: &[libc::pollfd], slots: &rpc::Slots) {
        let Self {
            server,
            snapshot,
            requests,
            live,
            dispatch,
            seen,
            wifi,
            bluetooth,
            refuse,
            ..
        } = self;
        let bluetooth_control: &dyn BluetoothControl = &*bluetooth;
        let wifi_control: &dyn WifiControl = &*wifi;
        let mut handler = |cred: &PeerCred, request: &RpcRequest| {
            requests.push(RecordedWifi {
                action: request.action.clone(),
                ssid: request.payload.ssid.clone(),
                passphrase: request
                    .payload
                    .passphrase
                    .as_ref()
                    .map(|secret| secret.as_bytes().to_vec()),
                powered: request.payload.powered,
            });
            if let Some(message) = refuse {
                return Handled::Reply(RpcResponse::refused(&request.request_id, message.clone()));
            }
            if *dispatch {
                let context = LiveContext {
                    device_db: Path::new("/nonexistent/device.db"),
                    session_root: Path::new("/tmp"),
                    runtime_root: Path::new("/tmp"),
                    profiles_root: Path::new("/tmp"),
                    backup_root: Path::new("/tmp"),
                    seed_defaults: &[],
                    settings_policy: &[],
                    runner: &SystemRunner::new(),
                    now: "2026-12-09T00:00:00Z",
                    bluetooth: bluetooth_control,
                    wifi: wifi_control,
                    display: &nitropied::display::NoDisplay,
                };
                match rpc::dispatch(
                    cred,
                    request,
                    &rpc::SessionTrust::legacy(sys::geteuid()),
                    live,
                    &mut *seen,
                    &context,
                ) {
                    Ok(Dispatched::Reply { response, .. })
                    | Ok(Dispatched::Applied { response, .. }) => Handled::Reply(response),
                    Err(error) => Handled::Reply(RpcResponse::fatal(&request.request_id, error.0)),
                }
            } else if request.action == "wifi-snapshot" {
                Handled::Reply(RpcResponse::ok(&request.request_id, snapshot.clone()))
            } else {
                Handled::Reply(RpcResponse::ok(
                    &request.request_id,
                    json!({"accepted": true}),
                ))
            }
        };
        server.service(fds, slots, Instant::now(), &mut handler);
    }
}

impl Drop for WifiDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn wifi_status_renders_json_and_table() {
    let mut daemon = WifiDaemon::new("wifistatus");

    let output = daemon.run(&["wifi", "status"], None);
    assert_ok(&output, "wifi status json");
    let text = stdout(&output);
    assert!(text.contains("\"snapshot\""), "{text}");
    assert!(text.contains("\"interfaceName\":\"wlan0\""), "{text}");
    assert!(text.contains("\"Cafe\""), "{text}");

    let output = daemon.run(&["wifi", "list", "--format", "table"], None);
    assert_ok(&output, "wifi list table");
    let table = stdout(&output);
    let header = table.lines().next().expect("header");
    for column in [
        "INTERFACE",
        "POWERED",
        "HARD_BLOCKED",
        "STATE",
        "CONNECTED",
        "ACTIVE_SSID",
        "IP",
    ] {
        assert!(header.contains(column), "missing {column}: {header}");
    }
    let networks = table
        .lines()
        .find(|line| line.starts_with("SSID"))
        .expect("network header");
    for column in [
        "SSID",
        "SECURITY",
        "KEY_MGMT",
        "VISIBLE",
        "SAVED",
        "CONNECTED",
        "RSSI",
        "SIGNAL",
        "PENDING",
    ] {
        assert!(networks.contains(column), "missing {column}: {networks}");
    }
    assert!(table.contains("personal"), "{table}");
    assert!(table.contains("wpaPsk"), "{table}");
    assert!(table.contains("192.0.2.7"), "{table}");
    assert_eq!(
        daemon
            .requests
            .iter()
            .filter(|request| request.action == "wifi-snapshot")
            .count(),
        2
    );
}

#[test]
fn wifi_power_scan_and_disconnect_render_both_formats() {
    let mut daemon = WifiDaemon::new("wifiactions");
    let cases: [(&[&str], &str, Option<bool>); 4] = [
        (&["wifi", "power", "on"], "wifi-set-powered", Some(true)),
        (&["wifi", "power", "off"], "wifi-set-powered", Some(false)),
        (&["wifi", "scan"], "wifi-start-scan", None),
        (&["wifi", "disconnect"], "wifi-disconnect", None),
    ];
    for (args, action, powered) in cases {
        let output = daemon.run(args, None);
        assert_ok(&output, action);
        assert!(
            stdout(&output).contains("\"accepted\":true"),
            "{action}: {}",
            stdout(&output)
        );
        let recorded = daemon.requests.last().expect("recorded");
        assert_eq!(recorded.action, action);
        assert_eq!(recorded.powered, powered);

        let mut table_args: Vec<&str> = args.to_vec();
        table_args.extend(["--format", "table"]);
        let output = daemon.run(&table_args, None);
        assert_ok(&output, action);
        assert_eq!(stdout(&output).trim(), "accepted", "{action} table");
    }
}

#[test]
fn wifi_connect_and_forget_send_the_ssid() {
    let mut daemon = WifiDaemon::new("wificonnect");

    let output = daemon.run(&["wifi", "connect", "Cafe"], None);
    assert_ok(&output, "wifi connect");
    let recorded = daemon.requests.last().expect("recorded");
    assert_eq!(recorded.action, "wifi-connect");
    assert_eq!(recorded.ssid.as_deref(), Some("Cafe"));
    assert!(recorded.passphrase.is_none());

    let output = daemon.run(&["wifi", "forget", "Cafe"], None);
    assert_ok(&output, "wifi forget");
    let recorded = daemon.requests.last().expect("recorded");
    assert_eq!(recorded.action, "wifi-forget");
    assert_eq!(recorded.ssid.as_deref(), Some("Cafe"));
}

#[test]
fn wifi_passphrase_stdin_is_stripped_sent_and_never_echoed() {
    const PASSPHRASE: &str = "correct horse battery";
    let mut daemon = WifiDaemon::new("wifipass");

    let output = daemon.run(
        &["wifi", "connect", "Cafe", "--passphrase-stdin"],
        Some(format!("{PASSPHRASE}\r\n").as_bytes()),
    );
    assert_ok(&output, "wifi connect with password");
    let recorded = daemon.requests.last().expect("recorded");
    assert_eq!(recorded.action, "wifi-connect-with-password");
    assert_eq!(recorded.ssid.as_deref(), Some("Cafe"));
    assert!(
        recorded.passphrase.as_deref() == Some(PASSPHRASE.as_bytes()),
        "the stripped passphrase reaches the daemon"
    );
    for text in [stdout(&output), stderr(&output)] {
        assert!(
            !text.contains(PASSPHRASE),
            "the passphrase was echoed: {text}"
        );
    }

    let output = daemon.run(
        &["wifi", "connect", "Cafe", "--passphrase", PASSPHRASE],
        None,
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        !stdout(&output).contains(PASSPHRASE) && !stderr(&output).contains(PASSPHRASE),
        "the rejected argument must not be echoed"
    );

    let inline = format!("--passphrase={PASSPHRASE}");
    let output = daemon.run(&["wifi", "connect", "Cafe", &inline], None);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        !stdout(&output).contains(PASSPHRASE) && !stderr(&output).contains(PASSPHRASE),
        "the rejected inline argument must not be echoed"
    );
    assert_eq!(daemon.requests.len(), 1, "only the valid attempt was sent");

    let help = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .arg("--help")
        .output()
        .expect("help");
    let help_text = stdout(&help);
    assert!(help_text.contains("--passphrase-stdin"), "{help_text}");
    assert!(
        !help_text.contains("--passphrase "),
        "no argument passphrase may be advertised"
    );
    assert!(!help_text.contains(PASSPHRASE), "{help_text}");
}

#[test]
fn wifi_passphrase_stdin_empty_and_short_exit_two() {
    let mut daemon = WifiDaemon::new("wifipassbad");

    let output = daemon.run(
        &["wifi", "connect", "Cafe", "--passphrase-stdin"],
        Some(b"\r\n"),
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("the Wi-Fi passphrase is empty"),
        "{}",
        stderr(&output)
    );
    assert!(
        daemon.requests.is_empty(),
        "an empty passphrase is not sent"
    );

    let output = daemon.run(
        &["wifi", "connect", "Cafe", "--passphrase-stdin"],
        Some(b"short\n"),
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Password must be between 8 and 63 characters"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("short"),
        "the rejected passphrase must not be echoed: {}",
        stderr(&output)
    );
    assert!(daemon.requests.is_empty(), "a short passphrase is not sent");
}

#[test]
fn wifi_invalid_ssids_exit_two_without_using_the_socket() {
    let mut daemon = WifiDaemon::new("wifissid");
    let too_long = "x".repeat(33);
    let cases: &[&[&str]] = &[
        &["wifi", "connect", ""],
        &["wifi", "connect", &too_long],
        &["wifi", "forget", ""],
        &["wifi", "forget", &too_long],
        &["wifi", "status", "--format", "yaml"],
        &["wifi", "connect", "Cafe", "--passphrase-stdin", "extra"],
    ];
    for args in cases {
        let output = daemon.run(args, None);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            daemon.requests.is_empty(),
            "{args:?} must not reach the socket"
        );
    }
}

#[test]
fn a_refused_wifi_command_exits_two() {
    let mut daemon = WifiDaemon::new("wifirefused");
    daemon.refuse = Some("the Wi-Fi worker is not running".to_string());
    let output = daemon.run(&["wifi", "connect", "Cafe"], None);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("the Wi-Fi worker is not running"),
        "{}",
        stderr(&output)
    );
    assert_eq!(daemon.requests.len(), 1);
}

#[test]
fn wifi_without_a_daemon_exits_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .args([
            "wifi",
            "status",
            "--socket",
            "/tmp/nitropied-wifi-does-not-exist.sock",
        ])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("cannot connect to nitropied"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_service_cgroup_peer_is_refused_for_wifi() {
    let mut daemon = WifiDaemon::new("wifiauth");
    daemon.dispatch = true;
    daemon.live = LiveAuthority {
        pid: Some(999_999),
        source: Some(nitropied::protocol::CHOOSER_SOURCE.to_string()),
        nonce: Some("ffffffffffffffffffffffffffffffff".to_string()),
    };
    let output = daemon.run(&["wifi", "status"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("rpc peer pid is not the live session child"),
        "{}",
        stderr(&output)
    );
    assert_eq!(daemon.requests.len(), 1);
}
