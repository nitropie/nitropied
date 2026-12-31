//! `nitropiectl display` end to end: the real binary talks over a real Unix
//! socket to `rpc::dispatch` backed by a fake DRM source.

use nitropied::bluetooth::{BluetoothCommand, BluetoothControl, BluetoothSnapshot};
use nitropied::display::{
    DisplayConfig, DisplayStore, DrmSource, LiveDisplay, Mode, Output, Size, StoredDisplay,
    SystemClock,
};
use nitropied::rpc::{
    self, Dispatched, Handled, LiveAuthority, LiveContext, RequestHistory, RpcResponse, RpcServer,
};
use nitropied::sys;
use nitropied::system_ops::SystemRunner;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output as ProcessOutput, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
struct Recorded {
    output: Option<String>,
    mode: Option<String>,
    action: String,
    prefer: Option<String>,
    accept: Option<Vec<(u32, u32)>>,
}

struct IdleBluetooth;

impl BluetoothControl for IdleBluetooth {
    fn snapshot(&self) -> BluetoothSnapshot {
        BluetoothSnapshot::default()
    }

    fn try_command(&self, _command: BluetoothCommand) -> Result<(), String> {
        Err("idle".to_string())
    }

    fn clear_all_devices(&self, _deadline: Instant) -> Result<(), String> {
        Ok(())
    }
}

struct Fixture(Result<Vec<Output>, String>);

impl DrmSource for Fixture {
    fn outputs(&self) -> Result<Vec<Output>, String> {
        self.0.clone()
    }
}

fn mode(width: u32, height: u32, milli_hz: u32) -> Mode {
    Mode::new(width, height, milli_hz, false)
}

fn monitor() -> Output {
    let preferred = mode(1920, 1080, 60_000);
    Output {
        name: "HDMI-A-1".to_string(),
        card: "/dev/dri/card1".to_string(),
        connected: true,
        index: Some(0),
        preferred: Some(preferred.clone()),
        modes: vec![preferred, mode(1280, 720, 60_000), mode(720, 480, 60_000)],
    }
}

struct NoStore;

impl DisplayStore for NoStore {
    fn load(&self) -> Result<Option<StoredDisplay>, String> {
        Ok(None)
    }

    fn save(&self, _stored: &StoredDisplay) -> Result<(), String> {
        Ok(())
    }
}

struct Daemon {
    root: PathBuf,
    server: RpcServer,
    display: LiveDisplay,
    requests: Vec<Recorded>,
}

impl Daemon {
    fn new(label: &str, outputs: Result<Vec<Output>, String>) -> Self {
        let root = PathBuf::from("/tmp").join(format!("npdisp-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch root");
        let server = RpcServer::bind(&root, (sys::geteuid(), sys::getegid())).expect("bind");
        let display = LiveDisplay::new(
            DisplayConfig::default(),
            Box::new(Fixture(outputs)),
            Box::new(NoStore),
            Box::new(SystemClock),
        );
        Self {
            root,
            server,
            display,
            requests: Vec::new(),
        }
    }

    fn run(&mut self, args: &[&str]) -> ProcessOutput {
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
            for entry in &mut fds {
                entry.revents = 0;
            }
            sys::poll(&mut fds, 20).expect("poll");
            let Self {
                server,
                display,
                requests,
                ..
            } = self;
            server.service(&fds, &slots, Instant::now(), &mut |cred, request| {
                requests.push(Recorded {
                    action: request.action.clone(),
                    prefer: request.payload.prefer.clone(),
                    output: request.payload.output.clone(),
                    mode: request.payload.mode.clone(),
                    accept: request.payload.accept.as_ref().map(|sizes| {
                        sizes
                            .iter()
                            .map(|size: &Size| (size.width, size.height))
                            .collect()
                    }),
                });
                let context = LiveContext {
                    device_db: Path::new("/nonexistent/device.db"),
                    session_root: Path::new("/tmp"),
                    runtime_root: Path::new("/tmp"),
                    profiles_root: Path::new("/tmp"),
                    backup_root: Path::new("/tmp"),
                    seed_defaults: &[],
                    settings_policy: &[],
                    runner: &SystemRunner::new(),
                    now: "2026-12-31T00:00:00Z",
                    bluetooth: &IdleBluetooth,
                    wifi: &nitropied::wifi::NoWifi,
                    display: &*display,
                };
                match rpc::dispatch(
                    cred,
                    request,
                    &rpc::SessionTrust::legacy(sys::geteuid()),
                    &LiveAuthority::default(),
                    &mut RequestHistory::new(),
                    &context,
                ) {
                    Ok(Dispatched::Reply { response, .. })
                    | Ok(Dispatched::Applied { response, .. }) => Handled::Reply(response),
                    Err(error) => Handled::Reply(RpcResponse::fatal(&request.request_id, error.0)),
                }
            });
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
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stdout(output: &ProcessOutput) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr(output: &ProcessOutput) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

fn json(output: &ProcessOutput) -> Value {
    assert!(
        output.status.success(),
        "{:?}: {}",
        output.status,
        stderr(output)
    );
    serde_json::from_str(stdout(output).trim()).expect("JSON stdout")
}

#[test]
fn status_prints_the_json_contract_with_json_flag_and_format_option() {
    let mut daemon = Daemon::new("status-json", Ok(vec![monitor()]));
    let by_flag = json(&daemon.run(&["display", "status", "--json"]));
    let by_format = json(&daemon.run(&["display", "status", "-F", "json"]));
    assert_eq!(by_flag, by_format);
    assert_eq!(by_flag["device"]["mode"]["id"], "1920x1080@60.00");
    assert_eq!(by_flag["outputs"][0]["name"], "HDMI-A-1");
    assert_eq!(by_flag["outputs"][0]["modes"].as_array().unwrap().len(), 3);
    assert!(by_flag["stored"].is_null() && by_flag["pending"].is_null());
    assert_eq!(by_flag["capIgnored"], false);
    assert_eq!(daemon.requests.len(), 2);
    assert_eq!(daemon.requests[0].action, "display-status");
}

#[test]
fn status_table_lists_outputs_and_the_device() {
    let mut daemon = Daemon::new("status-table", Ok(vec![monitor()]));
    let output = daemon.run(&["display", "status", "-F", "table"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let table = stdout(&output);
    let header = table.lines().next().expect("header");
    for column in ["OUTPUT", "CARD", "CONNECTED", "INDEX", "PREFERRED", "MODES"] {
        assert!(header.contains(column), "missing {column}: {header}");
    }
    let row = table.lines().nth(1).expect("row");
    for cell in [
        "HDMI-A-1",
        "/dev/dri/card1",
        "yes",
        "0",
        "1920x1080@60.00",
        "3",
    ] {
        assert!(row.contains(cell), "missing {cell}: {row}");
    }
    let device = table
        .lines()
        .find(|line| line.starts_with("DEVICE"))
        .expect("device header");
    for column in ["MODE", "CAP", "CAP_IGNORED", "STORED", "PENDING"] {
        assert!(device.contains(column), "missing {column}: {device}");
    }
    assert!(table.contains("HDMI-A-1  1920x1080@60.00"), "{table}");
}

#[test]
fn resolve_sends_the_preference_and_prints_the_answer() {
    let mut daemon = Daemon::new("resolve-json", Ok(vec![monitor()]));
    let answer = json(&daemon.run(&["display", "resolve", "--prefer", "max:1280x720", "--json"]));
    assert_eq!(answer["mode"]["id"], "1280x720@60.00");
    assert_eq!(answer["reason"], "max");
    assert_eq!(answer["output"]["index"], 0);
    assert_eq!(
        daemon.requests,
        vec![Recorded {
            action: "display-resolve".to_string(),
            prefer: Some("max:1280x720".to_string()),
            output: None,
            mode: None,
            accept: None,
        }]
    );
}

#[test]
fn resolve_sends_the_accept_sizes_and_the_table_shows_the_reason() {
    let mut daemon = Daemon::new("resolve-table", Ok(vec![monitor()]));
    let output = daemon.run(&[
        "display",
        "resolve",
        "--prefer",
        "max:1920x1080",
        "--accept",
        "1280x720,720x480",
        "-F",
        "table",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let table = stdout(&output);
    assert!(table.lines().next().unwrap().contains("REASON"), "{table}");
    let row = table.lines().nth(1).expect("row");
    assert!(
        row.contains("1280x720@60.00") && row.contains("max"),
        "{row}"
    );
    assert_eq!(
        daemon.requests[0].accept,
        Some(vec![(1280, 720), (720, 480)])
    );
}

#[test]
fn accept_any_sends_no_list() {
    let mut daemon = Daemon::new("accept-any", Ok(vec![monitor()]));
    let output = daemon.run(&[
        "display", "resolve", "--prefer", "default", "--accept", "any", "--json",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(daemon.requests[0].accept, None);
}

#[test]
fn malformed_display_commands_exit_two_without_using_the_socket() {
    let mut daemon = Daemon::new("usage", Ok(vec![monitor()]));
    let cases: &[&[&str]] = &[
        &["display"],
        &["display", "bogus"],
        &["display", "status", "extra"],
        &["display", "status", "--prefer", "default"],
        &["display", "status", "--accept", "any"],
        &["display", "confirm", "--output", "HDMI-A-1"],
        &["display", "revert", "--mode", "1280x720@60.00"],
        &["display", "apply"],
        &["display", "apply", "--output", "HDMI-A-1"],
        &["display", "apply", "--mode", "1280x720@60.00"],
        &[
            "display", "apply", "--output", "HDMI-A-1", "--mode", "1280x720",
        ],
        &[
            "display",
            "apply",
            "--output",
            "HDMI-A-1",
            "--mode",
            "1280x720@60.00",
            "--prefer",
            "default",
        ],
        &[
            "display", "resolve", "--prefer", "default", "--output", "HDMI-A-1",
        ],
        &["display", "resolve"],
        &["display", "resolve", "--accept", "any"],
        &["display", "resolve", "--prefer", "fast"],
        &["display", "resolve", "--prefer", "1920x1080"],
        &["display", "resolve", "--prefer", "max:0x720"],
        &["display", "resolve", "--prefer"],
        &["display", "resolve", "--prefer", "default", "--accept", ""],
        &[
            "display", "resolve", "--prefer", "default", "--accept", "0x720",
        ],
        &[
            "display",
            "resolve",
            "--prefer",
            "default",
            "--accept",
            "1280x720,",
        ],
        &[
            "display",
            "resolve",
            "--prefer",
            "default",
            "--accept",
            "1280x720@60.00",
        ],
        &["display", "resolve", "--prefer", "default", "extra"],
        &["status", "--prefer", "default"],
        &["profile", "list", "--accept", "any"],
        &["display", "status", "--format", "yaml"],
    ];
    for args in cases {
        let output = daemon.run(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            daemon.requests.is_empty(),
            "{args:?} must not reach the socket"
        );
    }
}

#[test]
fn a_backend_failure_exits_two_with_the_message() {
    let mut daemon = Daemon::new("backend", Err("no card".to_string()));
    for args in [
        &["display", "status"][..],
        &["display", "resolve", "--prefer", "default"][..],
    ] {
        let output = daemon.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            stderr(&output).contains("cannot read the display outputs: no card"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn a_display_without_a_connected_output_exits_two_for_resolve() {
    let mut off = monitor();
    off.connected = false;
    off.index = None;
    let mut daemon = Daemon::new("off", Ok(vec![off]));
    let output = daemon.run(&["display", "resolve", "--prefer", "default"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("no display output is connected"),
        "{}",
        stderr(&output)
    );
    let status = json(&daemon.run(&["display", "status", "--json"]));
    assert!(status["device"].is_null());
    assert_eq!(status["problem"], "no display output is connected");
}

#[test]
fn display_without_a_daemon_exits_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_nitropiectl"))
        .args([
            "display",
            "status",
            "--socket",
            "/tmp/nitropied-display-does-not-exist.sock",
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

fn apply_args(mode: &str) -> Vec<&str> {
    vec![
        "display", "apply", "--output", "HDMI-A-1", "--mode", mode, "--json",
    ]
}

#[test]
fn apply_confirm_and_revert_send_their_requests_and_show_the_verdict() {
    let mut daemon = Daemon::new("transaction", Ok(vec![monitor()]));
    let applied = daemon.run(&apply_args("1280x720@60.00"));
    let sent = &daemon.requests[0];
    assert_eq!(sent.action, "display-apply");
    assert_eq!(sent.output.as_deref(), Some("HDMI-A-1"));
    assert_eq!(sent.mode.as_deref(), Some("1280x720@60.00"));
    if sys::geteuid() != 0 {
        assert_eq!(applied.status.code(), Some(2));
        assert!(
            stderr(&applied).contains("no live session child is running"),
            "{}",
            stderr(&applied)
        );
        for action in ["confirm", "revert"] {
            let refused = daemon.run(&["display", action]);
            assert_eq!(refused.status.code(), Some(2), "{action}");
        }
        assert!(daemon
            .requests
            .iter()
            .any(|request| request.action == "display-confirm"));
        assert!(daemon
            .requests
            .iter()
            .any(|request| request.action == "display-revert"));
        return;
    }
    let pending = json(&applied);
    assert_eq!(pending["pending"]["mode"], "1280x720@60.00");
    let table = daemon.run(&["display", "confirm", "-F", "table"]);
    assert!(table.status.success(), "{}", stderr(&table));
    assert!(
        stdout(&table).contains("1280x720@60.00"),
        "{}",
        stdout(&table)
    );
    let nothing = daemon.run(&["display", "revert"]);
    assert_eq!(nothing.status.code(), Some(2));
    assert!(
        stderr(&nothing).contains("no display change is awaiting confirmation"),
        "{}",
        stderr(&nothing)
    );
}
