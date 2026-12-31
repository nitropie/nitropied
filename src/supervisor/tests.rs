#[cfg(target_os = "linux")]
use super::lifecycle::IssuedPlan;
#[cfg(target_os = "linux")]
use super::options::empty_options;
use super::*;
use crate::protocol::SessionState;

#[cfg(target_os = "linux")]
use crate::runner::RunnerHost;

pub(super) const NONCE: &str = "ffffffffffffffffffffffffffffffff";

pub(super) fn state(phase: &str, boot: &str) -> SessionState {
    SessionState {
        schema: protocol::STATE_SCHEMA.to_string(),
        version: 1,
        phase: phase.to_string(),
        active: None,
        target: None,
        nonce: None,
        last_request_id: None,
        boot_id: boot.to_string(),
    }
}

pub(super) fn entry(id: &str) -> ProfileEntry {
    ProfileEntry {
        id: id.to_string(),
        metadata: format!("/p/{id}/profile.json"),
        home: format!("/p/{id}/home"),
        appdata: format!("/p/{id}/home/ES-DE"),
        saves: format!("/p/{id}/home/saves"),
        xdg_config_home: format!("/p/{id}/home/config"),
        xdg_data_home: format!("/p/{id}/home/data"),
        xdg_state_home: format!("/p/{id}/home/state"),
        xdg_cache_home: format!("/p/{id}/home/cache"),
    }
}

pub(super) fn two_profiles() -> Vec<ProfileEntry> {
    vec![
        entry("aaa11111-1111-4111-8111-111111111111"),
        entry("bbb35f7a-a579-4721-8510-2f777c27225a"),
    ]
}

pub(super) fn one_profile() -> Vec<ProfileEntry> {
    vec![entry("bbb35f7a-a579-4721-8510-2f777c27225a")]
}

pub(super) fn last(id: &str) -> LastProfile {
    LastProfile {
        schema: protocol::LAST_SCHEMA.to_string(),
        version: 1,
        profile_id: id.to_string(),
        committed_at: "2026-01-01T00:00:00Z".to_string(),
    }
}

pub(super) fn switch_request(nonce: &str, source: &str, target: &str, request_id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema": protocol::REQUEST_SCHEMA,
        "version": protocol::VERSION,
        "sessionNonce": nonce,
        "sourceProfileId": source,
        "targetProfileId": target,
        "requestId": request_id,
        "idle": true,
        "flush": {"profiles": "ok"},
    }))
    .expect("switch request")
}

#[test]
fn switch_abort_reason_pins_the_quiet_residue_and_chooser_rules() {
    let stragglers = "a process from the previous session is still running";
    let residue = "temporary write residue remains in the active profile";
    for mode in ["profile", CHOOSER_ID] {
        assert_eq!(switch_abort_reason(mode, true, false), None);
        assert_eq!(switch_abort_reason(mode, false, false), Some(stragglers));
        assert_eq!(switch_abort_reason(mode, false, true), Some(stragglers));
        if mode == CHOOSER_ID {
            assert_eq!(switch_abort_reason(mode, true, true), None);
        } else {
            assert_eq!(switch_abort_reason(mode, true, true), Some(residue));
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn supervisor_at(root: &std::path::Path, tag: &str) -> Supervisor {
    supervisor_at_with(root, tag, false)
}

#[cfg(target_os = "linux")]
fn supervisor_at_with(root: &std::path::Path, tag: &str, runner_socket: bool) -> Supervisor {
    supervisor_at_mode(root, tag, runner_socket, false)
}

#[cfg(target_os = "linux")]
pub(super) fn try_supervisor_at_mode(
    root: &std::path::Path,
    tag: &str,
    runner_socket: bool,
    daemon: bool,
) -> Result<Supervisor, Refusal> {
    let config = serde_json::json!({
        "apiVersion": config::API_VERSION,
        "kind": config::KIND,
        "metadata": {"name": tag},
        "spec": {
            "libraryRoot": root.join("L").to_string_lossy(),
            "profilesRoot": root.join("P").to_string_lossy(),
            "sessionRoot": root.join("R").to_string_lossy(),
            "backupRoot": root.join("B").to_string_lossy(),
            "exec": ["/bin/true"],
            "migratorExec": "/bin/true",
            "mediaRoot": root.join("L/media").to_string_lossy(),
            "romsRoot": root.join("L/roms").to_string_lossy(),
            "settingsPolicy": [],
            "seedDefaults": [],
            "templates": []
        }
    });
    let config_path = root.join("profile-config.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).expect("config"))
        .expect("write config");
    let mut opts = empty_options();
    opts.config_file = config_path.to_string_lossy().to_string();
    opts.runner_socket = runner_socket;
    opts.daemon = daemon;
    Supervisor::new(opts)
}

#[cfg(target_os = "linux")]
fn supervisor_at_mode(
    root: &std::path::Path,
    tag: &str,
    runner_socket: bool,
    daemon: bool,
) -> Supervisor {
    try_supervisor_at_mode(root, tag, runner_socket, daemon).expect("supervisor")
}

#[cfg(target_os = "linux")]
pub(super) fn bare_root(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("nitropied-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for name in ["L", "P", "R", "B"] {
        std::fs::create_dir_all(root.join(name)).expect("root");
    }
    std::fs::create_dir_all(root.join("L/media")).expect("media");
    std::fs::create_dir_all(root.join("L/roms")).expect("roms");
    root
}

#[cfg(target_os = "linux")]
pub(super) fn temp_daemon(tag: &str) -> (Supervisor, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("nitropied-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for name in ["L", "P", "R", "B"] {
        std::fs::create_dir_all(root.join(name)).expect("root");
    }
    std::fs::create_dir_all(root.join("L/media")).expect("media");
    std::fs::create_dir_all(root.join("L/roms")).expect("roms");
    crate::device::Device::create(
        &root.join("R").join("device.db"),
        &[],
        &[],
        "2026-12-01T00:00:00Z",
    )
    .expect("device database");
    let supervisor = supervisor_at_mode(&root, tag, true, true);
    (supervisor, root)
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_start_requests_the_shared_group_for_both_sockets() {
    use std::os::unix::fs::PermissionsExt;

    let root = bare_root("shared-sockets");
    let euid = sys::geteuid();
    let primary = sys::getegid();
    let shared = primary.wrapping_add(1);
    sys::SESSION_ROOT_GID.with(|slot| *slot.borrow_mut() = Some(shared));
    sys::REQUESTED_SOCKET_OWNERS.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
    let started = try_supervisor_at_mode(&root, "shared-sockets", true, true);
    let requested = sys::REQUESTED_SOCKET_OWNERS.with(|slot| slot.borrow_mut().take());
    sys::SESSION_ROOT_GID.with(|slot| *slot.borrow_mut() = None);
    let supervisor = started.expect("daemon startup with shared group");
    assert_eq!(requested, Some(vec![(euid, shared), (euid, shared)]));
    for socket in [rpc::SOCKET_FILE, runner::RUNNER_SOCKET_FILE] {
        let mode = std::fs::metadata(root.join("R").join(socket))
            .expect("socket metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o660, "{socket}");
    }
    drop(supervisor);
    std::fs::remove_dir_all(&root).expect("remove fixture");
}

#[cfg(target_os = "linux")]
pub(crate) fn temp_supervisor(tag: &str) -> (Supervisor, std::path::PathBuf) {
    temp_supervisor_with(tag, false)
}

#[cfg(target_os = "linux")]
pub(super) fn temp_supervisor_with(
    tag: &str,
    runner_socket: bool,
) -> (Supervisor, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!("nitropied-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for name in ["L", "P", "R", "B"] {
        std::fs::create_dir_all(root.join(name)).expect("root");
    }
    std::fs::create_dir_all(root.join("L/media")).expect("media");
    std::fs::create_dir_all(root.join("L/roms")).expect("roms");
    let supervisor = supervisor_at_with(&root, tag, runner_socket);
    (supervisor, root)
}

#[cfg(target_os = "linux")]
pub(super) fn plan_route(supervisor: &mut Supervisor, route: Route) -> serde_json::Value {
    supervisor.session.next_route = Some(route);
    supervisor.session_next().expect("session next")
}

#[cfg(target_os = "linux")]
pub(super) fn child_facts(pid: i32, cgroup: &str) -> crate::runner::fakes::FakeProc {
    crate::runner::fakes::FakeProc::new().cgroup(pid, &format!("0::{cgroup}/{pid}"))
}

#[cfg(target_os = "linux")]
pub(super) fn start_child(
    supervisor: &mut Supervisor,
    pid: i32,
    nonce: &str,
    source: &str,
    cgroup: &str,
) -> Result<serde_json::Value, Refusal> {
    let facts = child_facts(pid, cgroup);
    supervisor.session_child_started(pid, nonce, source, &facts)
}

#[cfg(target_os = "linux")]
pub(crate) fn seed_profile_route(supervisor: &mut Supervisor) -> String {
    seed_admin(supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    supervisor.session.next_route = Some(Route::Profile(id.clone()));
    id
}

#[cfg(target_os = "linux")]
pub(crate) fn seed_plan(supervisor: &mut Supervisor) {
    let _ = plan_route(supervisor, Route::Chooser);
}

#[cfg(target_os = "linux")]
pub(crate) fn plan_is_none(supervisor: &Supervisor) -> bool {
    supervisor.session.plan.is_none()
}

#[cfg(target_os = "linux")]
pub(crate) fn session_cgroup(supervisor: &Supervisor) -> Option<String> {
    supervisor.trust.session_cgroup.clone()
}

#[cfg(target_os = "linux")]
pub(crate) fn seed_admin(supervisor: &mut Supervisor) {
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    device
        .create_admin("Admin", "dog", "123456", now)
        .expect("admin");
    drop(device);
    supervisor.refresh().expect("refresh admin view");
}

#[cfg(target_os = "linux")]
pub(super) fn tree_paths(root: &std::path::Path) -> Vec<String> {
    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            out.push(
                path.strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .to_string(),
            );
            if path.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[cfg(target_os = "linux")]
pub(super) const SESSION_CGROUP: &str = "/test.scope";

#[cfg(target_os = "linux")]
pub(super) fn live_child(
    supervisor: &mut Supervisor,
    route: Route,
    pid: i32,
    ready: bool,
) -> String {
    supervisor.trust.session_cgroup = Some(SESSION_CGROUP.to_string());
    let source = route_source(&route);
    let value = plan_route(supervisor, route);
    let nonce = value["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(supervisor, pid, &nonce, &source, SESSION_CGROUP).expect("started");
    if ready {
        supervisor.session_child_ready(pid, &nonce).expect("ready");
    }
    nonce
}

#[cfg(target_os = "linux")]
pub(super) fn exit_report(
    pid: i32,
    exit_code: i32,
    raw: Option<Vec<u8>>,
    stragglers_quiet: bool,
    residue: bool,
) -> runner::ChildExit {
    runner::ChildExit {
        pid,
        exit_code,
        signal: 0,
        stragglers_quiet,
        shutdown: false,
        residue,
        switch_request_raw: raw.map(|bytes| String::from_utf8(bytes).expect("utf8 request")),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn failure_plan_retries_a_single_permanent_profile_and_falls_back_for_two() {
    let (mut supervisor, root) = temp_supervisor("failure-plan-count");
    seed_admin(&mut supervisor);
    assert_eq!(supervisor.user_count, 1);
    assert!(supervisor
        .ctx
        .profiles
        .iter()
        .any(|entry| entry.id == domain::GUEST_PROFILE_ID));
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    let (route, attempt) = supervisor
        .failure_plan("profile", Some(&id), "child exited before readiness")
        .expect("single-profile retry");
    assert_eq!(route, Route::Profile(id.clone()));
    assert_eq!(attempt, Some(0));

    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    drop(device);
    supervisor.refresh().expect("refresh");
    assert_eq!(supervisor.user_count, 2);
    let (route, attempt) = supervisor
        .failure_plan("profile", Some(&id), "child exited before readiness")
        .expect("two-profile fallback");
    assert_eq!(route, Route::Chooser);
    assert_eq!(attempt, None);

    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
const TEST_SESSION_UID: u32 = 2000;
#[cfg(target_os = "linux")]
const TEST_MAIN_PID: i32 = 4242;
#[cfg(target_os = "linux")]
const TEST_SESSION_CGROUP: &str = "/system.slice/es-de.service";

#[cfg(target_os = "linux")]
struct NoPidfd;

#[cfg(target_os = "linux")]
impl runner::PidfdSource for NoPidfd {
    fn open(&self, _pid: i32) -> Option<i32> {
        None
    }
}

#[cfg(target_os = "linux")]
fn fake_runner_facts(child_pid: i32, cgroup: &str) -> crate::runner::fakes::FakeProc {
    crate::runner::fakes::FakeProc::new()
        .cgroup(
            TEST_MAIN_PID,
            &format!("0::{TEST_SESSION_CGROUP}/{TEST_MAIN_PID}"),
        )
        .ppid(TEST_MAIN_PID, 1)
        .cgroup(1, "0::/init.scope")
        .cgroup(child_pid, &format!("0::{cgroup}/{child_pid}"))
}

#[cfg(target_os = "linux")]
fn install_fake_runner(
    supervisor: &mut Supervisor,
    main: Vec<Result<i32, Refusal>>,
    facts: crate::runner::fakes::FakeProc,
) -> std::path::PathBuf {
    supervisor.session_runner = None;
    let trust = rpc::SessionTrust {
        daemon_uid: sys::geteuid(),
        session_uid: TEST_SESSION_UID,
        session_cgroup: Some(TEST_SESSION_CGROUP.to_string()),
    };
    let (main_pid, _calls) = crate::runner::fakes::FakeMainPid::counted(main);
    let server = runner::RunnerServer::bind_with(
        &supervisor.ctx.session_root,
        (sys::geteuid(), sys::getegid()),
        "es-de.service",
        &trust,
        Box::new(main_pid),
        Box::new(facts),
        Box::new(crate::runner::fakes::FakePeerCred::new(vec![
            rpc::PeerCred {
                uid: TEST_SESSION_UID,
                gid: sys::getegid(),
                pid: TEST_MAIN_PID,
            },
        ])),
        Box::new(NoPidfd),
        Duration::from_secs(2),
    )
    .expect("runner server");
    let path = server.path().to_path_buf();
    supervisor.session_runner = Some(server);
    path
}

#[cfg(target_os = "linux")]
fn pump_daemon(supervisor: &mut Supervisor, steps: usize) {
    for _ in 0..steps {
        let _ = supervisor.daemon_step(Instant::now()).expect("daemon step");
    }
}

#[cfg(target_os = "linux")]
fn runner_frame(action: &str, request_id: &str, payload: serde_json::Value) -> serde_json::Value {
    if action == "session-register" {
        return serde_json::json!({
            "schema": "nitropie.runner-request",
            "version": 1,
            "requestId": request_id,
            "action": action,
        });
    }
    serde_json::json!({
        "schema": "nitropie.runner-request",
        "version": 1,
        "requestId": request_id,
        "action": action,
        "payload": payload,
    })
}

#[cfg(target_os = "linux")]
fn send_frame(fd: i32, value: &serde_json::Value) {
    let body = serde_json::to_vec(value).expect("frame json");
    let frame = rpc::encode_frame(&body);
    rpc::write_all_deadline(fd, &frame, Instant::now() + Duration::from_secs(1))
        .expect("send frame");
}

#[cfg(target_os = "linux")]
fn receive_frame(fd: i32) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(2);
    let header = rpc::read_exact_deadline(fd, 4, deadline).expect("reply header");
    let length = rpc::frame_length([header[0], header[1], header[2], header[3]]);
    let body = rpc::read_exact_deadline(fd, length, deadline).expect("reply body");
    serde_json::from_slice(&body).expect("reply json")
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_step_serves_a_registered_runner_end_to_end() {
    let (mut supervisor, root) = temp_daemon("daemon-step-runner");
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let profile_id = seed_profile_route(&mut supervisor);
    let path = install_fake_runner(
        &mut supervisor,
        vec![
            Ok(TEST_MAIN_PID),
            Ok(TEST_MAIN_PID),
            Ok(TEST_MAIN_PID),
            Ok(TEST_MAIN_PID),
        ],
        fake_runner_facts(5151, "/test.scope"),
    );
    let fd = sys::connect_unix(&path).expect("connect runner");
    send_frame(
        fd,
        &runner_frame(
            "session-register",
            "0123456789abcdef0123456789abcdef",
            serde_json::json!({}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    assert_eq!(receive_frame(fd)["status"], "ok");
    send_frame(
        fd,
        &runner_frame(
            "session-next",
            "1123456789abcdef0123456789abcdef",
            serde_json::json!({}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    let next = receive_frame(fd);
    assert_eq!(next["status"], "ok");
    assert_eq!(next["result"]["route"]["profileId"], profile_id);
    let nonce = next["result"]["sessionNonce"]
        .as_str()
        .expect("nonce")
        .to_string();
    send_frame(
        fd,
        &runner_frame(
            "session-child-started",
            "2123456789abcdef0123456789abcdef",
            serde_json::json!({"pid": 5151, "nonce": nonce, "source": profile_id}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    let started = receive_frame(fd);
    assert_eq!(started["status"], "ok");
    assert_eq!(started["result"]["live"], true);
    assert!(supervisor.session.backstop.is_some());
    send_frame(
        fd,
        &runner_frame(
            "session-next",
            "3123456789abcdef0123456789abcdef",
            serde_json::json!({}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    let refused = receive_frame(fd);
    assert_eq!(refused["status"], "refused");
    assert_eq!(refused["error"], "a child is still running");
    assert!(supervisor.session.live.pid.is_some());
    sys::close(fd);
    supervisor.shutdown_daemon().expect("shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_step_serves_the_client_socket_with_no_child() {
    let (mut supervisor, root) = temp_daemon("daemon-step-client");
    assert!(supervisor.session_runner.is_some());
    let path = supervisor.rpc.as_ref().expect("rpc").path().to_path_buf();
    let fd = sys::connect_unix(&path).expect("connect client");
    let frame = rpc::encode_frame(b"{}");
    rpc::write_all_deadline(fd, &frame, Instant::now() + Duration::from_secs(1))
        .expect("send client");
    pump_daemon(&mut supervisor, 5);
    let reply = receive_frame(fd);
    assert_eq!(reply["status"], "refused");
    assert!(supervisor.session.live.pid.is_none());
    sys::close(fd);
    supervisor.shutdown_daemon().expect("shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_step_expires_the_backstop_and_bounds_the_poll_timeout() {
    let (mut supervisor, root) = temp_daemon("daemon-step-backstop");
    install_fake_runner(
        &mut supervisor,
        Vec::new(),
        fake_runner_facts(5151, "/test.scope"),
    );
    let now = Instant::now();
    supervisor.session.live = live_authority_for(&Route::Chooser, 5151, NONCE);
    supervisor.session.backstop = Some(now + Duration::from_secs(5));
    assert!(supervisor.daemon_timeout(now) <= Duration::from_secs(5));
    assert_eq!(
        supervisor
            .daemon_step(now + Duration::from_secs(4))
            .expect("early step"),
        DaemonStep::Continue
    );
    assert!(supervisor.session.live.pid.is_some());
    assert!(supervisor.session.backstop.is_some());
    assert_eq!(
        supervisor
            .daemon_step(now + Duration::from_secs(6))
            .expect("late step"),
        DaemonStep::Continue
    );
    assert!(supervisor.session.live.pid.is_none());
    assert!(supervisor.session.backstop.is_none());
    assert!(supervisor.session.next_route.is_some());
    supervisor.shutdown_daemon().expect("shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_loop_stops_on_a_signal_and_runs_shutdown() {
    let (mut supervisor, root) = temp_daemon("daemon-signal-loop");
    sys::write_fd(supervisor.wake_w, b"T").expect("signal");
    assert_eq!(supervisor.drive_daemon().expect("drive daemon"), 0);
    assert!(
        protocol::read_state(&supervisor.ctx.session_root)
            .expect("state")
            .expect("stopped")
            .phase
            == "stopped"
    );
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_requested_child_stop_stays_stopped_after_daemon_shutdown() {
    let (mut supervisor, root) = temp_daemon("daemon-requested-stop");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    live_child(&mut supervisor, Route::Profile(id), 5151, true);
    let result = supervisor
        .session_child_exited(runner::ChildExit {
            signal: libc::SIGTERM,
            shutdown: true,
            ..exit_report(5151, 0, None, true, false)
        })
        .expect("requested child stop");
    assert_eq!(result["phase"], "stopped");
    assert_eq!(result["quit"], true);
    assert_eq!(result["exitCode"], 0);

    supervisor.shutdown_daemon().expect("shutdown");
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("read state")
        .expect("persisted state");
    assert_eq!(state.phase, "stopped");
    assert!(state.active.is_none());
    drop(supervisor);
    std::fs::remove_dir_all(root).expect("remove fixture");
}

#[cfg(target_os = "linux")]
#[test]
fn a_crashed_child_resumes_after_daemon_shutdown_and_restart() {
    let (mut supervisor, root) = temp_daemon("daemon-crash-recovery");
    seed_admin(&mut supervisor);
    let id = supervisor.ctx.derived.profiles[0].id.clone();
    live_child(&mut supervisor, Route::Profile(id.clone()), 5151, true);
    let result = supervisor
        .session_child_exited(runner::ChildExit {
            signal: libc::SIGKILL,
            ..exit_report(5151, 0, None, true, false)
        })
        .expect("crashed child exit");
    assert_eq!(result["phase"], "running");
    assert_eq!(result["quit"], true);
    assert_eq!(result["exitCode"], 137);

    supervisor.shutdown_daemon().expect("shutdown");
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("read state")
        .expect("persisted state");
    assert_eq!(state.phase, "running");
    assert_eq!(state.active.as_deref(), Some(id.as_str()));
    drop(supervisor);

    let mut restarted = supervisor_at_mode(&root, "daemon-crash-recovery", true, true);
    let next = restarted.session_next().expect("recovery plan");
    assert_eq!(next["route"], route_json(&Route::Profile(id.clone())));
    let notice: serde_json::Value =
        serde_json::from_str(next["notice"].as_str().expect("recovery notice"))
            .expect("notice JSON");
    assert_eq!(notice["kind"], "session-recovered");
    assert_eq!(notice["profileId"], id);
    drop(restarted);
    std::fs::remove_dir_all(root).expect("remove fixture");
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_shutdown_during_an_accepted_switch_recovers_the_source_with_switch_interrupted() {
    let (mut supervisor, root) = temp_daemon("daemon-switch-shutdown");
    seed_admin(&mut supervisor);
    let now = "2026-12-01T00:00:00Z";
    let mut device =
        crate::device::Device::open(&supervisor.ctx.derived.device_db_path()).expect("device");
    let admin = supervisor.ctx.derived.profiles[0].id.clone();
    let user = device
        .create_user("User", "cat", Some("123456"), now)
        .expect("user");
    drop(device);
    supervisor.refresh().expect("refresh");
    let nonce = live_child(&mut supervisor, Route::Profile(admin.clone()), 5151, true);
    let request = switch_request(&nonce, &admin, &user.id, "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1");
    let exited = supervisor
        .session_child_exited(exit_report(
            5151,
            protocol::SWITCH_EXIT,
            Some(request),
            true,
            false,
        ))
        .expect("switch to the second user");
    assert_eq!(exited["phase"], "switching");
    let next = supervisor.session_next().expect("target plan");
    assert_eq!(next["route"], route_json(&Route::Profile(user.id.clone())));
    let target_nonce = next["sessionNonce"].as_str().expect("nonce").to_string();
    start_child(
        &mut supervisor,
        5152,
        &target_nonce,
        &user.id,
        SESSION_CGROUP,
    )
    .expect("target started");
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("read state")
        .expect("persisted switch");
    assert_eq!(state.phase, "switching");

    supervisor.shutdown_daemon().expect("shutdown");
    let state = protocol::read_state(&supervisor.ctx.session_root)
        .expect("read state")
        .expect("preserved switch");
    assert_eq!(state.phase, "switching");
    assert_eq!(state.active.as_deref(), Some(admin.as_str()));
    drop(supervisor);

    let mut restarted = supervisor_at_mode(&root, "daemon-switch-shutdown", true, true);
    let recovered = restarted.session_next().expect("recovery plan");
    assert_eq!(
        recovered["route"],
        route_json(&Route::Profile(admin.clone()))
    );
    let notice_text = recovered["notice"].as_str().expect("recovery notice");
    let notice: serde_json::Value = serde_json::from_str(notice_text).expect("notice json");
    assert_eq!(notice["kind"], "switch-interrupted");
    assert_eq!(notice["profileId"], serde_json::json!(admin));
    drop(restarted);
    std::fs::remove_dir_all(root).expect("remove fixture");
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_shutdown_clears_authority_plan_and_ready_and_removes_sockets() {
    let (mut supervisor, root) = temp_daemon("daemon-shutdown");
    let rpc_path = supervisor.rpc.as_ref().expect("rpc").path().to_path_buf();
    let runner_path = supervisor
        .session_runner
        .as_ref()
        .expect("runner")
        .path()
        .to_path_buf();
    supervisor.session.live = live_authority_for(&Route::Chooser, 5151, NONCE);
    supervisor.session.plan = Some(IssuedPlan {
        route: Route::Chooser,
        nonce: NONCE.to_string(),
        source: protocol::CHOOSER_SOURCE.to_string(),
        issued_at: "2026-12-01T00:00:00Z".to_string(),
    });
    supervisor.session.ready_nonce = Some(NONCE.to_string());
    supervisor.shutdown_daemon().expect("shutdown");
    assert!(supervisor.session.live.pid.is_none());
    assert!(supervisor.session.live.source.is_none());
    assert!(supervisor.session.live.nonce.is_none());
    assert!(supervisor.session.plan.is_none());
    assert!(supervisor.session.ready_nonce.is_none());
    assert!(!rpc_path.exists());
    assert!(!runner_path.exists());
    assert_eq!(
        protocol::read_state(&supervisor.ctx.session_root)
            .expect("state")
            .expect("stopped")
            .phase,
        "stopped"
    );
    supervisor.shutdown_daemon().expect("second shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_loop_touches_no_runner_owned_root() {
    use std::os::unix::fs::PermissionsExt;
    assert_ne!(sys::geteuid(), 0, "this test must not run as root");
    let (mut supervisor, root) = temp_daemon("daemon-loop-no-touch");
    supervisor.trust.session_cgroup = Some("/test.scope".to_string());
    let profile_id = seed_profile_route(&mut supervisor);
    let profiles = supervisor.ctx.derived.profiles_root.clone();
    let guest = supervisor.ctx.derived.runtime_root.join("guest");
    let backups = supervisor.ctx.derived.backup_root.clone();
    std::fs::create_dir_all(&guest).expect("guest");
    let before_profiles = tree_paths(&profiles);
    let before_guest = tree_paths(&guest);
    let before_backups = tree_paths(&backups);
    let path = install_fake_runner(
        &mut supervisor,
        vec![Ok(TEST_MAIN_PID), Ok(TEST_MAIN_PID), Ok(TEST_MAIN_PID)],
        fake_runner_facts(5151, "/test.scope"),
    );
    for path in [&profiles, &guest, &backups] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))
            .expect("make a runner-owned root unreadable");
    }
    let fd = sys::connect_unix(&path).expect("connect runner");
    send_frame(
        fd,
        &runner_frame(
            "session-register",
            "0123456789abcdef0123456789abcdef",
            serde_json::json!({}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    assert_eq!(receive_frame(fd)["status"], "ok");
    send_frame(
        fd,
        &runner_frame(
            "session-next",
            "1123456789abcdef0123456789abcdef",
            serde_json::json!({}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    let next = receive_frame(fd);
    let nonce = next["result"]["sessionNonce"]
        .as_str()
        .expect("nonce")
        .to_string();
    send_frame(
        fd,
        &runner_frame(
            "session-child-started",
            "2123456789abcdef0123456789abcdef",
            serde_json::json!({"pid": 5151, "nonce": nonce, "source": profile_id}),
        ),
    );
    pump_daemon(&mut supervisor, 5);
    assert_eq!(receive_frame(fd)["status"], "ok");
    let expired = Instant::now() + Duration::from_secs(3600);
    let _ = supervisor.daemon_step(expired).expect("expiry step");
    for path in [&profiles, &guest, &backups] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750))
            .expect("restore a runner-owned root");
    }
    assert_eq!(tree_paths(&profiles), before_profiles);
    assert_eq!(tree_paths(&guest), before_guest);
    assert_eq!(tree_paths(&backups), before_backups);
    sys::close(fd);
    supervisor.shutdown_daemon().expect("shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn a_requested_shutdown_is_a_clean_quit_and_an_unrequested_sigterm_is_a_crash() {
    let (mut supervisor, root) = temp_supervisor("exit-shutdown");
    seed_admin(&mut supervisor);
    live_child(&mut supervisor, Route::Chooser, 7001, true);
    let requested = runner::ChildExit {
        signal: 15,
        shutdown: true,
        ..exit_report(7001, 0, None, true, false)
    };
    let value = supervisor
        .session_child_exited(requested)
        .expect("requested shutdown");
    assert_eq!(value["quit"], true);
    assert_eq!(value["exitCode"], 0);
    assert_eq!(value["phase"], "stopped");
    let profile = supervisor.ctx.derived.profiles[0].id.clone();
    live_child(&mut supervisor, Route::Profile(profile), 7002, true);
    let crashed = runner::ChildExit {
        signal: 15,
        ..exit_report(7002, 0, None, true, false)
    };
    let value = supervisor.session_child_exited(crashed).expect("crash");
    assert_eq!(value["quit"], true);
    assert_eq!(value["exitCode"], 143);
    assert_ne!(value["phase"], "stopped");
    live_child(&mut supervisor, Route::Chooser, 7003, false);
    let stopping = runner::ChildExit {
        signal: 15,
        shutdown: true,
        ..exit_report(7003, 0, None, true, false)
    };
    let value = supervisor
        .session_child_exited(stopping)
        .expect("stop during startup");
    assert_eq!(value["quit"], true);
    assert_eq!(value["exitCode"], 0);
    assert_eq!(value["phase"], "stopped");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn backoff_schedule_is_bounded_and_growing() {
    assert_eq!(BACKOFF_SECONDS, [2.0, 5.0, 10.0, 15.0]);
}

#[test]
fn legacy_guest_switches_are_always_refused() {
    assert!(is_legacy_guest_switch(
        domain::GUEST_PROFILE_ID,
        Some(protocol::CHOOSER_SOURCE)
    ));
    assert!(is_legacy_guest_switch(
        protocol::CHOOSER_SOURCE,
        Some(domain::GUEST_PROFILE_ID)
    ));
    assert!(is_legacy_guest_switch(
        "aaa11111-1111-4111-8111-111111111111",
        Some(domain::GUEST_PROFILE_ID)
    ));
    assert!(!is_legacy_guest_switch(
        "aaa11111-1111-4111-8111-111111111111",
        Some(protocol::CHOOSER_SOURCE)
    ));
    assert!(!is_legacy_guest_switch(
        protocol::CHOOSER_SOURCE,
        Some(protocol::CHOOSER_SOURCE)
    ));
}

/// Records the hardware commands the child-exit cleanup issues.
pub(super) struct RecordingBluetooth {
    pub(super) commands: std::sync::Mutex<Vec<crate::bluetooth::BluetoothCommand>>,
    discovering: bool,
}

impl crate::bluetooth::BluetoothControl for RecordingBluetooth {
    fn snapshot(&self) -> crate::bluetooth::BluetoothSnapshot {
        crate::bluetooth::BluetoothSnapshot {
            discovering: self.discovering,
            ..crate::bluetooth::BluetoothSnapshot::default()
        }
    }

    fn try_command(&self, command: crate::bluetooth::BluetoothCommand) -> Result<(), String> {
        self.commands.lock().expect("commands").push(command);
        Ok(())
    }

    fn clear_all_devices(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

pub(super) fn recording_bluetooth(discovering: bool) -> RecordingBluetooth {
    RecordingBluetooth {
        commands: std::sync::Mutex::new(Vec::new()),
        discovering,
    }
}

#[test]
fn child_exit_stops_discovery_and_closes_pairing() {
    use crate::bluetooth::BluetoothCommand;
    let discovering = recording_bluetooth(true);
    crate::bluetooth::cleanup_child_hardware(&discovering);
    assert_eq!(
        *discovering.commands.lock().expect("commands"),
        vec![
            BluetoothCommand::StopDiscovery,
            BluetoothCommand::SetPairingEnabled(false),
        ]
    );

    let idle = recording_bluetooth(false);
    crate::bluetooth::cleanup_child_hardware(&idle);
    assert_eq!(
        *idle.commands.lock().expect("commands"),
        vec![BluetoothCommand::SetPairingEnabled(false)],
        "an idle adapter needs no stop-discovery"
    );
}

#[cfg(target_os = "linux")]
struct WildcardSessionFacts;

#[cfg(target_os = "linux")]
impl crate::proc_source::ProcFacts for WildcardSessionFacts {
    fn cgroup_text(&self, pid: i32) -> Result<String, Refusal> {
        if pid == 1 {
            Ok("0::/init.scope".to_string())
        } else {
            Ok(format!("0::{TEST_SESSION_CGROUP}/{pid}"))
        }
    }

    fn ppid(&self, _pid: i32) -> Result<i32, Refusal> {
        Ok(1)
    }
}

#[cfg(target_os = "linux")]
fn install_wildcard_runner(
    supervisor: &mut Supervisor,
    main: Vec<Result<i32, Refusal>>,
) -> std::path::PathBuf {
    supervisor.session_runner = None;
    let trust = rpc::SessionTrust {
        daemon_uid: sys::geteuid(),
        session_uid: TEST_SESSION_UID,
        session_cgroup: Some(TEST_SESSION_CGROUP.to_string()),
    };
    let (main_pid, _calls) = crate::runner::fakes::FakeMainPid::counted(main);
    let server = runner::RunnerServer::bind_with(
        &supervisor.ctx.session_root,
        (sys::geteuid(), sys::getegid()),
        "es-de.service",
        &trust,
        Box::new(main_pid),
        Box::new(WildcardSessionFacts),
        Box::new(crate::runner::fakes::FakePeerCred::new(vec![
            rpc::PeerCred {
                uid: TEST_SESSION_UID,
                gid: sys::getegid(),
                pid: TEST_MAIN_PID,
            },
        ])),
        Box::new(NoPidfd),
        Duration::from_secs(2),
    )
    .expect("runner server");
    let path = server.path().to_path_buf();
    supervisor.session_runner = Some(server);
    path
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_and_runner_recover_an_interrupted_factory_wipe_to_onboarding() {
    let tag = "clrjoin";
    let root = std::env::temp_dir().join(format!("nitropied-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for name in ["L", "P", "R", "B"] {
        std::fs::create_dir_all(root.join(name)).expect("root");
    }
    std::fs::create_dir_all(root.join("L/media")).expect("media");
    std::fs::create_dir_all(root.join("L/roms")).expect("roms");
    let onboarding_file = root.join("onboarding-env");
    let script = format!(
        "eval \"printf 'READY %s chooser\\n' \\\"\\$NITROPIE_SESSION_NONCE\\\" >&\\$NITROPIE_READY_FD\"; printf '%s' \"$NITROPIE_ONBOARDING\" > '{}'; exit 0",
        onboarding_file.display()
    );
    let config = serde_json::json!({
        "apiVersion": config::API_VERSION,
        "kind": config::KIND,
        "metadata": {"name": tag},
        "spec": {
            "libraryRoot": root.join("L").to_string_lossy(),
            "profilesRoot": root.join("P").to_string_lossy(),
            "sessionRoot": root.join("R").to_string_lossy(),
            "backupRoot": root.join("B").to_string_lossy(),
            "exec": ["/bin/sh", "-c", script],
            "migratorExec": "/bin/true",
            "mediaRoot": root.join("L/media").to_string_lossy(),
            "romsRoot": root.join("L/roms").to_string_lossy(),
            "settingsPolicy": [],
            "seedDefaults": [],
            "templates": []
        }
    });
    let config_path = root.join("profile-config.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).expect("config"))
        .expect("write config");
    let ctx = super::startup::load_context(&config_path.to_string_lossy()).expect("context");
    std::fs::create_dir_all(ctx.derived.chooser_home()).expect("chooser home");
    std::fs::write(ctx.derived.settings_bundle_path(), b"{}").expect("bundle");
    let db = ctx.derived.device_db_path();
    crate::device::Device::create(&db, &[], &[], "2026-12-01T00:00:00Z").expect("database");
    let marker = rusqlite::Connection::open(&db).expect("marker connection");
    marker
        .execute(
            "INSERT INTO device_state (key, value_text) VALUES (?1, ?2)",
            rusqlite::params![crate::device::PENDING_WIPE_KEY, "factory-reset"],
        )
        .expect("set pending wipe marker");
    drop(marker);
    drop(ctx);

    let mut opts = super::options::empty_options();
    opts.config_file = config_path.to_string_lossy().to_string();
    opts.runner_socket = true;
    opts.session_uid = Some(TEST_SESSION_UID);
    opts.session_cgroup = Some(TEST_SESSION_CGROUP.to_string());
    let mut supervisor = Supervisor::new(opts).expect("supervisor");
    install_wildcard_runner(&mut supervisor, vec![Ok(TEST_MAIN_PID); 32]);
    assert!(CleanupDelivery::pending_wipe_set(&supervisor.ctx.derived).expect("marker"));

    let mut session_opts = SessionOptions::new(config_path.to_string_lossy().to_string());
    session_opts.ready_timeout = Duration::from_secs(5);
    session_opts.straggler_wait = Duration::from_millis(200);
    session_opts.call_deadline = Duration::from_secs(5);
    session_opts.backoff = vec![0.01];
    let handle = std::thread::spawn(move || run_session(session_opts));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "session did not finish");
        let _ = supervisor.daemon_step(Instant::now()).expect("daemon step");
    }
    let code = handle
        .join()
        .expect("session thread")
        .expect("session result");
    assert_eq!(code, 0);
    let device = crate::device::Device::open(&db).expect("reopen database");
    assert_eq!(
        device.pending_wipe().expect("marker"),
        None,
        "the cleanup acknowledgement must clear the pending wipe marker"
    );
    assert_eq!(
        std::fs::read_to_string(&onboarding_file).expect("onboarding ran"),
        "1",
        "the recovered session must reach onboarding"
    );
    supervisor.shutdown_daemon().expect("shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
fn next_display_event(fd: i32) -> serde_json::Value {
    loop {
        let frame = receive_frame(fd);
        if frame["topic"] == "display" {
            return frame["snapshot"].clone();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_loop_publishes_display_changes_and_the_expiry_to_subscribers() {
    use crate::display::fakes::{monitor, FakeDrm, ManualClock, MemoryStore};
    let (mut supervisor, root) = temp_daemon("daemon-display-events");
    let clock = ManualClock::new();
    supervisor.display = Box::new(crate::display::LiveDisplay::new(
        crate::display::DisplayConfig::default(),
        Box::new(FakeDrm(Ok(vec![monitor()]))),
        Box::new(MemoryStore::default()),
        Box::new(clock.clone()),
    ));
    pump_daemon(&mut supervisor, 2);
    let path = supervisor.rpc.as_ref().expect("rpc").path().to_path_buf();
    let fd = sys::connect_unix(&path).expect("connect client");
    let mut request = rpc::RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        "subscribe",
        Some(crate::protocol::CHOOSER_SOURCE.to_string()),
        Some(NONCE.to_string()),
        rpc::RpcPayload::default(),
    );
    request.payload.topics = Some(vec!["display".to_string()]);
    send_frame(fd, &serde_json::to_value(&request).expect("request json"));
    pump_daemon(&mut supervisor, 8);
    let reply = receive_frame(fd);
    assert_eq!(reply["status"], "ok", "{reply}");
    let initial = &reply["result"]["snapshots"]["display"];
    assert!(initial["pending"].is_null());
    assert_eq!(initial["device"]["mode"]["id"], "1920x1080@60.00");

    supervisor
        .display
        .apply("HDMI-A-1", "1280x720@60.00")
        .expect("apply");
    pump_daemon(&mut supervisor, 8);
    let applied = next_display_event(fd);
    assert_eq!(applied["pending"]["mode"], "1280x720@60.00");

    assert!(supervisor.daemon_timeout(Instant::now()) <= Duration::from_secs(15));
    clock.advance(Duration::from_secs(15));
    pump_daemon(&mut supervisor, 8);
    let expired = next_display_event(fd);
    assert!(expired["pending"].is_null());
    assert!(expired["stored"].is_null());

    sys::close(fd);
    supervisor.shutdown_daemon().expect("shutdown");
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}
