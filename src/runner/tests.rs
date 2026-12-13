use super::fakes::{FakeMainPid, FakePeerCred, FakeProc};
use super::*;

const SESSION_UID: u32 = 2000;
const MAIN_PID: i32 = 4242;
const UNIT: &str = "es-de.service";
const SESSION_CGROUP: &str = "/system.slice/es-de.service";

fn trust() -> SessionTrust {
    SessionTrust {
        daemon_uid: 1000,
        session_uid: SESSION_UID,
        session_cgroup: Some(SESSION_CGROUP.to_string()),
    }
}

fn cred(uid: u32, pid: i32) -> PeerCred {
    PeerCred { uid, gid: 100, pid }
}

fn inside(pid: i32) -> String {
    format!("0::{SESSION_CGROUP}/{pid}")
}

fn outside(pid: i32) -> String {
    format!("0::/user.slice/session-{pid}.scope")
}

fn happy_proc(pid: i32) -> FakeProc {
    FakeProc::new()
        .cgroup(pid, &inside(pid))
        .ppid(pid, 1)
        .cgroup(1, "0::/init.scope")
}

#[test]
fn runner_trust_requires_uid_main_pid_cgroup_and_parent() {
    let facts = happy_proc(MAIN_PID);
    assert_eq!(
        authenticate_runner(
            &cred(SESSION_UID, MAIN_PID),
            &trust(),
            UNIT,
            &FakeMainPid::new(vec![Ok(MAIN_PID)]),
            &facts,
        )
        .expect("all four layers hold"),
        MAIN_PID
    );
}

#[test]
fn orphan_with_ppid_one_but_not_main_pid_is_refused() {
    let facts = happy_proc(6666);
    let error = authenticate_runner(
        &cred(SESSION_UID, 6666),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(MAIN_PID)]),
        &facts,
    )
    .expect_err("an orphan is not the unit MainPID");
    assert!(error.0.contains("MainPID"), "{error:?}");
}

#[test]
fn missing_main_pid_is_refused() {
    for result in [
        Err(Refusal("the bus is unavailable".to_string())),
        Err(Refusal(
            "the session unit MainPID lookup timed out".to_string(),
        )),
        Err(Refusal("the session unit has no MainPID".to_string())),
        Ok(0),
    ] {
        let facts = happy_proc(MAIN_PID);
        let error = authenticate_runner(
            &cred(SESSION_UID, MAIN_PID),
            &trust(),
            UNIT,
            &FakeMainPid::new(vec![result]),
            &facts,
        )
        .expect_err("an unavailable MainPID must refuse");
        assert!(!error.0.is_empty());
    }
    let error = authenticate_runner(
        &cred(SESSION_UID, MAIN_PID),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(0)]),
        &happy_proc(MAIN_PID),
    )
    .expect_err("pid zero is not a runner");
    assert!(error.0.contains("no MainPID"), "{error:?}");
}

#[test]
fn ppid_inside_the_session_cgroup_is_refused_even_for_main_pid() {
    let facts = FakeProc::new()
        .cgroup(MAIN_PID, &inside(MAIN_PID))
        .ppid(MAIN_PID, 777)
        .cgroup(777, &inside(777));
    let error = authenticate_runner(
        &cred(SESSION_UID, MAIN_PID),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(MAIN_PID)]),
        &facts,
    )
    .expect_err("the parent must stay outside");
    assert!(error.0.contains("parent"), "{error:?}");
}

#[test]
fn wrong_uid_is_refused() {
    let error = authenticate_runner(
        &cred(3000, MAIN_PID),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(MAIN_PID)]),
        &happy_proc(MAIN_PID),
    )
    .expect_err("a third uid is refused");
    assert!(error.0.contains("uid"), "{error:?}");
}

#[test]
fn peer_outside_the_session_cgroup_is_refused() {
    let facts = FakeProc::new()
        .cgroup(MAIN_PID, &outside(MAIN_PID))
        .ppid(MAIN_PID, 1)
        .cgroup(1, "0::/init.scope");
    let error = authenticate_runner(
        &cred(SESSION_UID, MAIN_PID),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(MAIN_PID)]),
        &facts,
    )
    .expect_err("the peer must be inside");
    assert!(error.0.contains("outside"), "{error:?}");
}

#[test]
fn unreadable_peer_or_parent_cgroup_is_refused() {
    let facts = FakeProc::new()
        .ppid(MAIN_PID, 1)
        .cgroup(1, "0::/init.scope");
    let error = authenticate_runner(
        &cred(SESSION_UID, MAIN_PID),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(MAIN_PID)]),
        &facts,
    )
    .expect_err("an unreadable peer cgroup is refused");
    assert!(error.0.contains("cgroup"), "{error:?}");

    let facts = FakeProc::new()
        .cgroup(MAIN_PID, &inside(MAIN_PID))
        .ppid(MAIN_PID, 1);
    let error = authenticate_runner(
        &cred(SESSION_UID, MAIN_PID),
        &trust(),
        UNIT,
        &FakeMainPid::new(vec![Ok(MAIN_PID)]),
        &facts,
    )
    .expect_err("an unreadable parent cgroup is refused");
    assert!(error.0.contains("cgroup"), "{error:?}");
}

#[test]
fn session_unit_names_are_plain_and_end_in_service() {
    for valid in ["es-de.service", "nitropie-session@1.service"] {
        validate_session_unit(valid).expect(valid);
    }
    for invalid in [
        "",
        "es-de",
        "es-de.socket",
        "/es-de.service",
        "es de.service",
        "es-de.service\n",
    ] {
        assert!(validate_session_unit(invalid).is_err(), "{invalid:?}");
    }
}

struct RecordingHost {
    disconnects: usize,
    next_calls: usize,
    started_calls: usize,
    ready_calls: usize,
    exited_calls: usize,
    cleanup_calls: usize,
    deadline: Option<Instant>,
    expirations: usize,
}

impl RunnerHost for RecordingHost {
    fn session_next(&mut self) -> Result<serde_json::Value, Refusal> {
        self.next_calls += 1;
        Err(Refusal("not available in this build".to_string()))
    }

    fn session_child_started(
        &mut self,
        _pid: i32,
        _nonce: &str,
        _source: &str,
        _facts: &dyn ProcFacts,
    ) -> Result<serde_json::Value, Refusal> {
        self.started_calls += 1;
        Err(Refusal("not available in this build".to_string()))
    }

    fn session_child_ready(
        &mut self,
        _pid: i32,
        _nonce: &str,
    ) -> Result<serde_json::Value, Refusal> {
        self.ready_calls += 1;
        Err(Refusal("not available in this build".to_string()))
    }

    fn session_child_exited(&mut self, _exit: ChildExit) -> Result<serde_json::Value, Refusal> {
        self.exited_calls += 1;
        Err(Refusal("not available in this build".to_string()))
    }

    fn session_cleanup_done(&mut self) -> Result<serde_json::Value, Refusal> {
        self.cleanup_calls += 1;
        Err(Refusal("not available in this build".to_string()))
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.deadline
    }

    fn deadline_expired(&mut self, _now: Instant) {
        self.expirations += 1;
        self.deadline = None;
    }

    fn runner_disconnected(&mut self) {
        self.disconnects += 1;
    }
}

struct SocketFixture {
    server: RunnerServer,
    host: RecordingHost,
    root: PathBuf,
    main_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl SocketFixture {
    fn new(creds: Vec<PeerCred>, main: Vec<Result<i32, Refusal>>, facts: FakeProc) -> Self {
        Self::with_timeout(creds, main, facts, Duration::from_secs(2))
    }

    fn root() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        PathBuf::from(format!(
            "/tmp/np-runner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }

    fn with_timeout(
        creds: Vec<PeerCred>,
        main: Vec<Result<i32, Refusal>>,
        facts: FakeProc,
        read_timeout: Duration,
    ) -> Self {
        Self::with_deps(
            creds,
            main,
            facts,
            read_timeout,
            Box::new(SystemPidfd),
            Self::root(),
        )
    }

    fn with_pidfd(
        creds: Vec<PeerCred>,
        main: Vec<Result<i32, Refusal>>,
        facts: FakeProc,
        pidfd: Box<dyn PidfdSource>,
    ) -> Self {
        Self::with_deps(
            creds,
            main,
            facts,
            Duration::from_secs(2),
            pidfd,
            Self::root(),
        )
    }

    fn with_deps(
        creds: Vec<PeerCred>,
        main: Vec<Result<i32, Refusal>>,
        facts: FakeProc,
        read_timeout: Duration,
        pidfd: Box<dyn PidfdSource>,
        root: PathBuf,
    ) -> Self {
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("runner root");
        let (main_pid, main_calls) = FakeMainPid::counted(main);
        let server = RunnerServer::bind_with(
            &root,
            (sys::geteuid(), sys::getegid()),
            UNIT,
            &trust(),
            Box::new(main_pid),
            Box::new(facts),
            Box::new(FakePeerCred::new(creds)),
            pidfd,
            read_timeout,
        )
        .expect("runner server");
        Self {
            server,
            host: RecordingHost {
                disconnects: 0,
                next_calls: 0,
                started_calls: 0,
                ready_calls: 0,
                exited_calls: 0,
                cleanup_calls: 0,
                deadline: None,
                expirations: 0,
            },
            root,
            main_calls,
        }
    }

    fn connect(&self) -> i32 {
        sys::connect_unix(self.server.path()).expect("connect")
    }

    fn pump(&mut self) {
        self.pump_at(Instant::now());
    }

    fn pump_at(&mut self, now: Instant) {
        let mut fds = Vec::new();
        let slots = self.server.append_poll(&mut fds);
        let _ = sys::poll(&mut fds, 20);
        self.server.service(&fds, &slots, now, &mut self.host);
    }

    #[cfg(target_os = "linux")]
    fn pump_with(&mut self, host: &mut dyn RunnerHost) {
        let mut fds = Vec::new();
        let slots = self.server.append_poll(&mut fds);
        let _ = sys::poll(&mut fds, 20);
        self.server.service(&fds, &slots, Instant::now(), host);
    }

    #[cfg(target_os = "linux")]
    fn pump_at_with(&mut self, now: Instant, host: &mut dyn RunnerHost) {
        let mut fds = Vec::new();
        let slots = self.server.append_poll(&mut fds);
        let _ = sys::poll(&mut fds, 20);
        self.server.service(&fds, &slots, now, host);
    }

    #[cfg(target_os = "linux")]
    fn pump_until_with(&mut self, deadline: Instant, host: &mut dyn RunnerHost) {
        while Instant::now() < deadline {
            self.pump_with(host);
        }
    }

    fn main_calls(&self) -> usize {
        self.main_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn pump_until(&mut self, deadline: Instant) {
        while Instant::now() < deadline {
            self.pump();
        }
    }
}

impl Drop for SocketFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn send(fd: i32, value: &serde_json::Value) {
    let body = serde_json::to_vec(value).expect("request json");
    let frame = rpc::encode_frame(&body);
    rpc::write_all_deadline(fd, &frame, Instant::now() + Duration::from_secs(1))
        .expect("send request");
}

fn try_send(fd: i32, value: &serde_json::Value) {
    let body = serde_json::to_vec(value).expect("request json");
    let frame = rpc::encode_frame(&body);
    let _ = rpc::write_all_deadline(fd, &frame, Instant::now() + Duration::from_secs(1));
}

fn request(action: &str, request_id: &str) -> serde_json::Value {
    json!({
        "schema": RUNNER_REQUEST_SCHEMA,
        "version": RUNNER_VERSION,
        "requestId": request_id,
        "action": action,
    })
}

fn request_with(action: &str, request_id: &str, payload: serde_json::Value) -> serde_json::Value {
    let mut value = request(action, request_id);
    value["payload"] = payload;
    value
}

fn receive(fd: i32) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(2);
    let header = rpc::read_exact_deadline(fd, 4, deadline).expect("response header");
    let length = rpc::frame_length([header[0], header[1], header[2], header[3]]);
    let body = rpc::read_exact_deadline(fd, length, deadline).expect("response body");
    serde_json::from_slice(&body).expect("response json")
}

fn expect_closed(fd: i32) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut fds = [libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }];
        let _ = sys::poll(&mut fds, 20);
        let mut byte = [0u8; 1];
        match sys::read_fd(fd, &mut byte) {
            Ok(0) => return,
            Ok(_) => panic!("expected the runner socket to close"),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    panic!("the runner socket did not close");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err)
                if err.kind() == std::io::ErrorKind::ConnectionReset
                    || err.kind() == std::io::ErrorKind::BrokenPipe =>
            {
                return
            }
            Err(err) => panic!("runner socket read failed: {err}"),
        }
    }
}

fn error_of(response: &serde_json::Value) -> &str {
    response["error"].as_str().unwrap_or("")
}

#[test]
fn socket_register_succeeds_only_when_all_layers_hold() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "ok");
    assert_eq!(response["result"]["registered"], true);
    assert_eq!(response["result"]["sessionUnit"], UNIT);
    assert!(fixture.server.registered());
    sys::close(fd);
}

#[test]
fn socket_orphan_with_ppid_one_but_not_main_pid_is_refused() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, 6666)],
        vec![Ok(MAIN_PID)],
        happy_proc(6666),
    );
    let fd = fixture.connect();
    try_send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    expect_closed(fd);
    assert!(!fixture.server.registered());
    sys::close(fd);
}
#[test]
fn socket_main_pid_unavailable_is_refused_at_register() {
    for result in [
        Err(Refusal("the bus is unavailable".to_string())),
        Err(Refusal(
            "the session unit MainPID lookup timed out".to_string(),
        )),
        Ok(0),
    ] {
        let mut fixture = SocketFixture::new(
            vec![cred(SESSION_UID, MAIN_PID)],
            vec![result],
            happy_proc(MAIN_PID),
        );
        let fd = fixture.connect();
        try_send(
            fd,
            &request("session-register", "0123456789abcdef0123456789abcdef"),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused");
        expect_closed(fd);
        assert!(!fixture.server.registered());
        sys::close(fd);
    }
}
#[test]
fn socket_second_runner_is_refused_and_the_first_stays_usable() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, 4343)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID), Ok(4343), Ok(MAIN_PID)],
        FakeProc::new()
            .cgroup(MAIN_PID, &inside(MAIN_PID))
            .ppid(MAIN_PID, 1)
            .cgroup(1, "0::/init.scope")
            .cgroup(4343, &inside(4343))
            .ppid(4343, 1),
    );
    let first = fixture.connect();
    send(
        first,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(first)["status"], "ok");

    let second = fixture.connect();
    fixture.pump_until(Instant::now() + Duration::from_secs(1));
    send(
        second,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(1));
    let response = receive(second);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("already registered"));
    assert!(fixture.server.registered());

    send(
        first,
        &request("session-next", "2123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(first);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("not available"));
    sys::close(first);
    let _ = second;
}

struct ExitedPidfd(i32);

impl PidfdSource for ExitedPidfd {
    fn open(&self, _pid: i32) -> Option<i32> {
        Some(self.0)
    }
}

#[test]
fn register_refuses_a_main_pid_that_is_not_the_peer() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(9999)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("authentication"));
    assert!(!fixture.server.registered());
    sys::close(fd);
}

#[test]
fn exited_pidfd_is_refused_at_register() {
    let (read_end, write_end) = sys::pipe().expect("pidfd pipe");
    sys::write_fd(write_end, &[1]).expect("signal the pidfd");
    sys::close(write_end);
    let mut fixture = SocketFixture::with_pidfd(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
        Box::new(ExitedPidfd(read_end)),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("exited"));
    assert!(!fixture.server.registered());
    sys::close(fd);
}

#[test]
fn socket_emulator_peer_is_refused() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, 5555)],
        vec![Ok(MAIN_PID)],
        FakeProc::new()
            .cgroup(5555, &inside(5555))
            .ppid(5555, 777)
            .cgroup(777, &inside(777)),
    );
    let fd = fixture.connect();
    try_send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    expect_closed(fd);
    assert!(!fixture.server.registered());
    sys::close(fd);
}
#[test]
fn socket_ppid_inside_is_refused_even_when_main_pid() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        FakeProc::new()
            .cgroup(MAIN_PID, &inside(MAIN_PID))
            .ppid(MAIN_PID, 777)
            .cgroup(777, &inside(777)),
    );
    let fd = fixture.connect();
    try_send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    expect_closed(fd);
    sys::close(fd);
}
#[test]
fn socket_wrong_uid_and_outside_cgroup_are_refused() {
    let mut wrong_uid = SocketFixture::new(
        vec![cred(3000, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = wrong_uid.connect();
    try_send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    wrong_uid.pump_until(Instant::now() + Duration::from_secs(2));
    expect_closed(fd);
    sys::close(fd);

    let mut outside = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        FakeProc::new()
            .cgroup(MAIN_PID, &outside(MAIN_PID))
            .ppid(MAIN_PID, 1)
            .cgroup(1, "0::/init.scope"),
    );
    let fd = outside.connect();
    try_send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    outside.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    expect_closed(fd);
    sys::close(fd);
}
#[test]
fn main_pid_change_before_next_drops_the_runner_and_cleans_up() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(9999)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    assert_eq!(fixture.host.disconnects, 0);

    send(
        fd,
        &request("session-next", "1123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("authentication"));
    assert_eq!(fixture.host.next_calls, 0);
    assert_eq!(fixture.host.disconnects, 1);
    fixture.pump();
    fixture.pump();
    assert_eq!(fixture.host.disconnects, 1);
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
}
#[cfg(target_os = "linux")]
#[test]
fn main_pid_change_before_child_started_drops_the_runner_and_cleans_up() {
    let (mut supervisor, root) = crate::supervisor::tests::temp_supervisor("mp-started");
    crate::supervisor::tests::seed_plan(&mut supervisor);
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(9999)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");

    send(
        fd,
        &request_with(
            "session-child-started",
            "2123456789abcdef0123456789abcdef",
            json!({"pid": 4242, "nonce": "0123456789abcdef0123456789abcdef", "source": "chooser"}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("authentication"));
    assert!(crate::supervisor::tests::plan_is_none(&supervisor));
    assert!(!fixture.server.registered());
    sys::close(fd);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}
#[cfg(target_os = "linux")]
#[test]
fn main_pid_change_before_child_ready_drops_the_runner_and_cleans_up() {
    let (mut supervisor, root) = crate::supervisor::tests::temp_supervisor("mp-ready");
    crate::supervisor::tests::seed_plan(&mut supervisor);
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(9999)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");

    send(
        fd,
        &request_with(
            "session-child-ready",
            "2123456789abcdef0123456789abcdef",
            json!({"pid": 4242, "nonce": "0123456789abcdef0123456789abcdef"}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("authentication"));
    assert!(crate::supervisor::tests::plan_is_none(&supervisor));
    fixture.pump_with(&mut supervisor);
    fixture.pump_with(&mut supervisor);
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}
#[cfg(target_os = "linux")]
#[test]
fn main_pid_is_rechecked_for_every_message_on_one_connection() {
    let (mut supervisor, root) = crate::supervisor::tests::temp_supervisor("mp-per-call");
    crate::supervisor::tests::seed_plan(&mut supervisor);
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID), Ok(9999)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");

    let payload =
        json!({"pid": 4242, "nonce": "0123456789abcdef0123456789abcdef", "source": "chooser"});
    send(
        fd,
        &request_with(
            "session-child-started",
            "1123456789abcdef0123456789abcdef",
            payload.clone(),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert_eq!(
        error_of(&response),
        "the runner child does not match the plan"
    );
    assert!(fixture.server.registered());

    send(
        fd,
        &request_with(
            "session-child-started",
            "2123456789abcdef0123456789abcdef",
            payload,
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("authentication"));
    assert!(crate::supervisor::tests::plan_is_none(&supervisor));
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}
#[test]
fn strict_payload_refuses_child_exited_without_shutdown() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    send(
        fd,
        &request_with(
            "session-child-exited",
            "1123456789abcdef0123456789abcdef",
            json!({
                "pid": 4242,
                "exitCode": 0,
                "signal": 0,
                "stragglersQuiet": true,
                "residue": false,
                "switchRequestRaw": null,
            }),
        ),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert_eq!(error_of(&response), "the runner payload is invalid");
    assert_eq!(fixture.host.exited_calls, 0);
    sys::close(fd);
}

#[test]
fn session_register_with_payload_is_refused_and_stays_unregistered() {
    for payload in [json!({"zzmarkerzz": "zzmarkerzz"}), serde_json::Value::Null] {
        let mut fixture = SocketFixture::new(
            vec![cred(SESSION_UID, MAIN_PID)],
            vec![Ok(MAIN_PID)],
            happy_proc(MAIN_PID),
        );
        let fd = fixture.connect();
        send(
            fd,
            &request_with(
                "session-register",
                "0123456789abcdef0123456789abcdef",
                payload,
            ),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused");
        assert_eq!(response["requestId"], "");
        assert_eq!(error_of(&response), "the runner request is not valid JSON");
        assert!(!fixture.server.registered());
        assert_eq!(fixture.host.disconnects, 0);
        sys::close(fd);
    }
}

#[test]
fn second_session_register_with_payload_is_refused_on_a_registered_connection() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    assert!(fixture.server.registered());

    send(
        fd,
        &request_with(
            "session-register",
            "1123456789abcdef0123456789abcdef",
            json!({}),
        ),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert_eq!(response["requestId"], "");
    assert_eq!(error_of(&response), "the runner request is not valid JSON");
    assert_eq!(fixture.host.disconnects, 1);
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
}

#[test]
fn unknown_action_with_payload_is_refused_as_before() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");

    send(
        fd,
        &request_with(
            "drop-tables",
            "1123456789abcdef0123456789abcdef",
            json!({"zzmarkerzz": "zzmarkerzz"}),
        ),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert_eq!(response["requestId"], "");
    assert_eq!(error_of(&response), "the runner request is not valid JSON");
    assert!(!error_of(&response).contains("zzmarkerzz"));
    assert_eq!(fixture.host.disconnects, 1);
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
}

#[cfg(target_os = "linux")]
#[test]
fn runner_lifecycle_over_the_socket_reaches_the_real_handlers() {
    let (mut supervisor, root) = crate::supervisor::tests::temp_supervisor("wire-lifecycle");
    let expected_profile = crate::supervisor::tests::seed_profile_route(&mut supervisor);
    let cgroup = crate::supervisor::tests::session_cgroup(&supervisor).expect("the session cgroup");
    let facts = happy_proc(MAIN_PID).cgroup(5151, &format!("0::{cgroup}/child"));
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
        ],
        facts,
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");

    send(
        fd,
        &request("session-next", "1123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let next = receive(fd);
    assert_eq!(next["status"], "ok", "{}", next["error"]);
    assert_eq!(next["result"]["route"]["kind"], "profile");
    let profile_id = next["result"]["route"]["profileId"]
        .as_str()
        .expect("a profile id")
        .to_string();
    assert_eq!(profile_id, expected_profile);
    let nonce = next["result"]["sessionNonce"]
        .as_str()
        .expect("a session nonce")
        .to_string();
    assert_eq!(nonce.len(), 32);

    send(
        fd,
        &request_with(
            "session-child-started",
            "2123456789abcdef0123456789abcdef",
            json!({"pid": 5151, "nonce": nonce, "source": profile_id}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let started = receive(fd);
    assert_eq!(started["status"], "ok");
    assert_eq!(started["result"]["live"], true);
    assert_eq!(started["result"]["pid"], 5151);
    assert_eq!(started["result"]["nonce"], nonce);

    send(
        fd,
        &request_with(
            "session-child-ready",
            "3123456789abcdef0123456789abcdef",
            json!({"pid": 5151, "nonce": nonce}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let ready = receive(fd);
    assert_eq!(ready["status"], "ok");
    assert_eq!(ready["result"]["phase"], "running");
    assert_eq!(ready["result"]["lastProfile"], profile_id);

    send(
        fd,
        &request_with(
            "session-child-ready",
            "4123456789abcdef0123456789abcdef",
            json!({"pid": 5151, "nonce": nonce}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let repeated = receive(fd);
    assert_eq!(repeated["status"], "ok");
    assert_eq!(repeated["result"], ready["result"]);

    send(
        fd,
        &request_with(
            "session-child-exited",
            "5123456789abcdef0123456789abcdef",
            json!({
                "pid": 5151,
                "exitCode": 0,
                "signal": 0,
                "stragglersQuiet": true,
                "shutdown": false,
                "residue": false,
                "switchRequestRaw": null,
            }),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let exited = receive(fd);
    assert_eq!(exited["status"], "ok", "{}", exited["error"]);
    assert_eq!(exited["result"]["quit"], true);
    assert_eq!(exited["result"]["exitCode"], 0);
    assert_eq!(exited["result"]["phase"], "stopped");

    send(
        fd,
        &request("session-cleanup-done", "6123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(2), &mut supervisor);
    let done = receive(fd);
    assert_eq!(done["status"], "ok");
    assert_eq!(done["result"]["cleared"], true);
    sys::close(fd);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn main_pid_change_before_child_exited_and_cleanup_done_drops_the_runner() {
    for action in ["session-child-exited", "session-cleanup-done"] {
        let mut fixture = SocketFixture::new(
            vec![cred(SESSION_UID, MAIN_PID)],
            vec![Ok(MAIN_PID), Ok(9999)],
            happy_proc(MAIN_PID),
        );
        let fd = fixture.connect();
        send(
            fd,
            &request("session-register", "0123456789abcdef0123456789abcdef"),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        assert_eq!(receive(fd)["status"], "ok");
        let payload = if action == "session-child-exited" {
            json!({
                "pid": 4242,
                "exitCode": 0,
                "signal": 0,
                "stragglersQuiet": true,
                "shutdown": false,
                "residue": false,
                "switchRequestRaw": null,
            })
        } else {
            json!({})
        };
        send(
            fd,
            &request_with(action, "2123456789abcdef0123456789abcdef", payload),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{action}");
        assert!(error_of(&response).contains("authentication"), "{action}");
        assert_eq!(fixture.host.exited_calls, 0, "{action}");
        assert_eq!(fixture.host.cleanup_calls, 0, "{action}");
        assert_eq!(fixture.host.disconnects, 1, "{action}");
        assert!(!fixture.server.registered(), "{action}");
        expect_closed(fd);
        sys::close(fd);
    }
}

#[test]
fn strict_payload_refuses_child_exited_and_cleanup_done_without_reaching_the_handler() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID); 12],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    let full = json!({
        "pid": 4242,
        "exitCode": 0,
        "signal": 0,
        "stragglersQuiet": true,
        "shutdown": false,
        "residue": false,
        "switchRequestRaw": null,
    });
    let mut extra = full.clone();
    extra["zzmarkerzz"] = json!("zzmarkerzz");
    let mut missing = full.clone();
    missing.as_object_mut().expect("object").remove("residue");
    let mut wrong_type = full.clone();
    wrong_type["pid"] = json!("zzmarkerzz");
    let mut wrong_raw = full.clone();
    wrong_raw["switchRequestRaw"] = json!(7);
    for (index, payload) in [extra, missing, wrong_type, wrong_raw, json!("zzmarkerzz")]
        .into_iter()
        .enumerate()
    {
        let request_id = format!("{:032x}", index + 1);
        send(
            fd,
            &request_with("session-child-exited", &request_id, payload),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{index}");
        assert!(!error_of(&response).contains("zzmarkerzz"), "{index}");
        assert!(fixture.server.registered(), "{index}");
    }
    send(
        fd,
        &request_with(
            "session-cleanup-done",
            "a123456789abcdef0123456789abcdef",
            json!({"zzmarkerzz": 1}),
        ),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(!error_of(&response).contains("zzmarkerzz"));
    assert_eq!(fixture.host.exited_calls, 0);
    assert_eq!(fixture.host.cleanup_calls, 0);
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(fd);
}

#[test]
fn poll_timeout_is_bounded_by_the_host_deadline() {
    let now = Instant::now();
    let cap = Duration::from_millis(50);
    let mut host = RecordingHost {
        disconnects: 0,
        next_calls: 0,
        started_calls: 0,
        ready_calls: 0,
        exited_calls: 0,
        cleanup_calls: 0,
        deadline: None,
        expirations: 0,
    };
    assert_eq!(RunnerServer::poll_timeout(&host, now, cap), cap);
    host.deadline = Some(now + Duration::from_millis(10));
    assert_eq!(
        RunnerServer::poll_timeout(&host, now, cap),
        Duration::from_millis(10)
    );
    host.deadline = Some(now + Duration::from_secs(90));
    assert_eq!(RunnerServer::poll_timeout(&host, now, cap), cap);
    host.deadline = Some(now);
    assert_eq!(
        RunnerServer::poll_timeout(&host, now, cap),
        Duration::from_millis(1)
    );
}

#[test]
fn service_expires_the_host_deadline_and_drops_the_registered_runner() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    let deadline = Instant::now() + Duration::from_secs(90);
    fixture.host.deadline = Some(deadline);
    fixture.pump_at(deadline - Duration::from_secs(1));
    assert!(fixture.server.registered());
    assert_eq!(fixture.host.expirations, 0);
    fixture.pump_at(deadline);
    assert_eq!(fixture.host.expirations, 1);
    assert_eq!(fixture.host.disconnects, 1);
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
}

#[cfg(target_os = "linux")]
#[test]
fn ready_backstop_expiry_drops_the_runner_over_the_socket() {
    let (mut supervisor, root) = crate::supervisor::tests::temp_supervisor("wire-backstop");
    crate::supervisor::tests::seed_profile_route(&mut supervisor);
    let cgroup = crate::supervisor::tests::session_cgroup(&supervisor).expect("the session cgroup");
    let facts = happy_proc(MAIN_PID).cgroup(5151, &format!("0::{cgroup}/child"));
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID); 12],
        facts,
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    assert_eq!(receive(fd)["status"], "ok");
    send(
        fd,
        &request("session-next", "1123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    let next = receive(fd);
    assert_eq!(next["status"], "ok");
    let nonce = next["result"]["sessionNonce"]
        .as_str()
        .expect("nonce")
        .to_string();
    let source = next["result"]["route"]["profileId"]
        .as_str()
        .expect("profile")
        .to_string();
    send(
        fd,
        &request_with(
            "session-child-started",
            "2123456789abcdef0123456789abcdef",
            json!({"pid": 5151, "nonce": nonce, "source": source}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    assert_eq!(receive(fd)["status"], "ok");

    send(
        fd,
        &request("session-next", "3123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    let refused = receive(fd);
    assert_eq!(refused["status"], "refused");
    assert_eq!(error_of(&refused), "a child is still running");

    let deadline = supervisor.next_deadline().expect("the armed backstop");
    fixture.pump_at_with(deadline - Duration::from_secs(1), &mut supervisor);
    assert!(fixture.server.registered());
    fixture.pump_at_with(deadline, &mut supervisor);
    assert!(!fixture.server.registered());
    expect_closed(fd);
    sys::close(fd);
    assert!(supervisor.next_deadline().is_none());

    let again = fixture.connect();
    send(
        again,
        &request("session-register", "4123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    assert_eq!(receive(again)["status"], "ok");
    send(
        again,
        &request_with(
            "session-child-ready",
            "5123456789abcdef0123456789abcdef",
            json!({"pid": 5151, "nonce": nonce}),
        ),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    let late = receive(again);
    assert_eq!(late["status"], "refused");
    send(
        again,
        &request("session-next", "6123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until_with(Instant::now() + Duration::from_secs(1), &mut supervisor);
    let served = receive(again);
    assert_eq!(served["status"], "ok");
    sys::close(again);
    drop(supervisor);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn strict_payload_refuses_session_next_without_reaching_the_handler() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
        ],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    for (index, payload) in [
        json!({"zzmarkerzz": 1}),
        json!({"deep": {"inner": "zzmarkerzz"}}),
        json!("zzmarkerzz"),
        json!(7),
    ]
    .into_iter()
    .enumerate()
    {
        let request_id = format!("{:032x}", index + 1);
        send(fd, &request_with("session-next", &request_id, payload));
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{index}");
        assert!(!error_of(&response).contains("zzmarkerzz"), "{index}");
        assert!(fixture.server.registered(), "{index}");
    }
    assert_eq!(fixture.host.next_calls, 0);
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(fd);
}
#[test]
fn strict_payload_refuses_child_started_without_reaching_the_handler() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
        ],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    let nonce = "0123456789abcdef0123456789abcdef";
    for (index, payload) in [
        json!({"pid": 4242, "nonce": nonce, "source": "chooser", "zzmarkerzz": "zzmarkerzz"}),
        json!({"pid": 4242, "nonce": nonce}),
        json!({"pid": "zzmarkerzz", "nonce": nonce, "source": "chooser"}),
        json!({"pid": {"nested": "zzmarkerzz"}, "nonce": nonce, "source": "chooser"}),
    ]
    .into_iter()
    .enumerate()
    {
        let request_id = format!("{:032x}", index + 1);
        send(
            fd,
            &request_with("session-child-started", &request_id, payload),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{index}");
        assert!(!error_of(&response).contains("zzmarkerzz"), "{index}");
        assert!(fixture.server.registered(), "{index}");
    }
    assert_eq!(fixture.host.started_calls, 0);
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(fd);
}
#[test]
fn strict_payload_refuses_child_ready_without_reaching_the_handler() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
            Ok(MAIN_PID),
        ],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    let nonce = "0123456789abcdef0123456789abcdef";
    for (index, payload) in [
        json!({"pid": 4242, "nonce": nonce, "zzmarkerzz": "zzmarkerzz"}),
        json!({"pid": 4242}),
        json!({"pid": "zzmarkerzz", "nonce": nonce}),
        json!({"pid": {"nested": "zzmarkerzz"}, "nonce": nonce}),
    ]
    .into_iter()
    .enumerate()
    {
        let request_id = format!("{:032x}", index + 1);
        send(
            fd,
            &request_with("session-child-ready", &request_id, payload),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{index}");
        assert!(!error_of(&response).contains("zzmarkerzz"), "{index}");
        assert!(fixture.server.registered(), "{index}");
    }
    assert_eq!(fixture.host.ready_calls, 0);
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(fd);
}
#[test]
fn child_started_accepts_negative_and_zero_pid_shape() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    let nonce = "0123456789abcdef0123456789abcdef";
    for (index, pid) in [-1, 0].into_iter().enumerate() {
        let request_id = format!("{:032x}", index + 1);
        send(
            fd,
            &request_with(
                "session-child-started",
                &request_id,
                json!({"pid": pid, "nonce": nonce, "source": "chooser"}),
            ),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{pid}");
    }
    assert_eq!(fixture.host.started_calls, 2);
    sys::close(fd);
}
#[test]
fn child_ready_accepts_negative_and_zero_pid_shape() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(fd)["status"], "ok");
    let nonce = "0123456789abcdef0123456789abcdef";
    for (index, pid) in [-1, 0].into_iter().enumerate() {
        let request_id = format!("{:032x}", index + 1);
        send(
            fd,
            &request_with(
                "session-child-ready",
                &request_id,
                json!({"pid": pid, "nonce": nonce}),
            ),
        );
        fixture.pump_until(Instant::now() + Duration::from_secs(2));
        let response = receive(fd);
        assert_eq!(response["status"], "refused", "{pid}");
    }
    assert_eq!(fixture.host.ready_calls, 2);
    sys::close(fd);
}
#[test]
fn disconnect_cleanup_runs_on_eof_once_and_a_new_runner_can_register() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID), Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let first = fixture.connect();
    send(
        first,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(first)["status"], "ok");
    sys::close(first);
    fixture.pump_until(Instant::now() + Duration::from_secs(1));
    assert_eq!(fixture.host.disconnects, 1);
    fixture.pump();
    fixture.pump();
    assert_eq!(fixture.host.disconnects, 1);
    assert!(!fixture.server.registered());

    let second = fixture.connect();
    send(
        second,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    assert_eq!(receive(second)["status"], "ok");
    assert!(fixture.server.registered());
    sys::close(second);
}

#[test]
fn unauthenticated_connection_times_out_without_registration() {
    let mut fixture = SocketFixture::with_timeout(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
        Duration::from_millis(100),
    );
    let fd = fixture.connect();
    fixture.pump_until(Instant::now() + Duration::from_secs(1));
    expect_closed(fd);
    assert!(!fixture.server.registered());
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(fd);
}

#[test]
fn unknown_pending_action_is_refused_without_echoing_it() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("drop-tables", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_until(Instant::now() + Duration::from_secs(2));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(!error_of(&response).contains("drop-tables"));
    assert!(!fixture.server.registered());
    sys::close(fd);
}

#[test]
fn flood_accepts_are_capped_and_lookups_are_cooled_down() {
    let mut creds: Vec<PeerCred> = (0..50)
        .map(|index| cred(SESSION_UID, 5000 + index))
        .collect();
    creds.push(cred(SESSION_UID, MAIN_PID));
    let mut fixture = SocketFixture::new(
        creds,
        vec![Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let base = Instant::now();
    let flood: Vec<i32> = (0..50).map(|_| fixture.connect()).collect();
    for fd in &flood {
        try_send(
            *fd,
            &request("session-register", "0123456789abcdef0123456789abcdef"),
        );
    }
    fixture.pump_at(base);
    assert_eq!(
        fixture.server.pending(),
        4,
        "the accept cap is four per pass"
    );

    for _ in 0..20 {
        fixture.pump_at(base);
        assert!(
            fixture.server.pending() <= 4,
            "a pass must not accept more than the cap"
        );
        if fixture.server.pending() == 0 {
            break;
        }
    }
    assert_eq!(fixture.server.pending(), 0);
    assert_eq!(
        fixture.main_calls(),
        1,
        "the flood must share one lookup across the cooldown window"
    );
    let first = receive(flood[0]);
    assert_eq!(first["status"], "refused");
    let second = receive(flood[1]);
    assert_eq!(second["status"], "refused");
    assert!(error_of(&second).contains("try again"), "{second:?}");

    let retry = fixture.connect();
    send(
        retry,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.pump_at(base + Duration::from_millis(150));
    fixture.pump_at(base + Duration::from_millis(150));
    assert_eq!(receive(retry)["status"], "ok");
    assert_eq!(
        fixture.main_calls(),
        2,
        "the clock advance lets the next attempt through"
    );
    assert!(fixture.server.registered());
    for fd in flood {
        sys::close(fd);
    }
    sys::close(retry);
}

#[test]
fn registered_runner_recheck_bypasses_an_active_cooldown() {
    let base = Instant::now();
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, 6000)],
        vec![Ok(MAIN_PID), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let first = fixture.connect();
    send(
        first,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_at(base);
    fixture.pump_at(base);
    assert_eq!(receive(first)["status"], "ok");
    assert_eq!(fixture.main_calls(), 1);

    fixture
        .server
        .set_cooldown_for_test(base + Duration::from_secs(1));

    send(
        first,
        &request("session-next", "2123456789abcdef0123456789abcdef"),
    );
    fixture.pump_at(base);
    let response = receive(first);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("not available"));
    assert_eq!(
        fixture.main_calls(),
        2,
        "the registered runner's re-check bypasses the cooldown"
    );
    assert!(fixture.server.registered());
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(first);
}

#[test]
fn malformed_and_oversized_frames_are_refused_without_echoing_input() {
    let mut malformed = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = malformed.connect();
    malformed.pump_until(Instant::now() + Duration::from_secs(1));
    let body = b"{\"secret\":\"do-not-echo\"";
    let frame = rpc::encode_frame(body);
    rpc::write_all_deadline(fd, &frame, Instant::now() + Duration::from_secs(1))
        .expect("send malformed");
    malformed.pump_until(Instant::now() + Duration::from_secs(1));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(!error_of(&response).contains("do-not-echo"));
    sys::close(fd);

    let mut oversized = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let fd = oversized.connect();
    oversized.pump_until(Instant::now() + Duration::from_secs(1));
    let length = (MAX_RUNNER_REQUEST_BYTES + 1) as u32;
    rpc::write_all_deadline(
        fd,
        &length.to_be_bytes(),
        Instant::now() + Duration::from_secs(1),
    )
    .expect("send oversized header");
    oversized.pump_until(Instant::now() + Duration::from_secs(1));
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("exceeds"));
    sys::close(fd);
}
