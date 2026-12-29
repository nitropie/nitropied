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
        let (main_pid, main_calls) = FakeMainPid::counted(main);
        Self::with_source(
            creds,
            Box::new(main_pid),
            main_calls,
            facts,
            read_timeout,
            pidfd,
            root,
        )
    }

    fn with_source(
        creds: Vec<PeerCred>,
        main_pid: Box<dyn MainPidSource>,
        main_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        facts: FakeProc,
        read_timeout: Duration,
        pidfd: Box<dyn PidfdSource>,
        root: PathBuf,
    ) -> Self {
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("runner root");
        let server = RunnerServer::bind_with(
            &root,
            (sys::geteuid(), sys::getegid()),
            UNIT,
            &trust(),
            main_pid,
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
        let fd = sys::connect_unix(self.server.path()).expect("connect");
        sys::set_nonblocking(fd, true).expect("non-blocking runner client");
        fd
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

    fn service_once(&mut self, now: Instant) {
        let mut fds = Vec::new();
        let slots = self.server.append_poll(&mut fds);
        let _ = sys::poll(&mut fds, 0);
        self.server.service(&fds, &slots, now, &mut self.host);
    }

    fn service_until_settled(&mut self, now: Instant) {
        let wall_deadline = Instant::now() + Duration::from_secs(6);
        while self.server.lookup_pending() {
            assert!(
                Instant::now() < wall_deadline,
                "the lookup worker did not complete"
            );
            self.pump_at(now);
        }
    }

    fn settle_lookup(&mut self, now: Instant) {
        let wall_deadline = Instant::now() + Duration::from_secs(6);
        while self.server.lookup_pending() {
            assert!(
                Instant::now() < wall_deadline,
                "the lookup worker did not complete"
            );
            let mut fds = Vec::new();
            let slots = self.server.append_poll(&mut fds);
            let mut completion = [libc::pollfd {
                fd: self.server.worker.completion_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            let _ = sys::poll(&mut completion, 500);
            for entry in fds.iter_mut() {
                entry.revents = 0;
            }
            fds[slots.completion].revents = completion[0].revents;
            self.server.service(&fds, &slots, now, &mut self.host);
        }
    }

    fn pump_at_settled(&mut self, now: Instant) {
        self.pump_at(now);
        if self.server.lookup_pending() {
            self.settle_lookup(now);
            self.pump_at(now);
        }
    }

    fn service_until_worker_idle(&mut self, now: Instant) {
        let wall_deadline = Instant::now() + Duration::from_secs(6);
        while !self.server.worker_idle() {
            assert!(
                Instant::now() < wall_deadline,
                "the lookup worker did not finish"
            );
            self.pump_at(now);
        }
    }

    fn wait_main_calls(&self, expected: usize) {
        let wall_deadline = Instant::now() + Duration::from_secs(2);
        while self.main_calls() != expected {
            assert!(
                Instant::now() < wall_deadline,
                "the lookup worker did not start the expected call"
            );
            std::thread::sleep(Duration::from_millis(1));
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

fn expect_reply_ready(fd: i32, timeout_ms: i32) {
    let mut fds = [libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    let _ = sys::poll(&mut fds, timeout_ms);
    assert!(
        fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0,
        "expected a reply within {timeout_ms} ms"
    );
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
    assert_eq!(RunnerServer::host_timeout(&host, now, cap), cap);
    host.deadline = Some(now + Duration::from_millis(10));
    assert_eq!(
        RunnerServer::host_timeout(&host, now, cap),
        Duration::from_millis(10)
    );
    host.deadline = Some(now + Duration::from_secs(90));
    assert_eq!(RunnerServer::host_timeout(&host, now, cap), cap);
    host.deadline = Some(now);
    assert_eq!(
        RunnerServer::host_timeout(&host, now, cap),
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
        fixture.pump_at_settled(base);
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
    fixture.pump_at_settled(base + Duration::from_millis(150));
    fixture.pump_at_settled(base + Duration::from_millis(150));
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
    fixture.pump_at_settled(base);
    assert_eq!(receive(first)["status"], "ok");
    assert_eq!(fixture.main_calls(), 1);

    fixture
        .server
        .set_cooldown_for_test(base + Duration::from_secs(1));

    send(
        first,
        &request("session-next", "2123456789abcdef0123456789abcdef"),
    );
    fixture.pump_at_settled(base);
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

struct SlowMainPid {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    delay: Duration,
}

impl MainPidSource for SlowMainPid {
    fn main_pid(&self, _unit: &str) -> Result<i32, Refusal> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(self.delay);
        Ok(MAIN_PID)
    }
}

struct GatedMainPid {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    gate: std::sync::Mutex<std::sync::mpsc::Receiver<Result<i32, Refusal>>>,
}

impl MainPidSource for GatedMainPid {
    fn main_pid(&self, _unit: &str) -> Result<i32, Refusal> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.gate
            .lock()
            .expect("gated main pid")
            .recv()
            .unwrap_or_else(|_| Err(Refusal("no scripted MainPID".to_string())))
    }
}

fn gated_fixture(
    creds: Vec<PeerCred>,
    read_timeout: Duration,
) -> (SocketFixture, std::sync::mpsc::Sender<Result<i32, Refusal>>) {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (sender, receiver) = std::sync::mpsc::channel();
    let fixture = SocketFixture::with_source(
        creds,
        Box::new(GatedMainPid {
            calls: calls.clone(),
            gate: std::sync::Mutex::new(receiver),
        }),
        calls,
        happy_proc(MAIN_PID),
        read_timeout,
        Box::new(SystemPidfd),
        SocketFixture::root(),
    );
    (fixture, sender)
}

#[test]
fn session_register_does_not_wait_for_the_main_pid_lookup() {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut fixture = SocketFixture::with_source(
        vec![cred(SESSION_UID, MAIN_PID)],
        Box::new(SlowMainPid {
            calls: calls.clone(),
            delay: Duration::from_secs(2),
        }),
        calls,
        happy_proc(MAIN_PID),
        Duration::from_secs(30),
        Box::new(SystemPidfd),
        SocketFixture::root(),
    );
    let fd = fixture.connect();
    let now = Instant::now();
    fixture.pump_at(now);
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    let started = Instant::now();
    fixture.service_once(now);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(200),
        "the register frame waited for the lookup: {elapsed:?}"
    );
    assert!(fixture.server.lookup_pending());
    assert!(!fixture.server.registered());
    fixture.wait_main_calls(1);

    fixture.service_until_settled(now);
    let response = receive(fd);
    assert_eq!(response["status"], "ok");
    assert_eq!(response["result"]["registered"], true);
    assert_eq!(response["result"]["sessionUnit"], UNIT);
    assert!(fixture.server.registered());
    assert_eq!(fixture.main_calls(), 1);
    sys::close(fd);
}

#[test]
fn registered_message_does_not_wait_for_the_main_pid_lookup() {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut fixture = SocketFixture::with_source(
        vec![cred(SESSION_UID, MAIN_PID)],
        Box::new(SlowMainPid {
            calls: calls.clone(),
            delay: Duration::from_secs(2),
        }),
        calls,
        happy_proc(MAIN_PID),
        Duration::from_secs(30),
        Box::new(SystemPidfd),
        SocketFixture::root(),
    );
    let fd = fixture.connect();
    let now = Instant::now();
    fixture.pump_at(now);
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.pump_at(now);
    fixture.service_until_settled(now);
    assert_eq!(receive(fd)["status"], "ok");
    assert!(fixture.server.registered());
    assert_eq!(fixture.main_calls(), 1);

    send(
        fd,
        &request("session-next", "1123456789abcdef0123456789abcdef"),
    );
    let started = Instant::now();
    fixture.service_once(now);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(200),
        "the handler frame waited for the lookup: {elapsed:?}"
    );
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(2);
    assert_eq!(fixture.host.next_calls, 0);

    fixture.service_until_settled(now);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(
        error_of(&response).contains("not available"),
        "{response:?}"
    );
    assert_eq!(fixture.host.next_calls, 1);
    assert!(fixture.server.registered());
    assert_eq!(fixture.host.disconnects, 0);
    sys::close(fd);
}

#[test]
fn lookup_timeout_refuses_the_register_and_sets_the_cooldown() {
    let (mut fixture, gate) = gated_fixture(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, MAIN_PID)],
        Duration::from_secs(30),
    );
    let fd = fixture.connect();
    let now = Instant::now();
    fixture.pump_at(now);
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(now);
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(1);

    fixture.service_once(now + MAIN_PID_TIMEOUT - Duration::from_millis(1));
    assert!(fixture.server.lookup_pending());
    assert!(!fixture.server.registered());

    fixture.service_once(now + MAIN_PID_TIMEOUT);
    expect_reply_ready(fd, 500);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert_eq!(error_of(&response), "runner authentication failed");
    expect_closed(fd);
    assert!(!fixture.server.registered());
    assert!(!fixture.server.lookup_pending());

    let inside_cooldown = now + MAIN_PID_TIMEOUT + Duration::from_millis(10);
    let again = fixture.connect();
    fixture.service_once(inside_cooldown);
    send(
        again,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(inside_cooldown);
    expect_reply_ready(again, 500);
    let second = receive(again);
    assert_eq!(second["status"], "refused");
    assert!(error_of(&second).contains("try again"), "{second:?}");
    expect_closed(again);
    assert_eq!(fixture.main_calls(), 1);

    gate.send(Ok(MAIN_PID)).expect("release the late lookup");
    fixture.service_until_worker_idle(now + MAIN_PID_TIMEOUT);
    assert!(!fixture.server.registered());
    assert_eq!(fixture.main_calls(), 1);
    sys::close(fd);
    sys::close(again);
}

#[test]
fn lookup_timeout_closes_the_registered_runner_and_late_completion_changes_nothing() {
    let (mut fixture, gate) =
        gated_fixture(vec![cred(SESSION_UID, MAIN_PID)], Duration::from_secs(30));
    let fd = fixture.connect();
    let now = Instant::now();
    fixture.pump_at(now);
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(now);
    gate.send(Ok(MAIN_PID))
        .expect("release the register lookup");
    fixture.pump_at(now);
    fixture.service_until_settled(now);
    assert_eq!(receive(fd)["status"], "ok");
    assert!(fixture.server.registered());

    let base = now + Duration::from_millis(200);
    send(
        fd,
        &request("session-next", "1123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(base);
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(2);
    assert_eq!(fixture.host.disconnects, 0);

    fixture.service_once(base + MAIN_PID_TIMEOUT);
    expect_reply_ready(fd, 500);
    let refused = receive(fd);
    assert_eq!(refused["status"], "refused");
    assert_eq!(error_of(&refused), "runner authentication failed");
    assert!(!fixture.server.registered());
    assert_eq!(fixture.host.disconnects, 1);
    expect_closed(fd);

    gate.send(Ok(MAIN_PID)).expect("release the late lookup");
    fixture.service_until_worker_idle(base + MAIN_PID_TIMEOUT);
    assert!(!fixture.server.registered());
    assert_eq!(fixture.host.disconnects, 1);
    assert_eq!(fixture.host.next_calls, 0);
    assert_eq!(fixture.main_calls(), 2);
    sys::close(fd);
}

#[test]
fn late_completion_for_a_closed_connection_is_discarded() {
    let mut reused = false;
    for attempt in 0..10 {
        if late_completion_for_a_closed_connection_attempt(attempt) {
            reused = true;
            break;
        }
    }
    assert!(reused, "no attempt reused the closed fd number");
}

fn late_completion_for_a_closed_connection_attempt(_attempt: usize) -> bool {
    let (mut fixture, gate) = gated_fixture(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, MAIN_PID)],
        Duration::from_millis(100),
    );
    let now = Instant::now();
    let old = fixture.connect();
    fixture.pump_at(now);
    send(
        old,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(now);
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(1);
    let old_server_fd = fixture.server.pending_fds();
    assert_eq!(old_server_fd.len(), 1);

    sys::close(old);
    let expired = now + Duration::from_millis(150);
    fixture.service_once(expired);
    assert_eq!(fixture.server.pending(), 0);
    assert!(fixture.server.lookup_pending());

    let new = fixture.connect();
    fixture.service_once(expired);
    let new_server_fd = fixture.server.pending_fds();
    if new_server_fd != old_server_fd {
        return false;
    }
    assert_eq!(fixture.main_calls(), 1);
    assert_eq!(fixture.host.disconnects, 0);

    gate.send(Ok(MAIN_PID)).expect("release the old lookup");
    fixture.service_until_worker_idle(expired);
    assert!(!fixture.server.registered());
    assert_eq!(fixture.server.pending(), 1);
    assert_eq!(fixture.host.disconnects, 0);
    let mut poll = [libc::pollfd {
        fd: new,
        events: libc::POLLIN,
        revents: 0,
    }];
    let _ = sys::poll(&mut poll, 50);
    assert_eq!(
        poll[0].revents, 0,
        "the new connection must not be answered"
    );
    assert_eq!(fixture.main_calls(), 1);

    send(
        new,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(expired);
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(2);
    gate.send(Ok(MAIN_PID)).expect("release the new lookup");
    fixture.service_until_settled(expired);
    let response = receive(new);
    assert_eq!(response["status"], "ok");
    assert_eq!(response["result"]["registered"], true);
    assert!(fixture.server.registered());
    sys::close(new);
    true
}

#[test]
fn busy_worker_refuses_a_new_attempt_at_once() {
    let (mut fixture, gate) = gated_fixture(
        vec![
            cred(SESSION_UID, MAIN_PID),
            cred(SESSION_UID, MAIN_PID),
            cred(SESSION_UID, MAIN_PID),
        ],
        Duration::from_secs(30),
    );
    let now = Instant::now();
    let first = fixture.connect();
    fixture.pump_at(now);
    send(
        first,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(now);
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(1);
    fixture.service_once(now + MAIN_PID_TIMEOUT);
    assert_eq!(receive(first)["status"], "refused");
    expect_closed(first);
    assert!(!fixture.server.lookup_pending());
    assert_eq!(fixture.main_calls(), 1);

    let retry = now + MAIN_PID_TIMEOUT + Duration::from_millis(150);
    let second = fixture.connect();
    fixture.service_once(retry);
    send(
        second,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    let started = Instant::now();
    fixture.service_once(retry);
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "the busy worker must fail closed at once"
    );
    let mut poll = [libc::pollfd {
        fd: second,
        events: libc::POLLIN,
        revents: 0,
    }];
    let _ = sys::poll(&mut poll, 100);
    assert!(
        poll[0].revents & libc::POLLIN != 0,
        "the refused attempt must be answered at once"
    );
    let response = receive(second);
    assert_eq!(response["status"], "refused");
    assert_eq!(error_of(&response), "runner authentication failed");
    expect_closed(second);
    assert_eq!(
        fixture.main_calls(),
        1,
        "the busy worker must not receive a second lookup"
    );
    assert!(!fixture.server.registered());

    gate.send(Ok(MAIN_PID)).expect("release the expired lookup");
    fixture.service_until_worker_idle(retry);
    let later = retry + Duration::from_millis(150);
    let third = fixture.connect();
    fixture.service_once(later);
    send(
        third,
        &request("session-register", "2123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(later);
    assert!(fixture.server.lookup_pending());
    fixture.wait_main_calls(2);
    gate.send(Ok(MAIN_PID)).expect("release the new lookup");
    fixture.service_until_settled(later);
    let response = receive(third);
    assert_eq!(response["status"], "ok");
    assert_eq!(response["result"]["registered"], true);
    assert!(fixture.server.registered());
    sys::close(second);
    sys::close(third);
}

struct PanicOnceMainPid {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl MainPidSource for PanicOnceMainPid {
    fn main_pid(&self, _unit: &str) -> Result<i32, Refusal> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if call == 0 {
            panic!("scripted MainPID panic");
        }
        Ok(MAIN_PID)
    }
}

fn completion_ready(fixture: &mut SocketFixture) -> bool {
    let mut fds = Vec::new();
    let slots = fixture.server.append_poll(&mut fds);
    let _ = sys::poll(&mut fds, 0);
    if slots.completion < fds.len() {
        fds[slots.completion].revents != 0
    } else {
        false
    }
}

#[test]
fn second_ready_frame_waits_for_the_pending_lookup() {
    let (mut fixture, gate) = gated_fixture(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, 6666)],
        Duration::from_secs(30),
    );
    let now = Instant::now();
    let first = fixture.connect();
    let second = fixture.connect();
    fixture.pump_at(now);
    assert_eq!(fixture.server.pending(), 2);
    send(
        first,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    send(
        second,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(now);
    fixture.wait_main_calls(1);
    assert!(fixture.server.lookup_pending());
    assert_eq!(
        fixture.server.pending(),
        2,
        "the second ready frame must stay unread while the lookup is in flight"
    );
    for fd in [first, second] {
        let mut poll = [libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }];
        let _ = sys::poll(&mut poll, 0);
        assert_eq!(poll[0].revents, 0, "no frame may be answered yet");
    }

    gate.send(Ok(MAIN_PID)).expect("release the first lookup");
    fixture.pump_at_settled(now);
    let registered = receive(first);
    assert_eq!(registered["status"], "ok");
    assert_eq!(registered["result"]["registered"], true);
    assert!(fixture.server.registered());

    fixture.pump_at_settled(now);
    expect_reply_ready(second, 500);
    let repeated = receive(second);
    assert_eq!(repeated["status"], "refused");
    assert_eq!(error_of(&repeated), "a runner is already registered");
    expect_closed(second);
    assert!(fixture.server.registered());
    assert_eq!(fixture.main_calls(), 1);
    sys::close(first);
    sys::close(second);
}

#[test]
fn main_pid_panic_fails_closed_without_spinning() {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut fixture = SocketFixture::with_source(
        vec![cred(SESSION_UID, MAIN_PID), cred(SESSION_UID, MAIN_PID)],
        Box::new(PanicOnceMainPid {
            calls: calls.clone(),
        }),
        calls,
        happy_proc(MAIN_PID),
        Duration::from_secs(30),
        Box::new(SystemPidfd),
        SocketFixture::root(),
    );
    let fd = fixture.connect();
    let now = Instant::now();
    fixture.pump_at(now);
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(now);
    fixture.wait_main_calls(1);
    fixture.pump_at_settled(now);
    expect_reply_ready(fd, 500);
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert_eq!(error_of(&response), "runner authentication failed");
    expect_closed(fd);
    assert!(!fixture.server.registered());

    assert!(
        !completion_ready(&mut fixture),
        "the completion fd must not stay ready after the lookup failed"
    );

    let later = now + Duration::from_millis(150);
    let retry = fixture.connect();
    fixture.service_once(later);
    send(
        retry,
        &request("session-register", "1123456789abcdef0123456789abcdef"),
    );
    fixture.service_once(later);
    fixture.wait_main_calls(2);
    fixture.pump_at_settled(later);
    expect_reply_ready(retry, 500);
    let ok = receive(retry);
    assert_eq!(ok["status"], "ok");
    assert_eq!(ok["result"]["registered"], true);
    assert!(fixture.server.registered());
    assert!(!completion_ready(&mut fixture));
    sys::close(fd);
    sys::close(retry);
}

fn pump_until_ready(
    fixture: &mut SocketFixture,
    what: &str,
    mut ready: impl FnMut(&SocketFixture) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        fixture.pump();
        if ready(fixture) {
            return;
        }
    }
    panic!("timed out waiting for {what}");
}

#[test]
fn runner_pipelined_and_fragmented_frames_are_served_in_order() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID); 8],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    pump_until_ready(&mut fixture, "the registered runner", |fixture| {
        fixture.server.registered()
    });
    assert_eq!(receive(fd)["status"], "ok");
    assert!(fixture.server.registered());

    let first = rpc::encode_frame(
        &serde_json::to_vec(&request("session-next", "1123456789abcdef0123456789abcdef"))
            .expect("first body"),
    );
    let second = rpc::encode_frame(
        &serde_json::to_vec(&request("session-next", "2123456789abcdef0123456789abcdef"))
            .expect("second body"),
    );
    let mut pipelined = first;
    pipelined.extend_from_slice(&second);
    rpc::write_all_deadline(fd, &pipelined, Instant::now() + Duration::from_secs(1))
        .expect("pipelined write");
    pump_until_ready(&mut fixture, "the first pipelined reply", |fixture| {
        fixture.host.next_calls == 1
    });
    let first_reply = receive(fd);
    assert_eq!(first_reply["status"], "refused");
    assert_eq!(first_reply["requestId"], "1123456789abcdef0123456789abcdef");
    pump_until_ready(&mut fixture, "the second pipelined reply", |fixture| {
        fixture.host.next_calls == 2
    });
    let second_reply = receive(fd);
    assert_eq!(second_reply["status"], "refused");
    assert_eq!(
        second_reply["requestId"],
        "2123456789abcdef0123456789abcdef"
    );
    assert_eq!(fixture.host.next_calls, 2);

    let third = rpc::encode_frame(
        &serde_json::to_vec(&request("session-next", "3123456789abcdef0123456789abcdef"))
            .expect("third body"),
    );
    let split = third.len() / 2;
    rpc::write_all_deadline(fd, &third[..split], Instant::now() + Duration::from_secs(1))
        .expect("fragment write");
    fixture.pump();
    fixture.pump();
    assert_eq!(fixture.host.next_calls, 2, "a fragment is not a frame");
    rpc::write_all_deadline(fd, &third[split..], Instant::now() + Duration::from_secs(1))
        .expect("rest write");
    pump_until_ready(&mut fixture, "the fragmented reply", |fixture| {
        fixture.host.next_calls == 3
    });
    let third_reply = receive(fd);
    assert_eq!(third_reply["status"], "refused");
    assert_eq!(third_reply["requestId"], "3123456789abcdef0123456789abcdef");
    assert_eq!(fixture.host.next_calls, 3);
    sys::close(fd);
}

#[test]
fn a_registered_oversized_header_is_refused_without_a_body() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID); 2],
        happy_proc(MAIN_PID),
    );
    let fd = fixture.connect();
    send(
        fd,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    pump_until_ready(&mut fixture, "the registered runner", |fixture| {
        fixture.server.registered()
    });
    assert_eq!(receive(fd)["status"], "ok");
    let header = ((MAX_RUNNER_REQUEST_BYTES + 1) as u32).to_be_bytes();
    rpc::write_all_deadline(fd, &header, Instant::now() + Duration::from_secs(1))
        .expect("oversized header");
    pump_until_ready(&mut fixture, "the refused oversized header", |fixture| {
        !fixture.server.registered()
    });
    let response = receive(fd);
    assert_eq!(response["status"], "refused");
    assert!(error_of(&response).contains("exceeds"));
    expect_closed(fd);
    assert!(!fixture.server.registered());
    sys::close(fd);
}

#[test]
fn a_slow_partial_pending_connection_does_not_starve_a_register() {
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, 7000), cred(SESSION_UID, MAIN_PID)],
        vec![Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let now = Instant::now();
    let slow = fixture.connect();
    let fast = fixture.connect();
    fixture.pump_at(now);
    assert_eq!(fixture.server.pending(), 2);
    let header = (MAX_RUNNER_REQUEST_BYTES as u32).to_be_bytes();
    let mut partial = header.to_vec();
    partial.extend_from_slice(&[b'{'; 4096]);
    rpc::write_all_deadline(slow, &partial, Instant::now() + Duration::from_secs(1))
        .expect("slow partial");
    send(
        fast,
        &request("session-register", "0123456789abcdef0123456789abcdef"),
    );
    pump_until_ready(&mut fixture, "the fast register", |fixture| {
        fixture.server.registered()
    });
    let response = receive(fast);
    assert_eq!(response["status"], "ok");
    assert!(fixture.server.registered(), "the register was not starved");
    assert_eq!(
        fixture.server.pending(),
        1,
        "the slow incomplete connection remains pending"
    );
    sys::close(slow);
    sys::close(fast);
}

fn register_at(fixture: &mut SocketFixture, id: char, now: Instant) -> serde_json::Value {
    let fd = fixture.connect();
    fixture.pump_at(now);
    send(
        fd,
        &request(
            "session-register",
            &format!("{id}123456789abcdef0123456789abcdef"),
        ),
    );
    fixture.pump_at_settled(now);
    let response = receive(fd);
    sys::close(fd);
    response
}

#[test]
fn retries_before_the_main_pid_exists_wait_without_refusals_and_a_bounded_lookup_rate() {
    let no_main = || Err(Refusal(NO_MAIN_PID.to_string()));
    let creds = vec![cred(SESSION_UID, MAIN_PID); 8];
    let mut fixture = SocketFixture::new(
        creds,
        vec![no_main(), Ok(0), no_main(), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    let base = Instant::now();
    let step = Duration::from_millis(50);
    let mut waiting = 0;
    let mut cooling = 0;
    let mut registered_at = None;
    for attempt in 0u32..8 {
        let id = char::from_digit(attempt, 16).expect("hex attempt id");
        let response = register_at(&mut fixture, id, base + step * attempt);
        if response["status"] == "ok" {
            registered_at = Some(attempt);
            break;
        }
        assert_eq!(response["status"], "refused");
        match error_of(&response) {
            "the session unit is starting; try again" => waiting += 1,
            "runner authentication is cooling down; try again" => cooling += 1,
            other => panic!("attempt {attempt}: unexpected refusal {other:?}"),
        }
        assert!(
            fixture.server.main_pid_wait_noticed,
            "the start-up wait is noticed once, not as a refusal"
        );
    }
    assert_eq!(
        registered_at,
        Some(6),
        "the retry after the last window reaches a fresh lookup"
    );
    assert_eq!(waiting, 3, "one waiting reply per lookup window");
    assert_eq!(cooling, 3, "the retries between lookups are cooled down");
    assert_eq!(
        fixture.main_calls(),
        4,
        "one lookup per cooldown window, not one per attempt"
    );
    assert_eq!(
        fixture.server.failed_attempts, 3,
        "only the cooled-down attempts count; a start-up wait is not a refusal"
    );
    assert!(fixture.server.registered());
    assert!(!fixture.server.main_pid_wait_noticed);
    assert!(fixture.server.cooldown_until.is_none());
}

#[test]
fn a_cooled_down_attempt_does_not_extend_the_window() {
    let base = Instant::now();
    let mut fixture = SocketFixture::new(
        vec![cred(SESSION_UID, MAIN_PID); 3],
        vec![Err(Refusal(NO_MAIN_PID.to_string())), Ok(MAIN_PID)],
        happy_proc(MAIN_PID),
    );
    register_at(&mut fixture, 'a', base);
    let until = fixture
        .server
        .cooldown_until
        .expect("the lookup cools down");
    assert_eq!(until, base + LOOKUP_COOLDOWN);
    let cooled = register_at(&mut fixture, 'b', base + LOOKUP_COOLDOWN / 2);
    assert!(error_of(&cooled).contains("cooling down"), "{cooled:?}");
    assert_eq!(fixture.server.cooldown_until, Some(until));
    assert_eq!(fixture.main_calls(), 1);
    assert_eq!(register_at(&mut fixture, 'c', until)["status"], "ok");
    assert_eq!(fixture.main_calls(), 2);
}

#[test]
fn genuine_authentication_failures_still_refuse_and_count() {
    let outside_proc = FakeProc::new()
        .cgroup(MAIN_PID, &outside(MAIN_PID))
        .ppid(MAIN_PID, 1)
        .cgroup(1, "0::/init.scope");
    let inside_parent = FakeProc::new()
        .cgroup(MAIN_PID, &inside(MAIN_PID))
        .ppid(MAIN_PID, 777)
        .cgroup(777, &inside(777));
    let scenarios: Vec<(&str, PeerCred, Result<i32, Refusal>, FakeProc)> = vec![
        (
            "pid is not the MainPID",
            cred(SESSION_UID, 6666),
            Ok(MAIN_PID),
            happy_proc(6666),
        ),
        (
            "peer outside the session cgroup",
            cred(SESSION_UID, MAIN_PID),
            Ok(MAIN_PID),
            outside_proc,
        ),
        (
            "parent inside the session cgroup",
            cred(SESSION_UID, MAIN_PID),
            Ok(MAIN_PID),
            inside_parent,
        ),
        (
            "unreadable /proc",
            cred(SESSION_UID, MAIN_PID),
            Ok(MAIN_PID),
            FakeProc::new(),
        ),
        (
            "MainPID lookup failure",
            cred(SESSION_UID, MAIN_PID),
            Err(Refusal("the bus is unavailable".to_string())),
            happy_proc(MAIN_PID),
        ),
    ];
    for (name, peer, main, facts) in scenarios {
        let mut fixture = SocketFixture::new(vec![peer], vec![main], facts);
        let response = register_at(&mut fixture, 'a', Instant::now());
        assert_eq!(response["status"], "refused", "{name}");
        assert_eq!(
            error_of(&response),
            "runner authentication failed",
            "{name}"
        );
        assert_eq!(fixture.server.failed_attempts, 1, "{name}");
        assert!(!fixture.server.main_pid_wait_noticed, "{name}");
        assert!(fixture.server.cooldown_until.is_some(), "{name}");
        assert!(!fixture.server.registered(), "{name}");
    }
}
