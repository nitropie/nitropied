//! The authenticated session-runner socket.
//!
//! The runner is trusted only when its kernel peer pid equals the systemd
//! MainPID of the configured session unit. The uid, cgroup and PPid checks are
//! defence in depth; they never replace the MainPID anchor.

use crate::error::Refusal;
use crate::proc_source::{MainPidSource, ProcFacts};
use crate::rpc::{self, PeerCred, SessionTrust};
use crate::sys;
use serde::Deserialize;
use serde_json::json;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RUNNER_SOCKET_FILE: &str = "nitropied-session.sock";
pub const RUNNER_REQUEST_SCHEMA: &str = "nitropie.runner-request";
pub const RUNNER_RESPONSE_SCHEMA: &str = "nitropie.runner-response";
pub const RUNNER_VERSION: u32 = 1;
pub const MAX_RUNNER_REQUEST_BYTES: usize = 64 * 1024;
pub const MAIN_PID_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_SESSION_UNIT: &str = "es-de.service";
const MAX_PENDING_RUNNERS: usize = 8;
const MAX_ACCEPTS_PER_PASS: usize = 4;
const LOOKUP_COOLDOWN: Duration = Duration::from_millis(100);

/// The kernel peer credentials of an accepted socket. Tests inject them so the
/// socket tests can exercise pids and uids that the test process does not own.
pub trait PeerCredSource {
    fn peer_cred(&self, fd: i32) -> Result<PeerCred, Refusal>;
}

pub struct SystemdMainPid;

impl MainPidSource for SystemdMainPid {
    fn main_pid(&self, unit: &str) -> Result<i32, Refusal> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| Refusal(format!("cannot start the MainPID runtime: {err}")))?;
        runtime.block_on(async {
            tokio::time::timeout(MAIN_PID_TIMEOUT, systemd_main_pid(unit))
                .await
                .map_err(|_| Refusal("the session unit MainPID lookup timed out".to_string()))?
        })
    }
}

async fn systemd_main_pid(unit: &str) -> Result<i32, Refusal> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|err| Refusal(format!("cannot connect to the system bus: {err}")))?;
    let manager = zbus::Proxy::new(
        &connection,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
    .map_err(|err| Refusal(format!("cannot reach the systemd manager: {err}")))?;
    let reply = manager
        .call_method("GetUnit", &(unit,))
        .await
        .map_err(|err| Refusal(format!("cannot resolve the session unit: {err}")))?;
    let (path,): (zbus::zvariant::OwnedObjectPath,) = reply
        .body()
        .deserialize()
        .map_err(|err| Refusal(format!("cannot read the session unit path: {err}")))?;
    let service = zbus::Proxy::new(
        &connection,
        "org.freedesktop.systemd1",
        path.as_str(),
        "org.freedesktop.systemd1.Service",
    )
    .await
    .map_err(|err| Refusal(format!("cannot reach the session unit: {err}")))?;
    let pid: u32 = service
        .get_property("MainPID")
        .await
        .map_err(|err| Refusal(format!("cannot read the session unit MainPID: {err}")))?;
    if pid == 0 {
        return Err(Refusal("the session unit has no MainPID".to_string()));
    }
    Ok(pid as i32)
}

pub struct SystemProcFacts;

impl ProcFacts for SystemProcFacts {
    fn cgroup_text(&self, pid: i32) -> Result<String, Refusal> {
        std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|err| Refusal(format!("cannot read the cgroup of pid {pid}: {err}")))
    }

    fn ppid(&self, pid: i32) -> Result<i32, Refusal> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .map_err(|err| Refusal(format!("cannot read the status of pid {pid}: {err}")))?;
        text.lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|rest| rest.trim().parse::<i32>().ok())
            .ok_or_else(|| Refusal(format!("cannot read the PPid of pid {pid}")))
    }
}

pub(crate) trait PidfdSource {
    fn open(&self, pid: i32) -> Option<i32>;
}

struct SystemPidfd;

impl PidfdSource for SystemPidfd {
    fn open(&self, pid: i32) -> Option<i32> {
        sys::pidfd_open(pid)
    }
}

pub struct SystemPeerCred;

impl PeerCredSource for SystemPeerCred {
    fn peer_cred(&self, fd: i32) -> Result<PeerCred, Refusal> {
        sys::peer_cred(fd)
            .map(|(uid, gid, pid)| PeerCred { uid, gid, pid })
            .map_err(|err| Refusal(format!("cannot read the runner peer credentials: {err}")))
    }
}

/// One authenticated runner connection. The pidfd is optional; when the kernel
/// provides it, an exited process is refused even if the pid was recycled.
struct RegisteredRunner {
    fd: i32,
    cred: PeerCred,
    pidfd: Option<i32>,
    buffer: Vec<u8>,
}

struct PendingRunner {
    fd: i32,
    buffer: Vec<u8>,
    deadline: Instant,
    cred: PeerCred,
}

/// The owner of the live channel. The supervisor implements this so every
/// disconnect path uses its one cleanup function.
pub(crate) trait RunnerHost {
    fn session_next(&mut self) -> Result<serde_json::Value, Refusal>;

    fn session_child_started(
        &mut self,
        pid: i32,
        nonce: &str,
        source: &str,
        facts: &dyn ProcFacts,
    ) -> Result<serde_json::Value, Refusal>;

    fn session_child_ready(&mut self, pid: i32, nonce: &str) -> Result<serde_json::Value, Refusal>;

    fn session_child_exited(&mut self, exit: ChildExit) -> Result<serde_json::Value, Refusal>;

    fn session_cleanup_done(&mut self) -> Result<serde_json::Value, Refusal>;

    fn next_deadline(&self) -> Option<Instant>;

    fn deadline_expired(&mut self, now: Instant);

    fn runner_disconnected(&mut self);
}

pub struct RunnerServer {
    listener: i32,
    path: PathBuf,
    unit: String,
    trust: SessionTrust,
    main_pid: Box<dyn MainPidSource>,
    facts: Box<dyn ProcFacts>,
    creds: Box<dyn PeerCredSource>,
    pidfd: Box<dyn PidfdSource>,
    pending: Vec<PendingRunner>,
    registered: Option<RegisteredRunner>,
    read_timeout: Duration,
    cooldown_until: Option<Instant>,
    failed_attempts: u64,
    lookup_in_flight: bool,
}

pub struct RunnerSlots {
    pub listener: Option<usize>,
    pub pending: Vec<(i32, usize)>,
    pub registered: Option<(i32, usize)>,
    pub pidfd: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunnerRequest {
    schema: String,
    version: u32,
    request_id: String,
    action: String,
    #[serde(default, deserialize_with = "deserialize_payload")]
    payload: Option<serde_json::Value>,
}

fn deserialize_payload<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyPayload {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildStartedPayload {
    pid: i32,
    nonce: String,
    source: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildReadyPayload {
    pid: i32,
    nonce: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChildExit {
    pub pid: i32,
    pub exit_code: i32,
    pub signal: i32,
    pub stragglers_quiet: bool,
    pub shutdown: bool,
    pub residue: bool,
    pub switch_request_raw: Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerResponse {
    schema: &'static str,
    version: u32,
    request_id: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
}

impl RunnerResponse {
    fn ok(request_id: &str, result: serde_json::Value) -> Self {
        Self {
            schema: RUNNER_RESPONSE_SCHEMA,
            version: RUNNER_VERSION,
            request_id: request_id.to_string(),
            status: "ok",
            error: None,
            result: Some(result),
        }
    }

    fn refused(request_id: &str, error: impl Into<String>) -> Self {
        Self {
            schema: RUNNER_RESPONSE_SCHEMA,
            version: RUNNER_VERSION,
            request_id: request_id.to_string(),
            status: "refused",
            error: Some(error.into()),
            result: None,
        }
    }
}

/// Authenticates one peer against the whole trust chain. Any failure is a
/// refusal, including an unreadable cgroup or PPid and a missing MainPID.
pub(crate) fn authenticate_runner(
    cred: &PeerCred,
    trust: &SessionTrust,
    unit: &str,
    main_pid: &dyn MainPidSource,
    facts: &dyn ProcFacts,
) -> Result<i32, Refusal> {
    if cred.uid != trust.session_uid {
        return Err(Refusal(
            "the runner peer uid is not the session user".to_string(),
        ));
    }
    let main = main_pid.main_pid(unit)?;
    if main == 0 {
        return Err(Refusal("the session unit has no MainPID".to_string()));
    }
    if cred.pid != main {
        return Err(Refusal(
            "the runner peer is not the session unit MainPID".to_string(),
        ));
    }
    let Some(session_cgroup) = trust.session_cgroup.as_deref() else {
        return Err(Refusal("the session cgroup is unavailable".to_string()));
    };
    let peer_text = facts.cgroup_text(cred.pid)?;
    if rpc::cgroup_text_is_inside(&peer_text, session_cgroup) != Some(true) {
        return Err(Refusal(
            "the runner peer is outside the session cgroup".to_string(),
        ));
    }
    let ppid = facts.ppid(cred.pid)?;
    let parent_text = facts.cgroup_text(ppid)?;
    if rpc::cgroup_text_is_inside(&parent_text, session_cgroup) != Some(false) {
        return Err(Refusal(
            "the runner peer parent is not outside the session cgroup".to_string(),
        ));
    }
    Ok(main)
}

pub fn validate_session_unit(unit: &str) -> Result<(), Refusal> {
    if !unit.ends_with(".service") {
        return Err(Refusal("the session unit must end in .service".to_string()));
    }
    if unit.is_empty()
        || !unit.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'.' | b'@' | b'-')
        })
    {
        return Err(Refusal(
            "the session unit is not a plain unit name".to_string(),
        ));
    }
    Ok(())
}

impl RunnerServer {
    pub(crate) fn bind(
        session_root: &Path,
        owner: (u32, u32),
        unit: &str,
        trust: &SessionTrust,
        main_pid: Box<dyn MainPidSource>,
        facts: Box<dyn ProcFacts>,
    ) -> Result<Self, Refusal> {
        Self::bind_with(
            session_root,
            owner,
            unit,
            trust,
            main_pid,
            facts,
            Box::new(SystemPeerCred),
            Box::new(SystemPidfd),
            rpc::SERVER_READ_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn bind_with(
        session_root: &Path,
        owner: (u32, u32),
        unit: &str,
        trust: &SessionTrust,
        main_pid: Box<dyn MainPidSource>,
        facts: Box<dyn ProcFacts>,
        creds: Box<dyn PeerCredSource>,
        pidfd: Box<dyn PidfdSource>,
        read_timeout: Duration,
    ) -> Result<Self, Refusal> {
        validate_session_unit(unit)?;
        let path = session_root.join(RUNNER_SOCKET_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.file_type().is_socket() {
                    return Err(Refusal(format!(
                        "the runner socket path exists but is not a socket: {}",
                        path.display()
                    )));
                }
                sys::unlink(&path).map_err(|err| {
                    Refusal(format!("cannot remove the stale runner socket: {err}"))
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(Refusal(format!(
                    "cannot inspect the runner socket path: {err}"
                )))
            }
        }
        let listener = sys::listen_unix(&path, 0o660, owner.0, owner.1)
            .map_err(|err| Refusal(format!("cannot bind the runner socket: {err}")))?;
        Ok(Self {
            listener,
            path,
            unit: unit.to_string(),
            trust: trust.clone(),
            main_pid,
            facts,
            creds,
            pidfd,
            pending: Vec::new(),
            registered: None,
            read_timeout,
            cooldown_until: None,
            failed_attempts: 0,
            lookup_in_flight: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn registered(&self) -> bool {
        self.registered.is_some()
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    fn set_cooldown_for_test(&mut self, until: Instant) {
        self.cooldown_until = Some(until);
    }

    pub fn append_poll(&self, fds: &mut Vec<libc::pollfd>) -> RunnerSlots {
        fds.push(libc::pollfd {
            fd: self.listener,
            events: libc::POLLIN,
            revents: 0,
        });
        let listener = Some(fds.len() - 1);
        let mut pending = Vec::with_capacity(self.pending.len());
        for connection in &self.pending {
            fds.push(libc::pollfd {
                fd: connection.fd,
                events: libc::POLLIN,
                revents: 0,
            });
            pending.push((connection.fd, fds.len() - 1));
        }
        let registered = self.registered.as_ref().map(|connection| {
            fds.push(libc::pollfd {
                fd: connection.fd,
                events: libc::POLLIN,
                revents: 0,
            });
            (connection.fd, fds.len() - 1)
        });
        let pidfd = self
            .registered
            .as_ref()
            .and_then(|connection| connection.pidfd)
            .map(|fd| {
                fds.push(libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                fds.len() - 1
            });
        RunnerSlots {
            listener,
            pending,
            registered,
            pidfd,
        }
    }

    pub(crate) fn service(
        &mut self,
        fds: &[libc::pollfd],
        slots: &RunnerSlots,
        now: Instant,
        host: &mut dyn RunnerHost,
    ) {
        if let Some(slot) = slots.pidfd {
            if fds[slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                self.close_registered(host);
                return;
            }
        }
        if let Some((fd, slot)) = slots.registered {
            if fds[slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                self.read_registered(fd, now, host);
            }
        }
        for (fd, slot) in &slots.pending {
            if fds[*slot].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                self.read_pending(*fd, now);
            }
        }
        if let Some(slot) = slots.listener {
            if fds[slot].revents & libc::POLLIN != 0 {
                self.accept_ready(now);
            }
        }
        self.expire(now);
        if let Some(deadline) = host.next_deadline() {
            if now >= deadline {
                host.deadline_expired(now);
                self.close_registered(host);
            }
        }
    }

    pub(crate) fn poll_timeout(host: &dyn RunnerHost, now: Instant, cap: Duration) -> Duration {
        match host.next_deadline() {
            Some(deadline) => deadline
                .saturating_duration_since(now)
                .min(cap)
                .max(Duration::from_millis(1)),
            None => cap,
        }
    }

    fn accept_ready(&mut self, now: Instant) {
        for _ in 0..MAX_ACCEPTS_PER_PASS {
            match sys::accept_unix(self.listener) {
                Ok(fd) => {
                    let cred = match self.creds.peer_cred(fd) {
                        Ok(cred) => cred,
                        Err(err) => {
                            log_refused("peer credentials", err, None);
                            sys::close(fd);
                            continue;
                        }
                    };
                    if cred.uid != self.trust.session_uid {
                        log_refused(
                            "accept uid",
                            Refusal("the runner peer uid is not the session user".to_string()),
                            Some(&cred),
                        );
                        sys::close(fd);
                        continue;
                    }
                    if self.pending.len() >= MAX_PENDING_RUNNERS {
                        sys::close(fd);
                        continue;
                    }
                    self.pending.push(PendingRunner {
                        fd,
                        buffer: Vec::new(),
                        deadline: now + self.read_timeout,
                        cred,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(_) => return,
            }
        }
    }

    fn read_pending(&mut self, fd: i32, now: Instant) {
        let Some(index) = self.pending.iter().position(|entry| entry.fd == fd) else {
            return;
        };
        if !read_available(&mut self.pending[index].buffer, fd) {
            self.close_pending_at(index);
            return;
        }
        let Some(body) = take_frame(&mut self.pending[index].buffer) else {
            return;
        };
        let body = match body {
            Ok(body) => body,
            Err(length) => {
                let response = RunnerResponse::refused(
                    "",
                    format!("runner request exceeds {MAX_RUNNER_REQUEST_BYTES} bytes"),
                );
                log_refused(
                    "oversized frame",
                    Refusal(format!("frame length {length}")),
                    Some(&self.pending[index].cred),
                );
                self.reply_pending_at(index, &response, now);
                return;
            }
        };
        let request = match decode_request(&body) {
            Ok(request) => request,
            Err(err) => {
                let response = RunnerResponse::refused("", err.0.clone());
                log_refused("malformed frame", err, Some(&self.pending[index].cred));
                self.reply_pending_at(index, &response, now);
                return;
            }
        };
        if request.action != "session-register" {
            let response =
                RunnerResponse::refused(&request.request_id, "the runner is not registered");
            log_refused(
                "unknown pending action",
                Refusal("not session-register".to_string()),
                Some(&self.pending[index].cred),
            );
            self.reply_pending_at(index, &response, now);
            return;
        }
        if self.registered.is_some() {
            let response =
                RunnerResponse::refused(&request.request_id, "a runner is already registered");
            self.reply_pending_at(index, &response, now);
            return;
        }
        let cred = self.pending[index].cred;
        if self.lookup_cooldown_active(now) {
            self.reply_pending_at(
                index,
                &RunnerResponse::refused(
                    &request.request_id,
                    "runner authentication is cooling down; try again",
                ),
                now,
            );
            return;
        }
        if let Err(err) = self.lookup_authentication(&cred) {
            self.failed_attempts += 1;
            self.cooldown_until = Some(now + LOOKUP_COOLDOWN);
            log_refused("register", err, Some(&cred));
            self.reply_pending_at(
                index,
                &RunnerResponse::refused(&request.request_id, "runner authentication failed"),
                now,
            );
            return;
        }
        self.cooldown_until = None;
        let pidfd = self.pidfd.open(cred.pid);
        if let Some(pidfd) = pidfd {
            if !pidfd_alive(pidfd) {
                sys::close(pidfd);
                self.reply_pending_at(
                    index,
                    &RunnerResponse::refused(&request.request_id, "the runner process exited"),
                    now,
                );
                return;
            }
        }
        let response = RunnerResponse::ok(
            &request.request_id,
            json!({"registered": true, "sessionUnit": self.unit}),
        );
        let Some(body) = encode_response(&response) else {
            self.close_pending_at(index);
            return;
        };
        if !write_frame(fd, &body, now) {
            self.close_pending_at(index);
            return;
        }
        let pending = self.pending.remove(index);
        crate::events::log_event(
            "runner-registered",
            json!({"pid": pending.cred.pid, "uid": pending.cred.uid}),
        );
        self.registered = Some(RegisteredRunner {
            fd: pending.fd,
            cred: pending.cred,
            pidfd,
            buffer: Vec::new(),
        });
    }

    fn recheck_authority(
        &mut self,
        request_id: &str,
        cred: &PeerCred,
        now: Instant,
        host: &mut dyn RunnerHost,
    ) -> bool {
        if let Some(pidfd) = self.registered.as_ref().and_then(|entry| entry.pidfd) {
            if !pidfd_alive(pidfd) {
                self.reply_registered(
                    &RunnerResponse::refused(request_id, "the runner process exited"),
                    now,
                );
                self.close_registered(host);
                return false;
            }
        }
        if let Err(err) = self.lookup_authentication(cred) {
            self.failed_attempts += 1;
            self.cooldown_until = Some(now + LOOKUP_COOLDOWN);
            log_refused("authority", err, Some(cred));
            self.reply_registered(
                &RunnerResponse::refused(request_id, "runner authentication failed"),
                now,
            );
            self.close_registered(host);
            return false;
        }
        true
    }

    fn read_registered(&mut self, fd: i32, now: Instant, host: &mut dyn RunnerHost) {
        let Some(registered) = self.registered.as_mut() else {
            return;
        };
        if !read_available(&mut registered.buffer, fd) {
            self.close_registered(host);
            return;
        }
        let Some(body) = take_frame(&mut registered.buffer) else {
            return;
        };
        let registered_cred = match self.registered.as_ref() {
            Some(registered) => registered.cred,
            None => return,
        };
        let body = match body {
            Ok(body) => body,
            Err(length) => {
                self.reply_registered(
                    &RunnerResponse::refused(
                        "",
                        format!("runner request exceeds {MAX_RUNNER_REQUEST_BYTES} bytes"),
                    ),
                    now,
                );
                log_refused(
                    "oversized frame",
                    Refusal(format!("frame length {length}")),
                    Some(&registered_cred),
                );
                self.close_registered(host);
                return;
            }
        };
        let request = match decode_request(&body) {
            Ok(request) => request,
            Err(err) => {
                let response = RunnerResponse::refused("", err.0.clone());
                log_refused("malformed frame", err, Some(&registered_cred));
                self.reply_registered(&response, now);
                self.close_registered(host);
                return;
            }
        };
        match request.action.as_str() {
            "session-next"
            | "session-child-started"
            | "session-child-ready"
            | "session-child-exited"
            | "session-cleanup-done" => {
                if !self.recheck_authority(&request.request_id, &registered_cred, now, host) {
                    return;
                }
                let result = match request.action.as_str() {
                    "session-next" => {
                        parse_payload::<EmptyPayload>(&request).and_then(|_| host.session_next())
                    }
                    "session-child-started" => parse_payload::<ChildStartedPayload>(&request)
                        .and_then(|payload| {
                            host.session_child_started(
                                payload.pid,
                                &payload.nonce,
                                &payload.source,
                                self.facts.as_ref(),
                            )
                        }),
                    "session-child-ready" => parse_payload::<ChildReadyPayload>(&request)
                        .and_then(|payload| host.session_child_ready(payload.pid, &payload.nonce)),
                    "session-child-exited" => parse_payload::<ChildExit>(&request)
                        .and_then(|exit| host.session_child_exited(exit)),
                    "session-cleanup-done" => parse_payload::<EmptyPayload>(&request)
                        .and_then(|_| host.session_cleanup_done()),
                    _ => unreachable!(),
                };
                let response = match result {
                    Ok(result) => RunnerResponse::ok(&request.request_id, result),
                    Err(err) => {
                        let message = err.0;
                        log_refused("handler", Refusal(message.clone()), Some(&registered_cred));
                        RunnerResponse::refused(&request.request_id, message)
                    }
                };
                if !self.reply_registered(&response, now) {
                    self.close_registered(host);
                }
            }
            "session-register" => {
                self.reply_registered(
                    &RunnerResponse::refused(&request.request_id, "a runner is already registered"),
                    now,
                );
                self.close_registered(host);
            }
            _ => {
                log_refused(
                    "unknown registered action",
                    Refusal("unknown action".to_string()),
                    Some(&registered_cred),
                );
                self.reply_registered(
                    &RunnerResponse::refused(&request.request_id, "unknown runner action"),
                    now,
                );
                self.close_registered(host);
            }
        }
    }

    fn reply_pending_at(&mut self, index: usize, response: &RunnerResponse, now: Instant) {
        let fd = self.pending[index].fd;
        if let Some(body) = encode_response(response) {
            let _ = write_frame(fd, &body, now);
        }
        self.close_pending_at(index);
    }

    fn reply_registered(&mut self, response: &RunnerResponse, now: Instant) -> bool {
        let Some(registered) = self.registered.as_ref() else {
            return false;
        };
        let Some(body) = encode_response(response) else {
            return false;
        };
        write_frame(registered.fd, &body, now)
    }

    fn lookup_authentication(&mut self, cred: &PeerCred) -> Result<i32, Refusal> {
        if self.lookup_in_flight {
            return Err(Refusal(
                "a session unit MainPID lookup is already in flight".to_string(),
            ));
        }
        self.lookup_in_flight = true;
        let result = authenticate_runner(
            cred,
            &self.trust,
            &self.unit,
            self.main_pid.as_ref(),
            self.facts.as_ref(),
        );
        self.lookup_in_flight = false;
        result
    }

    fn lookup_cooldown_active(&mut self, now: Instant) -> bool {
        match self.cooldown_until {
            Some(until) if now < until => {
                self.failed_attempts += 1;
                self.cooldown_until = Some(now + LOOKUP_COOLDOWN);
                true
            }
            Some(_) => {
                self.cooldown_until = None;
                false
            }
            None => false,
        }
    }

    fn close_pending_at(&mut self, index: usize) {
        let pending = self.pending.remove(index);
        sys::close(pending.fd);
    }

    fn close_registered(&mut self, host: &mut dyn RunnerHost) {
        let Some(registered) = self.registered.take() else {
            return;
        };
        if let Some(pidfd) = registered.pidfd {
            sys::close(pidfd);
        }
        sys::close(registered.fd);
        crate::events::log_event(
            "runner-disconnected",
            json!({"pid": registered.cred.pid, "uid": registered.cred.uid}),
        );
        host.runner_disconnected();
    }

    fn expire(&mut self, now: Instant) {
        for index in (0..self.pending.len()).rev() {
            if now >= self.pending[index].deadline {
                self.close_pending_at(index);
            }
        }
    }
}

impl Drop for RunnerServer {
    fn drop(&mut self) {
        for pending in &self.pending {
            sys::close(pending.fd);
        }
        if let Some(registered) = &self.registered {
            if let Some(pidfd) = registered.pidfd {
                sys::close(pidfd);
            }
            sys::close(registered.fd);
        }
        if self.listener >= 0 {
            sys::close(self.listener);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn log_refused(what: &str, err: Refusal, cred: Option<&PeerCred>) {
    let mut fields = json!({"stage": what, "reason": err.0});
    if let (Some(cred), Some(object)) = (cred, fields.as_object_mut()) {
        object.insert("pid".to_string(), json!(cred.pid));
        object.insert("uid".to_string(), json!(cred.uid));
    }
    crate::events::log_event("runner-refused", fields);
}

fn is_handler_action(action: &str) -> bool {
    matches!(
        action,
        "session-next"
            | "session-child-started"
            | "session-child-ready"
            | "session-child-exited"
            | "session-cleanup-done"
    )
}

fn decode_request(body: &[u8]) -> Result<RunnerRequest, Refusal> {
    let request: RunnerRequest = serde_json::from_slice(body)
        .map_err(|_| Refusal("the runner request is not valid JSON".to_string()))?;
    if request.payload.is_some() && !is_handler_action(&request.action) {
        return Err(Refusal("the runner request is not valid JSON".to_string()));
    }
    if request.schema != RUNNER_REQUEST_SCHEMA || request.version != RUNNER_VERSION {
        return Err(Refusal(
            "the runner request schema or version is wrong".to_string(),
        ));
    }
    if !crate::protocol::is_hex32(&request.request_id) {
        return Err(Refusal(
            "the runner request id is not a 32-hex value".to_string(),
        ));
    }
    Ok(request)
}

fn parse_payload<T: serde::de::DeserializeOwned>(request: &RunnerRequest) -> Result<T, Refusal> {
    let value = match request.payload.clone() {
        None | Some(serde_json::Value::Null) => serde_json::json!({}),
        Some(value) => value,
    };
    if !value.is_object() {
        return Err(Refusal("the runner payload is invalid".to_string()));
    }
    serde_json::from_value(value).map_err(|_| Refusal("the runner payload is invalid".to_string()))
}

fn encode_response(response: &RunnerResponse) -> Option<Vec<u8>> {
    serde_json::to_vec(response).ok()
}

fn write_frame(fd: i32, body: &[u8], now: Instant) -> bool {
    let frame = rpc::encode_frame(body);
    rpc::write_all_deadline(fd, &frame, now + rpc::SERVER_WRITE_TIMEOUT).is_ok()
}

fn read_available(buffer: &mut Vec<u8>, fd: i32) -> bool {
    let mut chunk = [0u8; 8192];
    loop {
        match sys::read_fd(fd, &mut chunk) {
            Ok(0) => return false,
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return true,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
}

fn take_frame(buffer: &mut Vec<u8>) -> Option<Result<Vec<u8>, usize>> {
    if buffer.len() < 4 {
        return None;
    }
    let length = rpc::frame_length([buffer[0], buffer[1], buffer[2], buffer[3]]);
    if length > MAX_RUNNER_REQUEST_BYTES {
        buffer.clear();
        return Some(Err(length));
    }
    if buffer.len() < 4 + length {
        return None;
    }
    let body = buffer[4..4 + length].to_vec();
    buffer.drain(..4 + length);
    Some(Ok(body))
}

fn pidfd_alive(fd: i32) -> bool {
    let mut fds = [libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    if sys::poll(&mut fds, 0).is_err() {
        return true;
    }
    fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0
}

/// Test-only in-memory fakes. They are compiled only for the unit and socket
/// tests, never in the daemon binary.
#[cfg(test)]
pub(crate) mod fakes;

#[cfg(test)]
pub(crate) mod tests;
