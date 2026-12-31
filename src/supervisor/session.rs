use super::child::{
    signed_status, spawn_child, ChildGates, ChildHandle, GuestPasscodeEnv, KioskGateEnv,
};
use super::display_env::DisplayEnv;
use super::runner_host::profile_residue;
use super::startup::load_context;
use super::*;
use serde::Deserialize;

const MAX_REPLY_BYTES: usize = 1 << 20;

pub struct SessionOptions {
    pub config_file: String,
    pub ready_timeout: Duration,
    pub straggler_wait: Duration,
    pub cgroup_procs_file: Option<PathBuf>,
    pub call_deadline: Duration,
    pub backoff: Vec<f64>,
}

impl SessionOptions {
    pub fn new(config_file: String) -> Self {
        Self {
            config_file,
            ready_timeout: Duration::from_secs(60),
            straggler_wait: Duration::from_secs(3),
            cgroup_procs_file: None,
            call_deadline: protocol::RUNNER_CALL_DEADLINE,
            backoff: BACKOFF_SECONDS.to_vec(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReplyWire {
    schema: String,
    version: u32,
    request_id: String,
    status: String,
    error: Option<String>,
    result: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouteWire {
    kind: String,
    profile_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KioskGateWire {
    require_for_kiosk: bool,
    passcode_hash: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GuestGateWire {
    require_passcode: bool,
    passcode_hash: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NextWire {
    route: Option<RouteWire>,
    profile_entry: Option<ProfileEntry>,
    session_nonce: Option<String>,
    role: Option<String>,
    must_set_password: Option<bool>,
    kiosk_gate: Option<KioskGateWire>,
    guest_gate: Option<GuestGateWire>,
    #[serde(default)]
    display_env: Option<std::collections::BTreeMap<String, String>>,
    notice: Option<String>,
    cleanup_paths: Vec<PathBuf>,
    #[serde(default)]
    cleanup_required: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExitedWire {
    phase: String,
    route: Option<RouteWire>,
    quit: bool,
    exit_code: Option<i32>,
    backoff_seconds: f64,
    cleanup_paths: Vec<PathBuf>,
    #[serde(default)]
    cleanup_required: bool,
}

enum LinkError {
    Lost(String),
    Refused(String),
}

impl LinkError {
    fn message(&self) -> &str {
        match self {
            LinkError::Lost(text) | LinkError::Refused(text) => text,
        }
    }
}

enum SessionError {
    Link(LinkError),
    Fatal(Refusal),
}

impl From<LinkError> for SessionError {
    fn from(err: LinkError) -> Self {
        SessionError::Link(err)
    }
}

impl From<Refusal> for SessionError {
    fn from(err: Refusal) -> Self {
        SessionError::Fatal(err)
    }
}

struct DaemonLink {
    fd: i32,
    deadline: Duration,
}

impl DaemonLink {
    fn connect(path: &Path, deadline: Duration) -> Result<Self, LinkError> {
        let fd = sys::connect_unix(path)
            .map_err(|err| LinkError::Lost(format!("cannot reach the daemon: {err}")))?;
        Ok(Self { fd, deadline })
    }

    fn call(
        &mut self,
        action: &str,
        payload: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, LinkError> {
        let request_id = protocol::random_hex(16).map_err(|err| LinkError::Lost(err.0))?;
        let mut request = json!({
            "schema": runner::RUNNER_REQUEST_SCHEMA,
            "version": runner::RUNNER_VERSION,
            "requestId": request_id,
            "action": action,
        });
        if let Some(payload) = payload {
            request["payload"] = payload;
        }
        let body = serde_json::to_vec(&request)
            .map_err(|_| LinkError::Lost("cannot encode the daemon request".to_string()))?;
        let limit = Instant::now() + self.deadline;
        rpc::write_all_deadline(self.fd, &rpc::encode_frame(&body), limit)
            .map_err(|err| LinkError::Lost(format!("cannot send {action} to the daemon: {err}")))?;
        let header = rpc::read_exact_deadline(self.fd, 4, limit)
            .map_err(|err| LinkError::Lost(format!("no daemon reply to {action}: {err}")))?;
        let length = rpc::frame_length([header[0], header[1], header[2], header[3]]);
        if length > MAX_REPLY_BYTES {
            return Err(LinkError::Lost("the daemon reply is too large".to_string()));
        }
        let body = rpc::read_exact_deadline(self.fd, length, limit)
            .map_err(|err| LinkError::Lost(format!("no daemon reply to {action}: {err}")))?;
        let reply: ReplyWire = serde_json::from_slice(&body)
            .map_err(|_| LinkError::Lost("the daemon reply is not valid".to_string()))?;
        if reply.schema != runner::RUNNER_RESPONSE_SCHEMA
            || reply.version != runner::RUNNER_VERSION
            || reply.request_id != request_id
        {
            return Err(LinkError::Lost(
                "the daemon reply does not match the request".to_string(),
            ));
        }
        if reply.status == "ok" {
            return reply
                .result
                .ok_or_else(|| LinkError::Lost("the daemon reply has no result".to_string()));
        }
        Err(LinkError::Refused(format!(
            "the daemon refused {action}: {}",
            reply.error.unwrap_or_default()
        )))
    }
}

impl Drop for DaemonLink {
    fn drop(&mut self) {
        sys::close(self.fd);
    }
}

fn typed<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, Refusal> {
    serde_json::from_value(value)
        .map_err(|_| Refusal("the daemon reply has an unexpected shape".to_string()))
}

struct WirePlan {
    mode: &'static str,
    profile_id: Option<String>,
    source: String,
    nonce: String,
    profile: Option<config::DerivedProfile>,
    guest: Option<GuestPasscodeEnv>,
    kiosk: Option<KioskGateEnv>,
    display: Option<DisplayEnv>,
}

fn plan_from_wire(next: NextWire) -> Result<WirePlan, Refusal> {
    let route = next
        .route
        .ok_or_else(|| Refusal("the daemon returned no route to start".to_string()))?;
    let nonce = next
        .session_nonce
        .ok_or_else(|| Refusal("the daemon returned no session nonce".to_string()))?;
    let (mode, profile_id, source) = match route.kind.as_str() {
        "chooser" => (CHOOSER_ID, None, protocol::CHOOSER_SOURCE.to_string()),
        "onboarding" => (
            ONBOARDING_MODE,
            None,
            protocol::ONBOARDING_SOURCE.to_string(),
        ),
        "guest" => (
            "profile",
            Some(domain::GUEST_PROFILE_ID.to_string()),
            domain::GUEST_PROFILE_ID.to_string(),
        ),
        "profile" => {
            let id = route
                .profile_id
                .ok_or_else(|| Refusal("the daemon route names no profile".to_string()))?;
            ("profile", Some(id.clone()), id)
        }
        _ => return Err(Refusal("the daemon route kind is unknown".to_string())),
    };
    let profile = match (mode, next.profile_entry) {
        ("profile", Some(entry)) => Some(config::DerivedProfile {
            id: entry.id.clone(),
            display_name: entry.id.clone(),
            avatar: String::new(),
            role: next.role.unwrap_or_else(|| "user".to_string()),
            require_for_login: false,
            has_passcode: false,
            require_for_kiosk: false,
            must_set_password: next.must_set_password.unwrap_or(false),
            root: PathBuf::from(&entry.home),
            entry,
            settings_seed: Vec::new(),
            created_at: String::new(),
            last_used_at: None,
            last_used_seq: 0,
        }),
        ("profile", None) => {
            return Err(Refusal(
                "the daemon returned no profile entry for a profile route".to_string(),
            ))
        }
        _ => None,
    };
    Ok(WirePlan {
        mode,
        profile_id,
        source,
        nonce,
        profile,
        guest: next.guest_gate.map(|gate| GuestPasscodeEnv {
            required: gate.require_passcode,
            hash: gate.passcode_hash,
        }),
        kiosk: next.kiosk_gate.map(|gate| KioskGateEnv {
            required: gate.require_for_kiosk,
            hash: gate.passcode_hash,
        }),
        display: next.display_env.map(DisplayEnv::from_wire).transpose()?,
    })
}

struct ChildEnd {
    status: i32,
    ready: bool,
    signalled: bool,
}

fn drain_wake(wake_r: i32) -> bool {
    let mut fds = [libc::pollfd {
        fd: wake_r,
        events: libc::POLLIN,
        revents: 0,
    }];
    if sys::poll(&mut fds, 0).unwrap_or(0) == 0 || fds[0].revents & libc::POLLIN == 0 {
        return false;
    }
    let mut buffer = [0u8; 64];
    let _ = sys::read_fd(wake_r, &mut buffer);
    true
}

fn wait_unreaped(child: &mut ChildHandle, ready: bool, signalled: bool) -> ChildEnd {
    let status = child
        .child
        .wait()
        .map(signed_status)
        .unwrap_or(-(libc::SIGKILL));
    ChildEnd {
        status,
        ready,
        signalled,
    }
}

enum ReadyStep {
    Pending,
    Ready,
    Invalid,
}

fn readable_now(fd: i32) -> bool {
    let mut fds = [libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    sys::poll(&mut fds, 0).unwrap_or(0) > 0 && fds[0].revents & (libc::POLLIN | libc::POLLHUP) != 0
}

fn read_ready_step(
    child: &mut ChildHandle,
    buffer: &mut Vec<u8>,
    nonce: &str,
    expected_id: &str,
) -> ReadyStep {
    let mut chunk = [0u8; 256];
    match sys::read_fd(child.ready_r, &mut chunk) {
        Ok(0) => {
            sys::close(child.ready_r);
            child.ready_r = -1;
            ReadyStep::Pending
        }
        Ok(count) => {
            buffer.extend_from_slice(&chunk[..count]);
            if !buffer.contains(&b'\n') && buffer.len() > protocol::MAX_READY_BYTES {
                log_event(
                    "ready-rejected",
                    json!({"pid": child.child.id(), "reason": "the ready line exceeded the limit without a newline"}),
                );
                return ReadyStep::Invalid;
            }
            match buffer.iter().position(|byte| *byte == b'\n') {
                Some(position) => {
                    if protocol::parse_ready(&buffer[..=position], nonce, expected_id) {
                        sys::close(child.ready_r);
                        child.ready_r = -1;
                        ReadyStep::Ready
                    } else {
                        log_event(
                            "ready-rejected",
                            json!({"pid": child.child.id(), "reason": "the ready line did not match the nonce and profile"}),
                        );
                        ReadyStep::Invalid
                    }
                }
                None => ReadyStep::Pending,
            }
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted =>
        {
            ReadyStep::Pending
        }
        Err(_) => {
            sys::close(child.ready_r);
            child.ready_r = -1;
            ReadyStep::Pending
        }
    }
}

fn report_ready(
    link: &mut DaemonLink,
    child: &mut ChildHandle,
    pid: i32,
    nonce: &str,
) -> Result<(), SessionError> {
    if let Err(err) = link.call(
        "session-child-ready",
        Some(json!({"pid": pid, "nonce": nonce})),
    ) {
        Supervisor::terminate_child(child, KILL_GRACE);
        let _ = child.child.wait();
        return Err(err.into());
    }
    Ok(())
}

fn supervise(
    opts: &SessionOptions,
    link: &mut DaemonLink,
    child: &mut ChildHandle,
    wake_r: i32,
    nonce: &str,
    expected_id: &str,
) -> Result<ChildEnd, SessionError> {
    let pid = child.child.id() as i32;
    let deadline = Instant::now() + opts.ready_timeout;
    let mut buffer = Vec::new();
    let mut ready = false;
    loop {
        if let Some(status) = child.child.try_wait().ok().flatten() {
            while !ready && child.ready_r >= 0 && readable_now(child.ready_r) {
                match read_ready_step(child, &mut buffer, nonce, expected_id) {
                    ReadyStep::Ready => {
                        ready = true;
                        report_ready(link, child, pid, nonce)?;
                    }
                    ReadyStep::Invalid => break,
                    ReadyStep::Pending => {}
                }
            }
            return Ok(ChildEnd {
                status: signed_status(status),
                ready,
                signalled: false,
            });
        }
        if !ready && Instant::now() >= deadline {
            log_event("ready-timeout", json!({"pid": pid}));
            Supervisor::terminate_child(child, opts.straggler_wait);
            return Ok(wait_unreaped(child, false, false));
        }
        let mut fds = vec![libc::pollfd {
            fd: wake_r,
            events: libc::POLLIN,
            revents: 0,
        }];
        let watch_ready = !ready && child.ready_r >= 0;
        if watch_ready {
            fds.push(libc::pollfd {
                fd: child.ready_r,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let remaining = if ready {
            POLL_INTERVAL
        } else {
            deadline
                .saturating_duration_since(Instant::now())
                .min(POLL_INTERVAL)
        };
        let _ = sys::poll(&mut fds, remaining.as_millis().max(1) as i32);
        if fds[0].revents & libc::POLLIN != 0 {
            drain_wake(wake_r);
            Supervisor::terminate_child(child, SHUTDOWN_GRACE);
            return Ok(wait_unreaped(child, ready, true));
        }
        if watch_ready && fds[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
            match read_ready_step(child, &mut buffer, nonce, expected_id) {
                ReadyStep::Ready => {
                    ready = true;
                    report_ready(link, child, pid, nonce)?;
                }
                ReadyStep::Invalid => {
                    Supervisor::terminate_child(child, KILL_GRACE);
                    return Ok(wait_unreaped(child, false, false));
                }
                ReadyStep::Pending => {}
            }
        }
    }
}

fn read_request_text(ctx: &Context) -> Option<String> {
    if !protocol::request_present(&ctx.derived.runtime_root) {
        return None;
    }
    let raw = match protocol::read_request_file(&ctx.derived.runtime_root) {
        Ok(raw) => raw,
        Err(err) => {
            log_event("switch-request-unreadable", json!({"reason": err.0}));
            return None;
        }
    };
    match String::from_utf8(raw) {
        Ok(text) => Some(text),
        Err(_) => {
            log_event(
                "switch-request-unreadable",
                json!({"reason": "the switch request is not UTF-8"}),
            );
            None
        }
    }
}

fn wait_backoff(seconds: f64, wake_r: i32) -> bool {
    let deadline = Instant::now() + Duration::from_secs_f64(seconds.max(0.0));
    while Instant::now() < deadline {
        let mut fds = [libc::pollfd {
            fd: wake_r,
            events: libc::POLLIN,
            revents: 0,
        }];
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(POLL_INTERVAL);
        let _ = sys::poll(&mut fds, step.as_millis().max(1) as i32);
        if fds[0].revents & libc::POLLIN != 0 {
            drain_wake(wake_r);
            return true;
        }
    }
    false
}

fn cleanup_shape_ok(ctx: &Context, path: &Path) -> bool {
    let derived = &ctx.derived;
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return false;
    }
    path.parent() == Some(derived.profiles_root.as_path())
        || path.parent() == Some(derived.backup_root.as_path())
        || path == derived.guest_root()
        || path == derived.switch_request_path()
}

fn execute_cleanup(ctx: &Context, paths: &[PathBuf]) -> Result<(), Refusal> {
    for path in paths {
        if !cleanup_shape_ok(ctx, path) {
            return Err(Refusal(
                "the daemon asked to remove a path of an unexpected shape".to_string(),
            ));
        }
    }
    crate::paths::remove_confined(
        paths,
        &[
            &ctx.derived.profiles_root,
            &ctx.derived.runtime_root,
            &ctx.derived.backup_root,
        ],
    )
}

fn acknowledge_cleanup(
    ctx: &Context,
    link: &mut DaemonLink,
    paths: &[PathBuf],
    cleanup_required: bool,
) -> Result<(), SessionError> {
    if !cleanup_required && paths.is_empty() {
        return Ok(());
    }
    execute_cleanup(ctx, paths)?;
    link.call("session-cleanup-done", Some(json!({})))?;
    Ok(())
}

fn wipe_guest_tree(ctx: &Context) -> Result<(), Refusal> {
    let guest = ctx.derived.guest_root();
    if std::fs::symlink_metadata(&guest).is_err() {
        return Ok(());
    }
    crate::paths::remove_confined(&[guest], &[&ctx.derived.runtime_root])
}

fn prepare_planned_profile(ctx: &Context, plan: &WirePlan) -> Result<(), Refusal> {
    let Some(wire) = plan.profile.as_ref() else {
        return Ok(());
    };
    let mut derived = ctx.derived.clone();
    derived.profiles.clear();
    let local = derived.bind_planned_profile(&wire.id, &wire.role, wire.must_set_password)?;
    if local.entry != wire.entry {
        return Err(Refusal(
            "the daemon's profile entry does not match the local layout".to_string(),
        ));
    }
    if wire.id == domain::GUEST_PROFILE_ID {
        wipe_guest_tree(ctx)?;
    }
    let owner = (sys::geteuid(), sys::getegid());
    crate::prepare::run_session_profile(&derived, owner)?;
    let failures =
        crate::migrate::migrate_profiles(&derived, &derived.settings_bundle_path(), now_epoch())?;
    for failure in &failures {
        log_event(
            "migration-failed",
            json!({"profileId": failure.profile_id, "reason": failure.reason}),
        );
    }
    Ok(())
}

pub fn validate_session_timing(opts: &SessionOptions) -> Result<(), Refusal> {
    let limit = READY_BACKSTOP - Duration::from_secs(10);
    let total = opts.ready_timeout + opts.straggler_wait;
    if total > limit {
        return Err(Refusal(format!(
            "ready timeout {} s plus straggler wait {} s exceeds the {} s allowance ({} s backstop minus 10 s)",
            opts.ready_timeout.as_secs_f64(),
            opts.straggler_wait.as_secs_f64(),
            limit.as_secs(),
            READY_BACKSTOP.as_secs()
        )));
    }
    Ok(())
}

pub fn run_session(opts: SessionOptions) -> Result<i32, Refusal> {
    validate_session_timing(&opts)?;
    let ctx = load_context(&opts.config_file)?;
    let (wake_r, wake_w) = sys::pipe()?;
    sys::install_wakeup_handler(wake_w)?;
    let socket = ctx.session_root.join(runner::RUNNER_SOCKET_FILE);
    let result = serve(&ctx, &opts, wake_r, &mut || {
        DaemonLink::connect(&socket, opts.call_deadline)
    });
    sys::close(wake_r);
    sys::close(wake_w);
    result
}

fn serve(
    ctx: &Context,
    opts: &SessionOptions,
    wake_r: i32,
    connect: &mut dyn FnMut() -> Result<DaemonLink, LinkError>,
) -> Result<i32, Refusal> {
    let mut attempt = 0usize;
    loop {
        let outcome = match connect() {
            Ok(mut link) => run_connection(ctx, opts, &mut link, wake_r, &mut attempt),
            Err(err) => Err(SessionError::Link(err)),
        };
        match outcome {
            Ok(code) => return Ok(code),
            Err(SessionError::Fatal(err)) => return Err(err),
            Err(SessionError::Link(err)) => {
                let delay = opts
                    .backoff
                    .get(attempt.min(opts.backoff.len().saturating_sub(1)))
                    .copied()
                    .unwrap_or(0.0);
                log_event(
                    "runner-link-lost",
                    json!({"reason": err.message(), "attempt": attempt, "backoffSeconds": delay}),
                );
                attempt += 1;
                if wait_backoff(delay, wake_r) {
                    return Ok(0);
                }
            }
        }
    }
}

fn run_connection(
    ctx: &Context,
    opts: &SessionOptions,
    link: &mut DaemonLink,
    wake_r: i32,
    attempt: &mut usize,
) -> Result<i32, SessionError> {
    link.call("session-register", None)?;
    loop {
        let next: NextWire = typed(link.call("session-next", Some(json!({})))?)?;
        *attempt = 0;
        log_event(
            "session-next-received",
            json!({"route": next.route.as_ref().map(|route| route.kind.as_str()), "notice": next.notice.is_some(), "cleanupPaths": next.cleanup_paths.len()}),
        );
        let cleanup = next.cleanup_paths.clone();
        acknowledge_cleanup(ctx, link, &cleanup, next.cleanup_required)?;
        if next.route.is_none() && !next.cleanup_required && cleanup.is_empty() {
            return Err(
                Refusal("the daemon returned neither a route nor cleanup".to_string()).into(),
            );
        }
        if next.route.is_none() {
            continue;
        }
        let plan = plan_from_wire(next)?;
        prepare_planned_profile(ctx, &plan)?;
        protocol::remove_request(&ctx.derived.runtime_root);
        let gates = ChildGates {
            guest_passcode: plan.guest.as_ref(),
            kiosk_gate: plan.kiosk.as_ref(),
            display: plan.display.as_ref(),
        };
        let mut child = spawn_child(
            ctx,
            plan.mode,
            plan.profile_id.as_deref(),
            plan.profile.as_ref(),
            &plan.nonce,
            gates,
        )?;
        let pid = child.child.id() as i32;
        if let Err(err) = link.call(
            "session-child-started",
            Some(json!({"pid": pid, "nonce": plan.nonce, "source": plan.source})),
        ) {
            Supervisor::terminate_child(&mut child, KILL_GRACE);
            let _ = child.child.wait();
            return Err(err.into());
        }
        let expected_id = plan
            .profile_id
            .clone()
            .unwrap_or_else(|| CHOOSER_ID.to_string());
        let end = supervise(opts, link, &mut child, wake_r, &plan.nonce, &expected_id)?;
        drop(child);
        let (exit_code, signal) = if end.status >= 0 {
            (end.status, 0)
        } else {
            (0, -end.status)
        };
        let switching = end.status == protocol::SWITCH_EXIT;
        let quiet = if switching {
            cgroup::wait_quiet_for(
                opts.cgroup_procs_file.as_deref(),
                opts.straggler_wait,
                std::process::id() as i32,
            )
            .0
        } else {
            true
        };
        let residue = switching
            && quiet
            && plan.mode != CHOOSER_ID
            && plan
                .profile
                .as_ref()
                .is_some_and(|p| profile_residue(&p.entry));
        let raw = read_request_text(ctx);
        let reply: ExitedWire = typed(link.call(
            "session-child-exited",
            Some(json!({
                "pid": pid,
                "exitCode": exit_code,
                "signal": signal,
                "stragglersQuiet": quiet,
                "shutdown": end.signalled,
                "residue": residue,
                "switchRequestRaw": raw,
            })),
        )?)?;
        protocol::remove_request(&ctx.derived.runtime_root);
        log_event(
            "session-child-exited-acknowledged",
            json!({
                "phase": reply.phase,
                "route": reply.route.as_ref().map(|route| route.kind.as_str()),
                "quit": reply.quit,
                "ready": end.ready,
            }),
        );
        acknowledge_cleanup(ctx, link, &reply.cleanup_paths, reply.cleanup_required)?;
        if end.signalled {
            return Ok(0);
        }
        if reply.quit {
            return Ok(reply.exit_code.unwrap_or(0));
        }
        if wait_backoff(reply.backoff_seconds, wake_r) {
            return Ok(0);
        }
    }
}
#[cfg(test)]
mod tests;
