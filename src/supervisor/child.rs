use super::display_env::{DisplayEnv, DISPLAY_ENV_KEYS};
use super::*;

/// Environment inherited by the supervisor that must never reach the chooser.
/// `NITROPIE_PROFILE_SETTINGS` is removed because the chooser has no profile,
/// and an inherited value from a previous launcher must not leak into it.
const CHOOSER_ENV_REMOVALS: &[&str] = &[
    "ESDE_APPDATA_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "NITROPIE_PROFILE_ID",
    "NITROPIE_SESSION_NOTICE",
    "NITROPIE_PROFILE_SETTINGS",
    "NITROPIE_PROFILE_ROLE",
    "NITROPIE_MUST_SET_PASSWORD",
    "NITROPIE_DEVICE_DB",
    // Removed with the version-2 settings schema; a value inherited from an
    // older launcher must not reach the chooser.
    "NITROPIE_CHOOSER_POWER_MENU",
];

pub(super) struct ChildHandle {
    pub(super) child: Child,
    pub(super) ready_r: i32,
    pidfd: Option<i32>,
}

impl Drop for ChildHandle {
    fn drop(&mut self) {
        if self.ready_r >= 0 {
            sys::close(self.ready_r);
        }
        if let Some(fd) = self.pidfd {
            sys::close(fd);
        }
    }
}

pub(super) enum LiveRequest {
    Switch(SwitchRequest),
    Action(Box<protocol::ActionEnvelope>),
}

/// The Guest exit gate, read from the live device database immediately before
/// the Guest child starts. The hash is exported only while the passcode is
/// required; the child unsets it after reading it, before any emulator can
/// inherit it.
#[derive(Debug)]
pub(super) struct GuestPasscodeEnv {
    pub(super) required: bool,
    pub(super) hash: Option<String>,
}

/// The kiosk-exit gate for a permanent profile, read live before the spawn. The
/// hash is delivered only when the requirement is on; the child removes it from
/// its environment at startup.
#[derive(Debug)]
pub(super) struct KioskGateEnv {
    pub(super) required: bool,
    pub(super) hash: Option<String>,
}

/// The optional live gates resolved immediately before one child starts. Only
/// the matching child receives each gate.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct ChildGates<'a> {
    pub(super) guest_passcode: Option<&'a GuestPasscodeEnv>,
    pub(super) kiosk_gate: Option<&'a KioskGateEnv>,
    pub(super) display: Option<&'a DisplayEnv>,
}

pub(super) struct SessionPlan {
    pub(super) nonce: String,
    pub(super) profile: Option<config::DerivedProfile>,
    pub(super) guest_passcode: Option<GuestPasscodeEnv>,
    pub(super) kiosk_gate: Option<KioskGateEnv>,
    pub(super) display: Option<DisplayEnv>,
}

fn guest_passcode_env(device_db: &Path) -> Result<GuestPasscodeEnv, Refusal> {
    let device = crate::device::Device::open(device_db)?;
    let required = device.bool_setting("global_privileged", "GuestRequirePasscode")?;
    let hash = device
        .settings("global_privileged")?
        .into_iter()
        .find(|row| row.key == "GuestPasscodeHash" && row.value_type == "string")
        .map(|row| row.value_text);
    if required && hash.is_none() {
        return Err(Refusal(
            "GuestRequirePasscode is enabled but GuestPasscodeHash is missing".into(),
        ));
    }
    Ok(GuestPasscodeEnv {
        required,
        hash: if required { hash } else { None },
    })
}

/// Reads the kiosk-exit gate for one permanent profile from the live database.
/// The hash is only returned when the requirement is on; an absent profile is
/// an error rather than an ungated session.
fn kiosk_gate_env(device_db: &Path, profile_id: &str) -> Result<KioskGateEnv, Refusal> {
    let device = crate::device::Device::open(device_db)?;
    let user = device
        .user_by_id(profile_id)?
        .ok_or_else(|| Refusal("profile is not in the device database".into()))?;
    Ok(KioskGateEnv {
        required: user.require_for_kiosk,
        hash: if user.require_for_kiosk {
            user.passcode_hash.clone()
        } else {
            None
        },
    })
}

pub(super) fn spawn_child(
    ctx: &Context,
    mode: &str,
    profile_id: Option<&str>,
    profile: Option<&config::DerivedProfile>,
    nonce: &str,
    gates: ChildGates<'_>,
) -> Result<ChildHandle, Refusal> {
    let chooser_like = mode == CHOOSER_ID || mode == ONBOARDING_MODE;

    let command = if chooser_like {
        ctx.derived
            .chooser_exec
            .as_ref()
            .unwrap_or(&ctx.derived.exec)
    } else {
        &ctx.derived.exec
    };
    let cwd = if chooser_like {
        ctx.derived.chooser_home()
    } else {
        let selected = profile
            .as_ref()
            .ok_or_else(|| Refusal("profile is not in the catalog".into()))?;
        PathBuf::from(&selected.entry.home)
    };
    if !paths::path_is_dir(&cwd) {
        return Err(Refusal(format!(
            "working directory is missing: {}",
            cwd.display()
        )));
    }

    // Only now allocate the raw readiness pipe; every later failure closes
    // both ends (set_cloexec and the spawn error paths below).
    let (ready_r, ready_w) = sys::pipe()?;
    if let Err(err) = sys::set_cloexec(ready_w, false) {
        sys::close(ready_r);
        sys::close(ready_w);
        return Err(err.into());
    }
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    cmd.current_dir(&cwd);
    cmd.stdin(Stdio::inherit());
    cmd.stdout(Stdio::inherit());
    cmd.stderr(Stdio::inherit());
    if chooser_like {
        for key in CHOOSER_ENV_REMOVALS {
            cmd.env_remove(key);
        }
    }
    // The Guest gate is never inherited: it was read live above and is
    // handed only to the Guest child.
    scrub_child_inherited_env(&mut cmd);
    for (key, value) in child_env_for(ctx, mode, profile, nonce, ready_w, gates) {
        cmd.env(key, value);
    }
    match cmd.spawn() {
        Ok(child) => {
            sys::close(ready_w);
            let pidfd = sys::pidfd_open(child.id() as i32);
            log_event(
                "child-started",
                json!({"mode": mode, "profileId": profile_id, "pid": child.id(), "nonce": nonce}),
            );
            Ok(ChildHandle {
                child,
                ready_r,
                pidfd,
            })
        }
        Err(err) => {
            sys::close(ready_r);
            sys::close(ready_w);
            Err(Refusal(format!("cannot start child: {err}")))
        }
    }
}

pub(super) fn child_ready_event(
    mode: &str,
    profile_id: Option<&str>,
    pid: i32,
) -> serde_json::Value {
    json!({"mode": mode, "profileId": profile_id, "pid": pid})
}

pub(super) fn child_env_for(
    ctx: &Context,
    mode: &str,
    profile: Option<&config::DerivedProfile>,
    nonce: &str,
    ready_fd: i32,
    gates: ChildGates<'_>,
) -> Vec<(String, String)> {
    let onboarding = mode == ONBOARDING_MODE;
    let mut env = vec![
        ("NITROPIE_SESSION_NONCE".to_string(), nonce.to_string()),
        (
            "NITROPIE_SESSION_ROOT".to_string(),
            ctx.session_root.to_string_lossy().to_string(),
        ),
        (
            "NITROPIE_SWITCH_REQUEST".to_string(),
            ctx.derived
                .switch_request_path()
                .to_string_lossy()
                .to_string(),
        ),
        // The shipped chooser selects its screen from this value; onboarding
        // reuses the chooser screen until the wizard slice replaces it.
        (
            "NITROPIE_SESSION_MODE".to_string(),
            if onboarding { CHOOSER_ID } else { mode }.to_string(),
        ),
        ("NITROPIE_READY_FD".to_string(), ready_fd.to_string()),
        // The chooser and onboarding screens show Bluetooth pairing before any
        // profile exists, so every child gets the daemon socket.
        (
            "NITROPIE_DAEMON_SOCKET".to_string(),
            ctx.session_root
                .join(rpc::SOCKET_FILE)
                .to_string_lossy()
                .to_string(),
        ),
    ];
    if !onboarding {
        env.push((
            "NITROPIE_PROFILE_CATALOG".to_string(),
            ctx.catalog_path.to_string_lossy().to_string(),
        ));
    } else {
        env.push(("NITROPIE_ONBOARDING".to_string(), "1".to_string()));
    }
    match profile {
        Some(selected) => {
            let entry = &selected.entry;
            env.push(("HOME".to_string(), entry.home.clone()));
            env.push(("ESDE_APPDATA_DIR".to_string(), entry.appdata.clone()));
            env.push(("XDG_CONFIG_HOME".to_string(), entry.xdg_config_home.clone()));
            env.push(("XDG_DATA_HOME".to_string(), entry.xdg_data_home.clone()));
            env.push(("XDG_STATE_HOME".to_string(), entry.xdg_state_home.clone()));
            env.push(("XDG_CACHE_HOME".to_string(), entry.xdg_cache_home.clone()));
            env.push(("NITROPIE_PROFILE_ID".to_string(), entry.id.clone()));
            env.push(("NITROPIE_PROFILE_ROLE".to_string(), selected.role.clone()));
            env.push((
                "NITROPIE_MUST_SET_PASSWORD".to_string(),
                if selected.must_set_password { "1" } else { "0" }.to_string(),
            ));
            if entry.id == domain::GUEST_PROFILE_ID {
                // The Guest child never sees the device database. Its exit gate
                // is the only privileged fact it needs, and it is delivered here
                // from the live database just before the spawn.
                if let Some(guest) = gates.guest_passcode {
                    env.push((
                        "NITROPIE_GUEST_REQUIRE_PASSCODE".to_string(),
                        if guest.required { "1" } else { "0" }.to_string(),
                    ));
                    if guest.required {
                        if let Some(hash) = guest.hash.as_ref() {
                            env.push(("NITROPIE_GUEST_PASSCODE_HASH".to_string(), hash.clone()));
                        }
                    }
                }
            } else {
                if let Some(gate) = gates.kiosk_gate {
                    env.push((
                        "NITROPIE_REQUIRE_KIOSK".to_string(),
                        if gate.required { "1" } else { "0" }.to_string(),
                    ));
                    if gate.required {
                        if let Some(hash) = gate.hash.as_ref() {
                            env.push(("NITROPIE_PASSCODE_HASH".to_string(), hash.clone()));
                        }
                    }
                }
            }
            env.push((
                "NITROPIE_PROFILE_SETTINGS".to_string(),
                ctx.derived
                    .settings_bundle_path()
                    .to_string_lossy()
                    .to_string(),
            ));
        }
        None => {
            env.push((
                "HOME".to_string(),
                ctx.derived.chooser_home().to_string_lossy().to_string(),
            ));
        }
    }
    if let Some(display) = gates.display {
        env.extend(display.vars().iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    if ctx.session_root.join(layout::NOTICE_FILE).exists() {
        env.push((
            "NITROPIE_SESSION_NOTICE".to_string(),
            ctx.session_root
                .join(layout::NOTICE_FILE)
                .to_string_lossy()
                .to_string(),
        ));
    }
    env
}

fn scrub_child_inherited_env(cmd: &mut Command) {
    cmd.env_remove("NITROPIE_DEVICE_DB");
    cmd.env_remove("NITROPIE_GUEST_REQUIRE_PASSCODE");
    cmd.env_remove("NITROPIE_GUEST_PASSCODE_HASH");
    cmd.env_remove("NITROPIE_REQUIRE_KIOSK");
    cmd.env_remove("NITROPIE_PASSCODE_HASH");
    for key in DISPLAY_ENV_KEYS {
        cmd.env_remove(key);
    }
}

fn check_request_replay(
    history: &rpc::RequestHistory,
    nonce: &str,
    request_id: &str,
    duplicate: &str,
) -> Result<(), Refusal> {
    match history.check(nonce, request_id) {
        rpc::RequestReplay::Fresh => Ok(()),
        rpc::RequestReplay::Duplicate => Err(Refusal(duplicate.to_string())),
        rpc::RequestReplay::Full => Err(Refusal(
            "session request history is full; restart the session to accept new requests"
                .to_string(),
        )),
    }
}

pub(super) fn parse_live_request(
    raw: &[u8],
    mode: &str,
    profile_id: Option<&str>,
    nonce: &str,
    profiles: &[ProfileEntry],
    history: &rpc::RequestHistory,
) -> Result<LiveRequest, Refusal> {
    let value = protocol::strict_json(raw, "session-request")?;
    let schema = value
        .get("schema")
        .and_then(|schema| schema.as_str())
        .unwrap_or("");
    if schema == protocol::ACTION_SCHEMA {
        let request: protocol::ActionRequest = match protocol::typed(value, "session-request") {
            Ok(request) => request,
            Err(err) => {
                if err.0.contains("unknown field") || err.0.contains("missing field") {
                    return Err(Refusal("session request has unexpected keys".into()));
                }
                return Err(err);
            }
        };
        let envelope = protocol::validate_action(request)?;
        if envelope.request.session_nonce != nonce {
            return Err(Refusal(
                "session request nonce does not match the live child".into(),
            ));
        }
        let expected = match mode {
            CHOOSER_ID => protocol::CHOOSER_SOURCE,
            ONBOARDING_MODE => protocol::ONBOARDING_SOURCE,
            _ => profile_id.unwrap_or(""),
        };
        if envelope.source() != expected {
            return Err(Refusal(
                "session request source does not match the live child".into(),
            ));
        }
        check_request_replay(
            history,
            nonce,
            &envelope.request.request_id,
            "session request requestId was already consumed",
        )?;
        let self_delete = envelope.action == protocol::Action::DeleteUser
            && envelope.request.target_user_id.as_deref() == Some(envelope.source());
        if envelope.action.needs_socket()
            || (envelope.action == protocol::Action::DeleteUser && !self_delete)
        {
            return Err(Refusal(
                "this action must use the daemon socket, not the switch-request file".into(),
            ));
        }
        return Ok(LiveRequest::Action(Box::new(envelope)));
    }
    let request: SwitchRequest = match protocol::typed(value, "switch-request") {
        Ok(request) => request,
        Err(err) => {
            if err.0.contains("unknown field") || err.0.contains("missing field") {
                return Err(Refusal("switch request has unexpected keys".into()));
            }
            return Err(err);
        }
    };
    if request.schema != protocol::REQUEST_SCHEMA || request.version != protocol::VERSION {
        return Err(Refusal("switch request schema or version mismatch".into()));
    }
    if !protocol::is_hex32(&request.session_nonce) {
        return Err(Refusal(
            "switch request nonce is not a 128-bit hex value".into(),
        ));
    }
    if request.session_nonce != nonce {
        return Err(Refusal(
            "switch request nonce does not match the live child".into(),
        ));
    }
    let source = request.source_profile_id.as_str();
    if mode == CHOOSER_ID {
        if source != CHOOSER_ID {
            return Err(Refusal(
                "switch request source does not match the chooser".into(),
            ));
        }
    } else if Some(source) != profile_id {
        return Err(Refusal(
            "switch request source does not match the active profile".into(),
        ));
    }
    let logout_to_chooser = request.target_profile_id == CHOOSER_ID;
    if logout_to_chooser {
        // Only a profile session can log out; the chooser has no session to end.
        if mode == CHOOSER_ID {
            return Err(Refusal(
                "a chooser request cannot log out to the chooser".into(),
            ));
        }
        // Guest is bound on a one-user device but is not a permanent profile:
        // logging out of the only permanent profile has nowhere to go.
        if profiles
            .iter()
            .filter(|entry| entry.id != domain::GUEST_PROFILE_ID)
            .count()
            <= 1
        {
            return Err(Refusal(
                "cannot log out to chooser with a single profile".into(),
            ));
        }
    } else {
        if !domain::is_uuid4(&request.target_profile_id) {
            return Err(Refusal(
                "switch request target is not a canonical UUIDv4".into(),
            ));
        }
        if !profiles
            .iter()
            .any(|entry| entry.id == request.target_profile_id)
        {
            return Err(Refusal(
                "switch request target is not in the catalog".into(),
            ));
        }
        if request.target_profile_id == request.source_profile_id {
            return Err(Refusal(
                "switch request target equals the source profile".into(),
            ));
        }
    }
    if !protocol::is_hex32(&request.request_id) {
        return Err(Refusal(
            "switch request requestId is not a 32-hex value".into(),
        ));
    }
    check_request_replay(
        history,
        nonce,
        &request.request_id,
        "switch request requestId was already consumed",
    )?;
    if !request.idle {
        return Err(Refusal("switch request idle flag is not true".into()));
    }
    if request.flush.is_empty() {
        return Err(Refusal("switch request flush results are missing".into()));
    }
    for (name, result) in &request.flush {
        if name.is_empty() {
            return Err(Refusal("switch request flush store name is invalid".into()));
        }
        if result != "ok" && result != "nothingToDo" {
            return Err(Refusal(format!(
                "switch request flush store {name:?} did not succeed"
            )));
        }
    }
    Ok(LiveRequest::Switch(request))
}

pub(super) struct ExitDecision {
    pub(super) outcome: Outcome,
    pub(super) rejected: Option<String>,
    pub(super) clear_request: bool,
    pub(super) crashed: Option<i32>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decide_exit(
    mode: &str,
    profile_id: Option<&str>,
    nonce: &str,
    ready: bool,
    status: i32,
    raw: Option<&[u8]>,
    profiles: &[ProfileEntry],
    history: &rpc::RequestHistory,
) -> ExitDecision {
    if status == protocol::SWITCH_EXIT {
        let Some(raw) = raw else {
            return ExitDecision {
                outcome: Outcome::Exit(70),
                rejected: Some("switch status without a request".to_string()),
                clear_request: false,
                crashed: None,
            };
        };
        return match parse_live_request(raw, mode, profile_id, nonce, profiles, history) {
            Ok(LiveRequest::Switch(request)) => ExitDecision {
                outcome: Outcome::Switch(request),
                rejected: None,
                clear_request: false,
                crashed: None,
            },
            Ok(LiveRequest::Action(envelope)) => ExitDecision {
                outcome: Outcome::Action(envelope),
                rejected: None,
                clear_request: false,
                crashed: None,
            },
            Err(err) => ExitDecision {
                outcome: Outcome::Exit(70),
                rejected: Some(err.0),
                clear_request: true,
                crashed: None,
            },
        };
    }
    let clear_request = raw.is_some();
    let rejected = clear_request.then(|| format!("request with child exit status {status}"));
    let mut crashed = None;
    let outcome = if !ready {
        Outcome::StartupFailure(format!("child exited before readiness (status {status})"))
    } else if status == 0 {
        Outcome::Quit
    } else if mode == CHOOSER_ID || mode == ONBOARDING_MODE {
        Outcome::StartupFailure(format!(
            "{mode} exited without a selection (status {status})"
        ))
    } else {
        let code = if status > 0 { status } else { 128 + (-status) };
        crashed = Some(code);
        Outcome::Exit(code)
    };
    ExitDecision {
        outcome,
        rejected,
        clear_request,
        crashed,
    }
}

impl Supervisor {
    pub(super) fn plan_for_route(&mut self, route: &Route) -> Result<SessionPlan, Refusal> {
        self.sync_view()?;
        let (_, profile_id) = route_parts(route);
        let profile = profile_id.as_ref().and_then(|id| {
            self.ctx
                .derived
                .profiles
                .iter()
                .find(|profile| &profile.id == id)
                .cloned()
        });
        let device_db = self.ctx.derived.device_db_path();
        let guest_passcode = if profile_id.as_deref() == Some(domain::GUEST_PROFILE_ID) {
            Some(guest_passcode_env(&device_db)?)
        } else {
            None
        };
        let kiosk_gate = match profile_id.as_deref() {
            Some(id) if id != domain::GUEST_PROFILE_ID => Some(kiosk_gate_env(&device_db, id)?),
            _ => None,
        };
        Ok(SessionPlan {
            nonce: protocol::random_hex(16)?,
            profile,
            guest_passcode,
            kiosk_gate,
            display: self.display_env_for_plan(),
        })
    }

    pub(super) fn issue_plan(&mut self, route: &Route) -> Result<SessionPlan, Refusal> {
        if let Route::Profile(id) = route {
            if id != domain::GUEST_PROFILE_ID {
                let started_at = now_iso();
                let mut device = crate::device::Device::open(&self.base.device_db_path())?;
                let sequence = device.mark_profile_started(id, &started_at)?;
                if let Some(profile) = self.ctx.derived.profiles.iter_mut().find(|p| p.id == *id) {
                    profile.last_used_seq = sequence;
                    profile.last_used_at = Some(started_at.clone());
                }
                let users = device.users()?;
                self.publish_catalog(&users, self.allow_guest, self.allow_self_signup)?;
            }
        }
        self.plan_for_route(route)
    }

    pub(super) fn terminate_child(child: &mut ChildHandle, grace: Duration) {
        if child.child.try_wait().ok().flatten().is_some() {
            return;
        }
        let _ = sys::kill(child.child.id() as i32, libc::SIGTERM);
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if child.child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        let _ = child.child.kill();
        let _ = child.child.wait();
    }
}

pub(super) fn signed_status(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(0))
}

#[cfg(test)]
mod tests;
