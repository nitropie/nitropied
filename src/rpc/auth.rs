use super::wire::{Op, RpcRequest, Topic};
use crate::error::Refusal;
use std::path::Path;

/// The kernel-provided identity of a connected client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
}

/// The daemon, the session user and the configured session cgroup. Built once
/// at startup; every socket authorization uses this one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTrust {
    pub daemon_uid: u32,
    pub session_uid: u32,
    pub session_cgroup: Option<String>,
}

impl SessionTrust {
    pub fn new(daemon_uid: u32, session_uid: Option<u32>, session_cgroup: Option<String>) -> Self {
        Self {
            daemon_uid,
            session_uid: session_uid.unwrap_or(daemon_uid),
            session_cgroup: session_cgroup.or_else(read_own_cgroup),
        }
    }

    pub fn legacy(daemon_uid: u32) -> Self {
        Self::new(daemon_uid, None, None)
    }

    fn allows_uid(&self, uid: u32) -> bool {
        uid == 0 || uid == self.daemon_uid || uid == self.session_uid
    }
}

/// The live session the daemon is currently supervising. `None` between
/// children: no profile mutation can be authorized then.
#[derive(PartialEq, Eq, Debug, Clone, Default)]
pub struct LiveAuthority {
    pub pid: Option<i32>,
    pub source: Option<String>,
    pub nonce: Option<String>,
}

/// Who may call what. The uid gate is the same trust the request file already
/// has; profile mutations additionally require the live child itself, and the
/// operator surface is closed to processes inside the configured session
/// cgroup.
pub fn authorize(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    op: Op,
) -> Result<(), Refusal> {
    authorize_with_cgroup(
        cred,
        trust,
        live,
        op,
        peer_in_service_cgroup(cred.pid, trust.session_cgroup.as_deref()),
    )
}

fn authorize_with_cgroup(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    op: Op,
    peer_inside_session: bool,
) -> Result<(), Refusal> {
    if !trust.allows_uid(cred.uid) {
        return Err(Refusal(
            "rpc peer uid is not the daemon user, the session user or root".to_string(),
        ));
    }
    if op == Op::Subscribe {
        // The supervisor authorizes a subscription with the device database in
        // hand and keeps the connection open afterwards; dispatch never serves
        // it as a one-shot reply.
        return Err(Refusal(
            "subscribe is authorized on the persistent connection path".to_string(),
        ));
    }
    if op.is_operator() {
        if cred.uid == 0 {
            return Ok(());
        }
        if peer_inside_session {
            return Err(Refusal(
                "the operator surface is not available to processes inside the session service"
                    .to_string(),
            ));
        }
        return Ok(());
    }
    if cred.uid != trust.session_uid {
        return Err(Refusal("rpc peer uid is not the session user".to_string()));
    }
    if live.pid != Some(cred.pid) {
        return Err(Refusal(
            "rpc peer pid is not the live session child".to_string(),
        ));
    }
    Ok(())
}

/// The live-session half of the authority: the source and nonce the child was
/// started with. The pid is checked separately in `authorize`, because it is
/// the only part that a same-uid process cannot copy out of the child's
/// environment.
pub fn check_live_identity(live: &LiveAuthority, source: &str, nonce: &str) -> Result<(), Refusal> {
    if live.pid.is_none() {
        return Err(Refusal("no live session child is running".to_string()));
    }
    if live.source.as_deref().unwrap_or("") != source {
        return Err(Refusal(
            "rpc source does not match the live child".to_string(),
        ));
    }
    if live.nonce.as_deref().unwrap_or("") != nonce {
        return Err(Refusal(
            "rpc nonce does not match the live child".to_string(),
        ));
    }
    Ok(())
}

/// Display status and resolution are read-only and describe the hardware, so
/// every profile may ask, including Guest, and so may the emulators and tools
/// the session starts. Only the uid gate applies: the daemon user, the session
/// user and root.
pub fn authorize_display(cred: &PeerCred, trust: &SessionTrust) -> Result<(), Refusal> {
    if trust.allows_uid(cred.uid) {
        Ok(())
    } else {
        Err(Refusal(
            "rpc peer uid is not the daemon user, the session user or root".to_string(),
        ))
    }
}

fn device_settings_scope(request: &RpcRequest) -> Result<&str, Refusal> {
    let scope = request
        .payload
        .scope
        .as_deref()
        .ok_or_else(|| Refusal("device-settings requires a scope".to_string()))?;
    if !crate::domain::SCOPES.contains(&scope) {
        return Err(Refusal("unknown device-settings scope".to_string()));
    }
    Ok(scope)
}

/// The topics of a `subscribe` request, validated and deduplicated. An empty
/// list or an unknown topic is refused, never silently narrowed.
pub fn requested_topics(request: &RpcRequest) -> Result<Vec<Topic>, Refusal> {
    let names = request.payload.topics.as_deref().unwrap_or(&[]);
    if names.is_empty() {
        return Err(Refusal("subscribe needs at least one topic".to_string()));
    }
    let mut topics: Vec<Topic> = Vec::with_capacity(names.len());
    for name in names {
        let topic = Topic::parse(name)
            .ok_or_else(|| Refusal(format!("unknown subscription topic {name:?}")))?;
        if !topics.contains(&topic) {
            topics.push(topic);
        }
    }
    Ok(topics)
}

/// Who may stream hardware snapshots. The live child is admitted only for a
/// source that can hold a session (the chooser, onboarding, or a profile that
/// exists in the device database); Guest, unknown ids, emulator children and
/// wrong-pid peers inside the configured session cgroup are refused. An
/// operator outside the configured session cgroup, or root, may subscribe from
/// anywhere.
pub fn authorize_hardware(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
) -> Result<(), Refusal> {
    authorize_hardware_with_cgroup(
        cred,
        trust,
        live,
        request,
        device_db,
        peer_in_service_cgroup(cred.pid, trust.session_cgroup.as_deref()),
    )
}

fn authorize_hardware_with_cgroup(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
    peer_inside_session: bool,
) -> Result<(), Refusal> {
    if !trust.allows_uid(cred.uid) {
        return Err(Refusal(
            "rpc peer uid is not the daemon user, the session user or root".to_string(),
        ));
    }
    if cred.uid == 0 {
        return Ok(());
    }
    if !peer_inside_session {
        return Ok(());
    }
    if cred.uid != trust.session_uid {
        return Err(Refusal("rpc peer uid is not the session user".to_string()));
    }
    if live.pid != Some(cred.pid) {
        return Err(Refusal(
            "rpc peer pid is not the live session child".to_string(),
        ));
    }
    let source = request.source_profile_id.as_deref().unwrap_or("");
    check_live_identity(live, source, request.session_nonce.as_deref().unwrap_or(""))?;
    if source == crate::domain::GUEST_PROFILE_ID {
        return Err(Refusal(
            "the Guest profile may not use hardware services".to_string(),
        ));
    }
    if source == crate::protocol::CHOOSER_SOURCE || source == crate::protocol::ONBOARDING_SOURCE {
        return Ok(());
    }
    let device = crate::device::Device::open(device_db)?;
    if device.user_by_id(source)?.is_none() {
        return Err(Refusal(
            "the hardware source is not a permanent profile".to_string(),
        ));
    }
    Ok(())
}

/// The permanent profile behind a request from inside the session cgroup: the
/// peer is the live session child, its identity checks out, and the source is
/// not Guest, the chooser or onboarding. `action` completes "may not ..." and
/// `subject` names the source in the unknown-profile refusal.
fn session_profile(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
    (action, subject): (&str, &str),
) -> Result<crate::device::UserRow, Refusal> {
    if cred.uid != trust.session_uid {
        return Err(Refusal("rpc peer uid is not the session user".to_string()));
    }
    if live.pid.is_none() {
        return Err(Refusal("no live session child is running".to_string()));
    }
    if live.pid != Some(cred.pid) {
        return Err(Refusal(
            "rpc peer pid is not the live session child".to_string(),
        ));
    }
    let source = request.source_profile_id.as_deref().unwrap_or("");
    check_live_identity(live, source, request.session_nonce.as_deref().unwrap_or(""))?;
    if source == crate::domain::GUEST_PROFILE_ID {
        return Err(Refusal(format!("the Guest profile may not {action}")));
    }
    if source == crate::protocol::CHOOSER_SOURCE {
        return Err(Refusal(format!("the chooser may not {action}")));
    }
    if source == crate::protocol::ONBOARDING_SOURCE {
        return Err(Refusal(format!("onboarding may not {action}")));
    }
    let device = crate::device::Device::open(device_db)?;
    let user = device
        .user_by_id(source)?
        .ok_or_else(|| Refusal(format!("the {subject} source is not a permanent profile")))?;
    Ok(user)
}

pub(super) fn authorize_device_settings_with_cgroup(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
    peer_inside_service: bool,
) -> Result<String, Refusal> {
    if !trust.allows_uid(cred.uid) {
        return Err(Refusal(
            "rpc peer uid is not the daemon user, the session user or root".to_string(),
        ));
    }
    if cred.uid == 0 {
        return device_settings_scope(request).map(str::to_string);
    }
    if !peer_inside_service {
        return device_settings_scope(request).map(str::to_string);
    }
    let user = session_profile(
        cred,
        trust,
        live,
        request,
        device_db,
        ("read device settings", "device-settings"),
    )?;
    let scope = device_settings_scope(request)?;
    if scope != crate::domain::SCOPE_GLOBAL_UNPRIVILEGED && !user.is_admin() {
        return Err(Refusal(
            "the profile role may not read this device-settings scope".to_string(),
        ));
    }
    Ok(scope.to_string())
}

/// The mutating display operations are admin-only. Root and operators outside
/// the session cgroup are the `operator`; the live session child must be a
/// permanent admin profile, whose id is the actor.
pub fn authorize_display_admin(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
) -> Result<String, Refusal> {
    authorize_display_admin_with_cgroup(
        cred,
        trust,
        live,
        request,
        device_db,
        peer_in_service_cgroup(cred.pid, trust.session_cgroup.as_deref()),
    )
}

pub(super) fn authorize_display_admin_with_cgroup(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
    peer_inside_service: bool,
) -> Result<String, Refusal> {
    authorize_display(cred, trust)?;
    if cred.uid == 0 || !peer_inside_service {
        return Ok(crate::device::ACTOR_OPERATOR.to_string());
    }
    let user = session_profile(
        cred,
        trust,
        live,
        request,
        device_db,
        ("change the display", "display"),
    )?;
    if !user.is_admin() {
        return Err(Refusal(
            "only an admin profile may change the display".to_string(),
        ));
    }
    Ok(user.id)
}

/// The live child may read the unprivileged scope for any permanent profile;
/// the privileged and defaults scopes require the admin role. Operators outside
/// the configured session cgroup and root read every scope.
pub fn authorize_device_settings(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
) -> Result<String, Refusal> {
    authorize_device_settings_with_cgroup(
        cred,
        trust,
        live,
        request,
        device_db,
        peer_in_service_cgroup(cred.pid, trust.session_cgroup.as_deref()),
    )
}

pub fn authorize_subscribe(
    cred: &PeerCred,
    trust: &SessionTrust,
    live: &LiveAuthority,
    request: &RpcRequest,
    device_db: &Path,
) -> Result<Vec<Topic>, Refusal> {
    let topics = requested_topics(request)?;
    if topics.iter().all(|topic| *topic == Topic::Display) {
        authorize_display(cred, trust)?;
    } else {
        authorize_hardware(cred, trust, live, request, device_db)?;
    }
    Ok(topics)
}

/// True when the peer's cgroup is the configured session cgroup or below it.
/// That defaults to the daemon's own cgroup only in legacy single-process mode.
/// Emulators and the ES-DE child share that cgroup; an SSH login lives in a
/// separate scope. An unreadable cgroup is treated as inside, so the failure
/// direction never opens the operator surface.
pub fn peer_in_service_cgroup(pid: i32, session_cgroup: Option<&str>) -> bool {
    let Some(session) = session_cgroup else {
        return true;
    };
    match std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        Ok(text) => cgroup_text_is_inside(&text, session).unwrap_or(true),
        Err(_) => true,
    }
}

/// The pure cgroup-v2 containment test over one `/proc/<pid>/cgroup` text. A
/// missing v2 line or an unreadable session scope is unknown and treated as
/// inside by the callers.
pub fn cgroup_text_is_inside(text: &str, session: &str) -> Option<bool> {
    text.lines().find_map(|line| {
        line.strip_prefix("0::")
            .map(|peer| cgroup_is_inside(session, peer.trim()))
    })
}

/// Path containment on segment boundaries: `/a/b` contains `/a/b/c` but not
/// `/a/bc`. The root cgroup contains every cgroup.
pub fn cgroup_is_inside(own: &str, peer: &str) -> bool {
    own == "/" || peer == own || peer.starts_with(&format!("{own}/"))
}

pub fn read_own_cgroup() -> Option<String> {
    read_cgroup_path("/proc/self/cgroup")
}

fn read_cgroup_path(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|rest| rest.trim().to_string())
}

// ---------------------------------------------------------------- framing

#[cfg(test)]
mod tests;
