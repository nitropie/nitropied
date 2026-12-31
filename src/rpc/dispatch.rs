use super::auth::{
    authorize, authorize_device_settings, authorize_display, authorize_display_admin,
    authorize_hardware, check_live_identity, LiveAuthority, PeerCred, SessionTrust,
};
use super::wire::{
    BluetoothAction, DeviceRevision, DeviceSetting, DeviceSettingsAction, DeviceSettingsHeadResult,
    DeviceSettingsRevisionsResult, DeviceSettingsScopeResult, Op, ProfileSummary, RpcRequest,
    RpcResponse, WifiAction,
};
use crate::actions;
use crate::actions::ActionContext;
use crate::actions::ActionError;
use crate::actions::ActionOutcome;
use crate::device;
use crate::domain::SettingValue;
use crate::error::Refusal;
use crate::protocol;
use crate::protocol::Action;
use crate::system_ops::CommandRunner;
use std::collections::HashSet;
use std::path::Path;

mod display;

/// Hard cap on request IDs retained for one live session nonce. When the
/// session reaches the cap, new request IDs are refused until restart instead
/// of evicting a still-valid ID.
pub const MAX_SESSION_REQUEST_IDS: usize = 4096;

/// The replay decision for an incoming request ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestReplay {
    Fresh,
    Duplicate,
    Full,
}

/// Consumed request IDs scoped to the active live session nonce, plus the
/// durable last request ID loaded from `session-state.json`.
#[derive(Debug, Default)]
pub struct RequestHistory {
    last_request_id: Option<String>,
    session_nonce: Option<String>,
    request_ids: HashSet<String>,
}

impl RequestHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn adopt_last_request_id(&mut self, request_id: Option<String>) {
        self.last_request_id = request_id;
    }

    pub(crate) fn last_request_id(&self) -> Option<&str> {
        self.last_request_id.as_deref()
    }

    pub(crate) fn begin_session(&mut self, nonce: &str) {
        self.session_nonce = Some(nonce.to_string());
        self.request_ids.clear();
    }

    pub(crate) fn end_session(&mut self) {
        self.session_nonce = None;
        self.request_ids.clear();
    }

    fn contains(&self, nonce: &str, request_id: &str) -> bool {
        self.last_request_id.as_deref() == Some(request_id)
            || (self.session_nonce.as_deref() == Some(nonce)
                && self.request_ids.contains(request_id))
    }

    pub(crate) fn check(&self, nonce: &str, request_id: &str) -> RequestReplay {
        if self.contains(nonce, request_id) {
            return RequestReplay::Duplicate;
        }
        if self.session_nonce.as_deref() == Some(nonce)
            && self.request_ids.len() >= MAX_SESSION_REQUEST_IDS
        {
            return RequestReplay::Full;
        }
        RequestReplay::Fresh
    }

    pub(crate) fn accept(&mut self, nonce: &str, request_id: &str) -> RequestReplay {
        match self.check(nonce, request_id) {
            RequestReplay::Fresh => {}
            replay => return replay,
        }
        if self.session_nonce.as_deref() != Some(nonce) {
            self.session_nonce = Some(nonce.to_string());
            self.request_ids.clear();
        }
        self.request_ids.insert(request_id.to_string());
        RequestReplay::Fresh
    }

    pub(crate) fn mark_last_request_id(&mut self, request_id: &str) {
        self.last_request_id = Some(request_id.to_string());
    }
}

/// Everything an RPC action needs that is not the wire request: the live
/// device database and the paths the action may touch. The daemon builds this
/// from its derived configuration; the tests build it from a temporary fixture.
pub struct LiveContext<'a> {
    pub device_db: &'a Path,
    pub session_root: &'a Path,
    pub runtime_root: &'a Path,
    pub profiles_root: &'a Path,
    pub backup_root: &'a Path,
    pub seed_defaults: &'a [SettingValue],
    pub settings_policy: &'a [SettingValue],
    pub runner: &'a dyn CommandRunner,
    pub now: &'a str,
    pub bluetooth: &'a dyn crate::bluetooth::BluetoothControl,
    pub wifi: &'a dyn crate::wifi::WifiControl,
    pub display: &'a dyn crate::display::DisplayControl,
}

/// The result of one authorized request. `Applied` tells the supervisor to
/// rebuild the derived view in place before it sends the reply.
pub enum Dispatched {
    Reply {
        response: RpcResponse,
        /// The operator reset changes user flags, so the catalog must be
        /// republished even though no live child sent the call.
        refresh: bool,
    },
    Applied {
        response: RpcResponse,
        action: Action,
        outcome: ActionOutcome,
    },
}

/// Authorizes and executes one request against one temporary or live state.
/// This is the single policy entry point shared by the daemon and the socket
/// tests; it never restarts a child.
pub fn dispatch(
    cred: &PeerCred,
    request: &RpcRequest,
    trust: &SessionTrust,
    live: &LiveAuthority,
    history: &mut RequestHistory,
    context: &LiveContext<'_>,
) -> Result<Dispatched, Refusal> {
    let op = match request.op() {
        Ok(op) => op,
        Err(err) => {
            return Ok(Dispatched::Reply {
                response: RpcResponse::refused(&request.request_id, err.0),
                refresh: false,
            })
        }
    };
    if let Op::Bluetooth(action) = op {
        return match authorize_hardware(cred, trust, live, request, context.device_db) {
            Ok(()) => Ok(Dispatched::Reply {
                response: bluetooth_response(request, action, context.bluetooth),
                refresh: false,
            }),
            Err(err) => Ok(Dispatched::Reply {
                response: RpcResponse::refused(&request.request_id, err.0),
                refresh: false,
            }),
        };
    }
    if let Op::Wifi(action) = op {
        return match authorize_hardware(cred, trust, live, request, context.device_db) {
            Ok(()) => Ok(Dispatched::Reply {
                response: wifi_response(request, action, context.wifi),
                refresh: false,
            }),
            Err(err) => Ok(Dispatched::Reply {
                response: RpcResponse::refused(&request.request_id, err.0),
                refresh: false,
            }),
        };
    }
    if let Op::Display(action) = op {
        let authorized = if action.mutates() {
            authorize_display_admin(cred, trust, live, request, context.device_db)
        } else {
            authorize_display(cred, trust).map(|()| String::new())
        };
        return Ok(Dispatched::Reply {
            response: match authorized {
                Ok(actor) => {
                    display::response(request, action, context.display, &actor, context.now)
                }
                Err(err) => RpcResponse::refused(&request.request_id, err.0),
            },
            refresh: false,
        });
    }
    if let Op::DeviceSettings(action) = op {
        return match authorize_device_settings(cred, trust, live, request, context.device_db) {
            Ok(scope) => Ok(Dispatched::Reply {
                response: device_settings_response(request, action, &scope, context.device_db)?,
                refresh: false,
            }),
            Err(err) => Ok(Dispatched::Reply {
                response: RpcResponse::refused(&request.request_id, err.0),
                refresh: false,
            }),
        };
    }
    if let Err(err) = authorize(cred, trust, live, op) {
        return Ok(Dispatched::Reply {
            response: RpcResponse::refused(&request.request_id, err.0),
            refresh: false,
        });
    }
    match op {
        Op::SessionStatus => Ok(Dispatched::Reply {
            response: RpcResponse::ok(
                &request.request_id,
                serde_json::json!({
                    "live": live.pid.is_some(),
                    "pid": live.pid,
                    "source": live.source.clone(),
                }),
            ),
            refresh: false,
        }),
        Op::ProfileList => Ok(Dispatched::Reply {
            response: profile_list_response(request, context.device_db)?,
            refresh: false,
        }),
        Op::ProfilePasswordReset => {
            let (response, refresh) = profile_password_reset_response(request, context.device_db)?;
            Ok(Dispatched::Reply { response, refresh })
        }
        Op::Subscribe => Ok(Dispatched::Reply {
            response: RpcResponse::refused(
                &request.request_id,
                "subscribe is authorized on the persistent connection path".to_string(),
            ),
            refresh: false,
        }),
        Op::Bluetooth(_) => Ok(Dispatched::Reply {
            response: RpcResponse::refused(
                &request.request_id,
                "the Bluetooth action needs the hardware channel".to_string(),
            ),
            refresh: false,
        }),
        Op::Wifi(_) => Ok(Dispatched::Reply {
            response: RpcResponse::refused(
                &request.request_id,
                "the Wi-Fi action needs the hardware channel".to_string(),
            ),
            refresh: false,
        }),
        Op::Display(_) => Ok(Dispatched::Reply {
            response: RpcResponse::refused(
                &request.request_id,
                "the display action is served before this branch".to_string(),
            ),
            refresh: false,
        }),
        Op::DeviceSettings(_) => Ok(Dispatched::Reply {
            response: RpcResponse::refused(
                &request.request_id,
                "the device-settings action is served before this branch".to_string(),
            ),
            refresh: false,
        }),
        Op::Live(action) => match execute_live_action(action, request, live, history, context)? {
            LiveExecution::Applied { result, outcome } => Ok(Dispatched::Applied {
                response: RpcResponse::ok(&request.request_id, result),
                action,
                outcome,
            }),
            LiveExecution::Refused(message) => Ok(Dispatched::Reply {
                response: RpcResponse::refused(&request.request_id, message),
                refresh: false,
            }),
        },
    }
}

pub enum LiveExecution {
    Applied {
        result: serde_json::Value,
        outcome: ActionOutcome,
    },
    Refused(String),
}

/// Runs one moved action after the authority checks. The caller is responsible
/// for republishing the derived view (`Applied`); the action itself and its
/// result are committed here.
pub fn execute_live_action(
    action: Action,
    request: &RpcRequest,
    live: &LiveAuthority,
    history: &mut RequestHistory,
    context: &LiveContext<'_>,
) -> Result<LiveExecution, Refusal> {
    let source = request.source_profile_id.as_deref().unwrap_or("");
    if action == Action::DeleteUser {
        let target = request.payload.target_user_id.as_deref().unwrap_or("");
        if target == source {
            return Ok(LiveExecution::Refused(
                "self deletion is a session transition and must use the switch-request file"
                    .to_string(),
            ));
        }
    } else if !action.needs_socket() {
        return Ok(LiveExecution::Refused(
            "this action is a session transition and must use the switch-request file".to_string(),
        ));
    }
    if let Err(err) =
        check_live_identity(live, source, request.session_nonce.as_deref().unwrap_or(""))
    {
        return Ok(LiveExecution::Refused(err.0));
    }
    let envelope = match protocol::validate_action(request.into_action_request(action)) {
        Ok(envelope) => envelope,
        Err(err) => return Ok(LiveExecution::Refused(err.0)),
    };
    let nonce = request.session_nonce.as_deref().unwrap_or("");
    match history.accept(nonce, &request.request_id) {
        RequestReplay::Fresh => {}
        RequestReplay::Duplicate => {
            return Ok(LiveExecution::Refused(
                "rpc requestId was already consumed".to_string(),
            ))
        }
        RequestReplay::Full => {
            return Ok(LiveExecution::Refused(
                "session request history is full; restart the session to accept new requests"
                    .to_string(),
            ))
        }
    }
    let live_source = envelope.source().to_string();
    let action_context = ActionContext {
        session_root: context.session_root,
        runtime_root: context.runtime_root,
        profiles_root: context.profiles_root,
        backup_root: context.backup_root,
        seed_defaults: context.seed_defaults,
        settings_policy: context.settings_policy,
        runner: context.runner,
        now: context.now,
        bluetooth: context.bluetooth,
        wifi: context.wifi,
    };
    match actions::perform(&envelope, &live_source, &action_context) {
        Ok(outcome) => {
            let result = action_result(action, request, context.device_db)?;
            Ok(LiveExecution::Applied { result, outcome })
        }
        Err(ActionError::Refused(message)) => Ok(LiveExecution::Refused(message)),
        Err(ActionError::Fatal(err)) => Err(err),
    }
}

/// A strict D-Bus object path: `/`-prefixed, no empty, `.` or `..` segments,
/// no trailing slash and only `[A-Za-z0-9_]` in each segment.
pub fn is_valid_device_path(path: &str) -> bool {
    if path.len() < 2 || !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path.split('/').skip(1).all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn bluetooth_response(
    request: &RpcRequest,
    action: BluetoothAction,
    control: &dyn crate::bluetooth::BluetoothControl,
) -> RpcResponse {
    use crate::bluetooth::BluetoothCommand;
    let command = match action {
        BluetoothAction::Snapshot => {
            return RpcResponse::ok(
                &request.request_id,
                serde_json::json!({"snapshot": control.snapshot()}),
            )
        }
        BluetoothAction::SetPowered => match request.payload.powered {
            Some(powered) => BluetoothCommand::SetPowered(powered),
            None => {
                return RpcResponse::refused(
                    &request.request_id,
                    "bluetooth-set-powered needs a powered flag".to_string(),
                )
            }
        },
        BluetoothAction::SetPairingEnabled => match request.payload.enabled {
            Some(enabled) => BluetoothCommand::SetPairingEnabled(enabled),
            None => {
                return RpcResponse::refused(
                    &request.request_id,
                    "bluetooth-set-pairing-enabled needs an enabled flag".to_string(),
                )
            }
        },
        BluetoothAction::StartDiscovery => BluetoothCommand::StartDiscovery,
        BluetoothAction::StopDiscovery => BluetoothCommand::StopDiscovery,
        BluetoothAction::Pair
        | BluetoothAction::Connect
        | BluetoothAction::Disconnect
        | BluetoothAction::Forget => match request.payload.device_path.as_deref() {
            Some(path) if is_valid_device_path(path) => match action {
                BluetoothAction::Pair => BluetoothCommand::Pair(path.to_string()),
                BluetoothAction::Connect => BluetoothCommand::Connect(path.to_string()),
                BluetoothAction::Disconnect => BluetoothCommand::Disconnect(path.to_string()),
                _ => BluetoothCommand::Forget(path.to_string()),
            },
            Some(path) => {
                return RpcResponse::refused(
                    &request.request_id,
                    format!("invalid Bluetooth device path {path:?}"),
                )
            }
            None => {
                return RpcResponse::refused(
                    &request.request_id,
                    "the Bluetooth action needs a devicePath".to_string(),
                )
            }
        },
    };
    match control.try_command(command) {
        Ok(()) => RpcResponse::ok(&request.request_id, serde_json::json!({"accepted": true})),
        Err(error) => RpcResponse::refused(&request.request_id, error),
    }
}

fn wifi_ssid(value: Option<&str>) -> Option<Vec<u8>> {
    let bytes = value?.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return None;
    }
    Some(bytes.to_vec())
}

fn wifi_response(
    request: &RpcRequest,
    action: WifiAction,
    control: &dyn crate::wifi::WifiControl,
) -> RpcResponse {
    use crate::wifi::WifiCommand;
    let command = match action {
        WifiAction::Snapshot => {
            return RpcResponse::ok(
                &request.request_id,
                serde_json::json!({"snapshot": control.snapshot()}),
            )
        }
        WifiAction::SetPowered => match request.payload.powered {
            Some(powered) => WifiCommand::SetPowered(powered),
            None => {
                return RpcResponse::refused(
                    &request.request_id,
                    "wifi-set-powered needs a powered flag".to_string(),
                )
            }
        },
        WifiAction::StartScan => WifiCommand::StartScan,
        WifiAction::Connect => match wifi_ssid(request.payload.ssid.as_deref()) {
            Some(ssid) => WifiCommand::Connect { ssid },
            None => {
                return RpcResponse::refused(
                    &request.request_id,
                    "the Wi-Fi SSID must be 1..=32 bytes".to_string(),
                )
            }
        },
        WifiAction::ConnectWithPassword => {
            let Some(ssid) = wifi_ssid(request.payload.ssid.as_deref()) else {
                return RpcResponse::refused(
                    &request.request_id,
                    "the Wi-Fi SSID must be 1..=32 bytes".to_string(),
                );
            };
            let Some(passphrase) = request.payload.passphrase.clone() else {
                return RpcResponse::refused(
                    &request.request_id,
                    "wifi-connect-with-password needs a passphrase".to_string(),
                );
            };
            WifiCommand::ConnectWithPassword { ssid, passphrase }
        }
        WifiAction::Disconnect => WifiCommand::Disconnect,
        WifiAction::Forget => match wifi_ssid(request.payload.ssid.as_deref()) {
            Some(ssid) => WifiCommand::Forget { ssid },
            None => {
                return RpcResponse::refused(
                    &request.request_id,
                    "the Wi-Fi SSID must be 1..=32 bytes".to_string(),
                )
            }
        },
    };
    match control.try_command(command) {
        Ok(()) => RpcResponse::ok(&request.request_id, serde_json::json!({"accepted": true})),
        Err(error) => RpcResponse::refused(&request.request_id, error),
    }
}

fn profile_list_response(request: &RpcRequest, device_db: &Path) -> Result<RpcResponse, Refusal> {
    let profiles = profile_list(device_db, request.payload.name.as_deref())?;
    Ok(RpcResponse::ok(
        &request.request_id,
        serde_json::json!({"profiles": profiles}),
    ))
}

/// The non-secret projection of every profile, optionally filtered by a
/// case-insensitive display-name substring.
pub fn profile_list(device_db: &Path, query: Option<&str>) -> Result<Vec<ProfileSummary>, Refusal> {
    let device = device::Device::open(device_db)?;
    let query = query.unwrap_or("").trim().to_lowercase();
    Ok(device
        .users()?
        .iter()
        .map(ProfileSummary::from)
        .filter(|profile| query.is_empty() || profile.display_name.to_lowercase().contains(&query))
        .collect())
}

fn device_settings_head_response(
    request: &RpcRequest,
    scope: &str,
    revision: Option<DeviceRevision>,
) -> Result<RpcResponse, Refusal> {
    match revision {
        Some(revision) => {
            let result = serde_json::to_value(DeviceSettingsHeadResult {
                scope: scope.to_string(),
                revision,
            })
            .map_err(|err| Refusal(format!("cannot serialize the device-settings head: {err}")))?;
            Ok(RpcResponse::ok(&request.request_id, result))
        }
        None => Ok(RpcResponse::refused(
            &request.request_id,
            format!("the {scope} scope has no head"),
        )),
    }
}

fn device_settings_response(
    request: &RpcRequest,
    action: DeviceSettingsAction,
    scope: &str,
    device_db: &Path,
) -> Result<RpcResponse, Refusal> {
    let device = crate::device::Device::open(device_db)?;
    if action == DeviceSettingsAction::Head {
        return match device.head_revision_optional(scope)? {
            Some(revision) => {
                device_settings_head_response(request, scope, Some(DeviceRevision::from(&revision)))
            }
            None => device_settings_head_response(request, scope, None),
        };
    }
    let result = match action {
        DeviceSettingsAction::Scope => {
            let settings: Vec<DeviceSetting> = device
                .settings(scope)?
                .iter()
                .filter(|row| row.key != "GuestPasscodeHash")
                .map(DeviceSetting::from)
                .collect();
            serde_json::to_value(DeviceSettingsScopeResult {
                scope: scope.to_string(),
                settings,
            })
            .map_err(|err| Refusal(format!("cannot serialize the device-settings scope: {err}")))?
        }
        DeviceSettingsAction::Revisions => {
            let mut revisions: Vec<DeviceRevision> = device
                .all_revisions()?
                .iter()
                .filter(|row| row.scope == scope)
                .map(DeviceRevision::from)
                .collect();
            revisions.sort_by_key(|left| std::cmp::Reverse(left.id));
            serde_json::to_value(DeviceSettingsRevisionsResult {
                scope: scope.to_string(),
                revisions,
            })
            .map_err(|err| {
                Refusal(format!(
                    "cannot serialize the device-settings revisions: {err}"
                ))
            })?
        }
        DeviceSettingsAction::Head => unreachable!("the head action returns above"),
    };
    Ok(RpcResponse::ok(&request.request_id, result))
}

fn profile_password_reset_response(
    request: &RpcRequest,
    device_db: &Path,
) -> Result<(RpcResponse, bool), Refusal> {
    let target = match request.payload.target_user_id.as_deref() {
        Some(target) if crate::domain::is_uuid4(target) => target.to_string(),
        Some(_) => {
            return Ok((
                RpcResponse::refused(
                    &request.request_id,
                    "profile password reset targets a canonical UUIDv4".to_string(),
                ),
                false,
            ))
        }
        None => {
            return Ok((
                RpcResponse::refused(
                    &request.request_id,
                    "profile password reset needs a profile id".to_string(),
                ),
                false,
            ))
        }
    };
    match profile_password_reset(device_db, &target) {
        Ok(Some(user)) => Ok((
            RpcResponse::ok(&request.request_id, serde_json::json!({"profile": user})),
            true,
        )),
        Ok(None) => Ok((
            RpcResponse::refused(&request.request_id, "no such profile".to_string()),
            false,
        )),
        Err(err) => Ok((RpcResponse::refused(&request.request_id, err.0), false)),
    }
}

/// The break-glass reset against one database. `None` means no such profile.
pub fn profile_password_reset(
    device_db: &Path,
    target: &str,
) -> Result<Option<ProfileSummary>, Refusal> {
    let mut device = device::Device::open(device_db)?;
    if device.user_by_id(target)?.is_none() {
        return Ok(None);
    }
    match device.reset_password(target) {
        Ok(_) => Ok(device
            .user_by_id(target)?
            .as_ref()
            .map(ProfileSummary::from)),
        Err(err) => Err(err),
    }
}

fn action_result(
    action: Action,
    request: &RpcRequest,
    device_db: &Path,
) -> Result<serde_json::Value, Refusal> {
    match action {
        Action::UpdateProfile | Action::SetPasscode | Action::UpdateUserRole => {
            let id = if action == Action::UpdateUserRole {
                request.payload.target_user_id.as_deref().unwrap_or("")
            } else {
                request.source_profile_id.as_deref().unwrap_or("")
            };
            let device = device::Device::open(device_db)?;
            let user = device.user_by_id(id)?.ok_or_else(|| {
                Refusal("the committed profile is missing after the action".to_string())
            })?;
            let summary = ProfileSummary::from(&user);
            if action == Action::SetPasscode {
                // The live child needs the verifier to update its own gate
                // without a relaunch. This never reaches nitropiectl: the peer
                // pid check admits only the running child.
                Ok(serde_json::json!({
                    "profile": summary,
                    "gates": {
                        "requireForLogin": user.require_for_login,
                        "requireForKiosk": user.require_for_kiosk,
                        "hasPasscode": user.passcode_hash.is_some(),
                        "passcodeHash": user.passcode_hash,
                    }
                }))
            } else {
                Ok(serde_json::json!({"profile": summary}))
            }
        }
        Action::DeleteUser => Ok(serde_json::json!({
            "deletedProfileId": request.payload.target_user_id,
        })),
        Action::UpdateDeviceSettings
        | Action::RollbackDeviceSettings
        | Action::ResetGuestPasscode => {
            let scope = if action == Action::ResetGuestPasscode {
                crate::domain::SCOPE_GLOBAL_PRIVILEGED
            } else {
                request.payload.scope.as_deref().unwrap_or("")
            };
            let device = device::Device::open(device_db)?;
            let head = device.head_revision(scope)?;
            Ok(serde_json::json!({"scope": scope, "revisionId": head.id}))
        }
        _ => Ok(serde_json::json!({})),
    }
}

#[cfg(test)]
mod tests;
