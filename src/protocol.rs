//! Durable session files, the switch request and the readiness handshake.

use crate::domain;
use crate::error::{refuse, Refusal};
use crate::layout::{LAST_FILE, NOTICE_FILE, REQUEST_FILE, STATE_FILE};
use crate::paths;
use crate::sys;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const STATE_SCHEMA: &str = "nitropie.profile-session-state";
pub const LAST_SCHEMA: &str = "nitropie.profile-last";
pub const NOTICE_SCHEMA: &str = "nitropie.profile-session-notice";
pub const REQUEST_SCHEMA: &str = "nitropie.profile-switch-request";
pub const ACTION_SCHEMA: &str = "nitropie.session-request";
pub const VERSION: u32 = 1;
pub const SWITCH_EXIT: i32 = 42;
pub const MAX_REQUEST_BYTES: usize = 4096;
pub const MAX_READY_BYTES: usize = 256;
/// The session process's maximum wait for any daemon runner call. Factory
/// reset hardware cleanup reserves its reply/persistence margin inside this.
pub const RUNNER_CALL_DEADLINE: Duration = Duration::from_secs(30);
pub const PHASES: [&str; 6] = [
    "stopped",
    "starting",
    "running",
    "switching",
    "chooser",
    "onboarding",
];

/// The action vocabulary of `nitropie.session-request`. The chooser/onboarding
/// client emits one of these instead of the older switch request; the supervisor
/// accepts both on the same channel.
pub const ACTIONS: [&str; 14] = [
    "select-profile",
    "select-guest",
    "create-admin",
    "create-user",
    "logout",
    "delete-user",
    "factory-reset",
    "power",
    "set-passcode",
    "update-profile",
    "update-device-settings",
    "rollback-device-settings",
    "update-user-role",
    "reset-guest-passcode",
];
pub const POWER_ACTIONS: [&str; 3] = ["reboot", "poweroff", "suspend"];
pub const CHOOSER_SOURCE: &str = "chooser";
pub const ONBOARDING_SOURCE: &str = "onboarding";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionState {
    pub schema: String,
    pub version: u32,
    pub phase: String,
    pub active: Option<String>,
    pub target: Option<String>,
    pub nonce: Option<String>,
    #[serde(rename = "lastRequestId")]
    pub last_request_id: Option<String>,
    #[serde(rename = "bootId")]
    pub boot_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastProfile {
    pub schema: String,
    pub version: u32,
    #[serde(rename = "profileId")]
    pub profile_id: String,
    #[serde(rename = "committedAt")]
    pub committed_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchRequest {
    pub schema: String,
    pub version: u32,
    #[serde(rename = "sessionNonce")]
    pub session_nonce: String,
    #[serde(rename = "sourceProfileId")]
    pub source_profile_id: String,
    #[serde(rename = "targetProfileId")]
    pub target_profile_id: String,
    #[serde(rename = "requestId")]
    pub request_id: String,
    pub idle: bool,
    pub flush: BTreeMap<String, String>,
}

/// The action vocabulary of `nitropie.session-request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    SelectProfile,
    SelectGuest,
    CreateAdmin,
    CreateUser,
    Logout,
    DeleteUser,
    FactoryReset,
    Power,
    SetPasscode,
    UpdateProfile,
    UpdateDeviceSettings,
    RollbackDeviceSettings,
    UpdateUserRole,
    ResetGuestPasscode,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::SelectProfile => "select-profile",
            Action::SelectGuest => "select-guest",
            Action::CreateAdmin => "create-admin",
            Action::CreateUser => "create-user",
            Action::Logout => "logout",
            Action::DeleteUser => "delete-user",
            Action::FactoryReset => "factory-reset",
            Action::Power => "power",
            Action::SetPasscode => "set-passcode",
            Action::UpdateProfile => "update-profile",
            Action::UpdateDeviceSettings => "update-device-settings",
            Action::RollbackDeviceSettings => "rollback-device-settings",
            Action::UpdateUserRole => "update-user-role",
            Action::ResetGuestPasscode => "reset-guest-passcode",
        }
    }

    /// Actions that mutate the live session and are served over the socket.
    /// `delete-user` is deliberately absent: a self deletion is a transition.
    pub fn needs_socket(self) -> bool {
        matches!(
            self,
            Action::SetPasscode
                | Action::UpdateProfile
                | Action::UpdateDeviceSettings
                | Action::RollbackDeviceSettings
                | Action::UpdateUserRole
                | Action::ResetGuestPasscode
        )
    }

    pub fn parse(value: &str) -> Option<Self> {
        ACTIONS.iter().position(|name| *name == value).map(|index| {
            [
                Action::SelectProfile,
                Action::SelectGuest,
                Action::CreateAdmin,
                Action::CreateUser,
                Action::Logout,
                Action::DeleteUser,
                Action::FactoryReset,
                Action::Power,
                Action::SetPasscode,
                Action::UpdateProfile,
                Action::UpdateDeviceSettings,
                Action::RollbackDeviceSettings,
                Action::UpdateUserRole,
                Action::ResetGuestPasscode,
            ][index]
        })
    }
}

/// The wire form of an action request. Every field is optional in serde terms so
/// one struct can carry all actions; `validate` below enforces which fields each
/// action requires and which must be absent.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionRequest {
    pub schema: String,
    pub version: u32,
    pub request_id: String,
    pub session_nonce: String,
    pub action: String,
    #[serde(default)]
    pub source_profile_id: Option<String>,
    #[serde(default)]
    pub target_user_id: Option<String>,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub passcode: Option<String>,
    #[serde(default)]
    pub clear_passcode: Option<bool>,
    #[serde(default)]
    pub require_for_login: Option<bool>,
    #[serde(default)]
    pub require_for_kiosk: Option<bool>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub settings: Option<Vec<crate::domain::SettingValue>>,
    #[serde(default)]
    pub enforced: Option<bool>,
    #[serde(default)]
    pub unset_keys: Option<Vec<String>>,
    #[serde(default)]
    pub guest_passcode: Option<String>,
    #[serde(default)]
    pub target_revision_id: Option<i64>,
    #[serde(default)]
    pub power_action: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// The owned passcode fields are scrubbed when the request is dropped, whether
/// validation refused it or the action completed. See `sys::zeroize_volatile`
/// for the limits of the guarantee.
impl Drop for ActionRequest {
    fn drop(&mut self) {
        sys::scrub_optional_string(&mut self.passcode);
        sys::scrub_optional_string(&mut self.guest_passcode);
    }
}

#[derive(Debug, Clone)]
pub struct ActionEnvelope {
    pub action: Action,
    pub request: ActionRequest,
}

impl ActionEnvelope {
    pub fn source(&self) -> &str {
        self.request.source_profile_id.as_deref().unwrap_or("")
    }
}

fn valid_setting_key(key: &str) -> bool {
    !key.is_empty() && key.chars().count() <= 128 && !key.chars().any(char::is_control)
}

fn valid_summary(summary: &str) -> bool {
    let count = summary.chars().count();
    (1..=120).contains(&count) && !summary.chars().any(char::is_control)
}

fn valid_setting_value(setting: &crate::domain::SettingValue) -> Result<(), Refusal> {
    if !valid_setting_key(&setting.name) {
        return refuse("session request setting name is invalid");
    }
    match setting.kind.as_str() {
        "bool" => {
            if setting.value != "true" && setting.value != "false" {
                return refuse(format!(
                    "session request setting {:?} is not a boolean",
                    setting.name
                ));
            }
        }
        "int" => {
            setting.value.parse::<i64>().map_err(|_| {
                Refusal(format!(
                    "session request setting {:?} is not an integer",
                    setting.name
                ))
            })?;
        }
        "float" => {
            let value = setting.value.parse::<f64>().map_err(|_| {
                Refusal(format!(
                    "session request setting {:?} is not a float",
                    setting.name
                ))
            })?;
            if !value.is_finite() {
                return refuse(format!(
                    "session request setting {:?} is not finite",
                    setting.name
                ));
            }
        }
        "string" => {
            if setting.value.chars().any(char::is_control) {
                return refuse(format!(
                    "session request setting {:?} contains a control character",
                    setting.name
                ));
            }
        }
        other => {
            return refuse(format!(
                "session request setting {:?} has unsupported type {other:?}",
                setting.name
            ))
        }
    }
    Ok(())
}

/// Validates the common envelope and the per-action field set. A rejected
/// request is the caller's error: the supervisor reports it and stays usable.
pub fn validate_action(request: ActionRequest) -> Result<ActionEnvelope, Refusal> {
    validate_session_headers(&request)?;
    let action = parse_action(&request)?;
    let source = request
        .source_profile_id
        .as_deref()
        .ok_or_else(|| Refusal("session request has no sourceProfileId".to_string()))?;
    let (source_is_chooser, source_is_onboarding, source_is_profile) = classify_source(source)?;
    validate_common_fields(&request)?;
    validate_field_allowances(&request, action)?;
    validate_setting_payloads(&request)?;

    match action {
        Action::SelectProfile => validate_select_profile(&request, source_is_chooser)?,
        Action::SelectGuest => validate_select_guest(&request, source_is_chooser)?,
        Action::CreateAdmin => validate_create_admin(&request, source_is_onboarding)?,
        Action::CreateUser => validate_create_user(&request, source_is_chooser)?,
        Action::Logout => validate_logout(&request, source, source_is_profile)?,
        Action::UpdateProfile => validate_update_profile(&request, source, source_is_profile)?,
        Action::DeleteUser => validate_delete_user(&request, source, source_is_profile)?,
        Action::UpdateUserRole => validate_update_user_role(&request, source, source_is_profile)?,
        Action::ResetGuestPasscode => {
            validate_reset_guest_passcode(&request, source, source_is_profile)?
        }
        Action::FactoryReset => validate_factory_reset(&request, source, source_is_profile)?,
        Action::SetPasscode => validate_set_passcode(&request, source, source_is_profile)?,
        Action::UpdateDeviceSettings => {
            validate_update_device_settings(&request, source, source_is_profile)?
        }
        Action::RollbackDeviceSettings => {
            validate_rollback_device_settings(&request, source, source_is_profile)?
        }
        Action::Power => validate_power(&request)?,
    }

    Ok(ActionEnvelope { action, request })
}

fn require(field: &Option<String>, label: &str) -> Result<String, Refusal> {
    field
        .clone()
        .ok_or_else(|| Refusal(format!("session request {label} is required")))
}

fn forbidden(condition: bool, label: &str) -> Result<(), Refusal> {
    if condition {
        return refuse(format!(
            "session request field {label} is not valid for this action"
        ));
    }
    Ok(())
}

fn validate_session_headers(request: &ActionRequest) -> Result<(), Refusal> {
    if request.schema != ACTION_SCHEMA || request.version != VERSION {
        return refuse("session request schema or version mismatch");
    }
    if !is_hex32(&request.request_id) {
        return refuse("session request requestId is not a 32-hex value");
    }
    if !is_hex32(&request.session_nonce) {
        return refuse("session request nonce is not a 128-bit hex value");
    }
    Ok(())
}

fn parse_action(request: &ActionRequest) -> Result<Action, Refusal> {
    Action::parse(&request.action)
        .ok_or_else(|| Refusal(format!("unknown session action {:?}", request.action)))
}

fn classify_source(source: &str) -> Result<(bool, bool, bool), Refusal> {
    let source_is_chooser = source == CHOOSER_SOURCE;
    let source_is_onboarding = source == ONBOARDING_SOURCE;
    let source_is_profile = domain::is_uuid4(source);
    if !source_is_chooser && !source_is_onboarding && !source_is_profile {
        return refuse("session request sourceProfileId is not chooser, onboarding or a UUIDv4");
    }
    Ok((source_is_chooser, source_is_onboarding, source_is_profile))
}

fn validate_common_fields(request: &ActionRequest) -> Result<(), Refusal> {
    for (name, value) in [
        ("targetUserId", &request.target_user_id),
        ("actorUserId", &request.actor_user_id),
    ] {
        if let Some(value) = value {
            if !domain::is_uuid4(value) {
                return refuse(format!("session request {name} is not a canonical UUIDv4"));
            }
        }
    }
    if let Some(name) = &request.display_name {
        if !crate::domain::is_display_name(name) {
            return refuse("session request displayName is invalid");
        }
    }
    if let Some(avatar) = &request.avatar {
        if !crate::domain::is_avatar_id(avatar) {
            return refuse("session request avatar is invalid");
        }
    }
    if let Some(passcode) = &request.passcode {
        if !crate::passcode::is_valid_digits(passcode) {
            return refuse("session request passcode must be 6..=64 ASCII digits");
        }
    }
    Ok(())
}

fn validate_field_allowances(request: &ActionRequest, action: Action) -> Result<(), Refusal> {
    // The passcode controls belong to `set-passcode` only.
    if action != Action::UpdateUserRole {
        forbidden(request.role.is_some(), "role")?;
    }
    if action != Action::SetPasscode {
        forbidden(request.clear_passcode.is_some(), "clearPasscode")?;
        forbidden(request.require_for_login.is_some(), "requireForLogin")?;
        forbidden(request.require_for_kiosk.is_some(), "requireForKiosk")?;
    }

    let device_action = matches!(
        action,
        Action::UpdateDeviceSettings | Action::RollbackDeviceSettings
    );
    if action != Action::UpdateDeviceSettings {
        forbidden(request.enforced.is_some(), "enforced")?;
    }
    if !device_action {
        forbidden(request.scope.is_some(), "scope")?;
        forbidden(request.summary.is_some(), "summary")?;
        forbidden(request.settings.is_some(), "settings")?;
        forbidden(request.unset_keys.is_some(), "unsetKeys")?;
        forbidden(request.guest_passcode.is_some(), "guestPasscode")?;
        forbidden(request.target_revision_id.is_some(), "targetRevisionId")?;
    }
    Ok(())
}

fn validate_setting_payloads(request: &ActionRequest) -> Result<(), Refusal> {
    if let Some(scope) = &request.scope {
        if !crate::domain::SCOPES.contains(&scope.as_str()) {
            return refuse("session request scope is not a device settings scope");
        }
    }
    if let Some(summary) = &request.summary {
        if !valid_summary(summary) {
            return refuse("session request summary must be 1..=120 characters without controls");
        }
    }
    if let Some(settings) = &request.settings {
        let mut seen = std::collections::HashSet::new();
        for setting in settings {
            valid_setting_value(setting)?;
            if setting.name == "GuestPasscodeHash" {
                return refuse(
                    "session request settings cannot carry GuestPasscodeHash; use guestPasscode",
                );
            }
            if !seen.insert(setting.name.as_str()) {
                return refuse(format!(
                    "session request settings duplicate {:?}",
                    setting.name
                ));
            }
        }
    }
    if let Some(keys) = &request.unset_keys {
        let mut seen = std::collections::HashSet::new();
        for key in keys {
            if !valid_setting_key(key) {
                return refuse("session request unsetKeys contains an invalid key");
            }
            if !seen.insert(key.as_str()) {
                return refuse(format!("session request unsetKeys duplicates {key:?}"));
            }
        }
    }
    if let Some(passcode) = &request.guest_passcode {
        if !crate::passcode::is_valid_digits(passcode) {
            return refuse("session request guestPasscode must be 6..=64 ASCII digits");
        }
    }
    if let Some(id) = request.target_revision_id {
        if id <= 0 {
            return refuse("session request targetRevisionId must be a positive integer");
        }
    }
    Ok(())
}

fn validate_select_profile(
    request: &ActionRequest,
    source_is_chooser: bool,
) -> Result<(), Refusal> {
    if !source_is_chooser {
        return refuse("select-profile is only valid from the chooser");
    }
    require(&request.target_user_id, "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_select_guest(request: &ActionRequest, source_is_chooser: bool) -> Result<(), Refusal> {
    if !source_is_chooser {
        return refuse("select-guest is only valid from the chooser");
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.passcode.is_some(), "passcode")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_create_admin(
    request: &ActionRequest,
    source_is_onboarding: bool,
) -> Result<(), Refusal> {
    if !source_is_onboarding {
        return refuse("create-admin is only valid from onboarding");
    }
    require(&request.display_name, "displayName")?;
    require(&request.avatar, "avatar")?;
    require(&request.passcode, "passcode")?;
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_create_user(request: &ActionRequest, source_is_chooser: bool) -> Result<(), Refusal> {
    if !source_is_chooser {
        return refuse("create-user is only valid from the chooser");
    }
    require(&request.display_name, "displayName")?;
    require(&request.avatar, "avatar")?;
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_logout(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile {
        return refuse("logout is only valid from a profile session");
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    // The Guest exit passcode rides on logout; no other session may
    // carry one.
    if source != crate::domain::GUEST_PROFILE_ID {
        forbidden(request.passcode.is_some(), "passcode")?;
    }
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_update_profile(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    // The profile screen edits its own name and avatar; the supervisor
    // is the authority for the users row, the catalog projection and
    // the metadata seed.
    if !source_is_profile || source == crate::domain::GUEST_PROFILE_ID {
        return refuse("update-profile is only valid from a live permanent profile session");
    }
    if request.display_name.is_none() && request.avatar.is_none() {
        return refuse("update-profile needs displayName or avatar");
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.passcode.is_some(), "passcode")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_delete_user(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile {
        return refuse("delete-user is only valid from a profile session");
    }
    let target = require(&request.target_user_id, "targetUserId")?;
    let actor = request.actor_user_id.as_deref().unwrap_or(source);
    if actor != source {
        return refuse("delete-user actorUserId must match the live session");
    }
    let _ = target;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_update_user_role(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile || source == crate::domain::GUEST_PROFILE_ID {
        return refuse("update-user-role is only valid from a live permanent profile session");
    }
    let target = require(&request.target_user_id, "targetUserId")?;
    let actor = request.actor_user_id.as_deref().unwrap_or(source);
    if actor != source {
        return refuse("update-user-role actorUserId must match the live session");
    }
    let role = require(&request.role, "role")?;
    if role != crate::domain::ROLE_ADMIN && role != crate::domain::ROLE_USER {
        return refuse("session request role is not admin or user");
    }
    let _ = target;
    forbidden(request.passcode.is_some(), "passcode")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_reset_guest_passcode(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile || source == crate::domain::GUEST_PROFILE_ID {
        return refuse("reset-guest-passcode is only valid from a live permanent profile session");
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.passcode.is_some(), "passcode")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_factory_reset(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile {
        return refuse("factory-reset is only valid from a profile session");
    }
    let actor = request.actor_user_id.as_deref().unwrap_or(source);
    if actor != source {
        return refuse("factory-reset actorUserId must match the live session");
    }
    require(&request.passcode, "passcode")?;
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_set_passcode(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    // The first-login commit and the profile security screen are
    // self-only: the live permanent profile changes its own passcode
    // state. A chooser, onboarding or Guest source has no profile row.
    if !source_is_profile || source == crate::domain::GUEST_PROFILE_ID {
        return refuse("set-passcode is only valid from a live permanent profile session");
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_update_device_settings(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile || source == crate::domain::GUEST_PROFILE_ID {
        return refuse(
            "update-device-settings is only valid from a live permanent profile session",
        );
    }
    let scope = require(&request.scope, "scope")?;
    require(&request.summary, "summary")?;
    let has_settings = request
        .settings
        .as_ref()
        .map(|values| !values.is_empty())
        .unwrap_or(false);
    let has_unset = request
        .unset_keys
        .as_ref()
        .map(|keys| !keys.is_empty())
        .unwrap_or(false);
    let has_guest = request.guest_passcode.is_some();
    if request.enforced.is_some() && (scope != crate::domain::SCOPE_DEFAULTS || !has_settings) {
        return refuse("enforced requires settings in the defaults scope");
    }
    if !has_settings && !has_unset && !has_guest {
        return refuse("update-device-settings needs settings, unsetKeys or guestPasscode");
    }
    if has_guest && scope != crate::domain::SCOPE_GLOBAL_PRIVILEGED {
        return refuse("guestPasscode is only valid for global_privileged");
    }
    if let Some(settings) = &request.settings {
        for setting in settings {
            match scope.as_str() {
                crate::domain::SCOPE_GLOBAL_PRIVILEGED => {
                    let Some(expected) = crate::domain::privileged_setting_type(&setting.name)
                    else {
                        return refuse(format!(
                            "session request setting {:?} is not a writable privileged key",
                            setting.name
                        ));
                    };
                    if setting.kind != expected {
                        return refuse(format!(
                            "session request setting {:?} must be a {expected}",
                            setting.name
                        ));
                    }
                }
                crate::domain::SCOPE_GLOBAL_UNPRIVILEGED => {
                    if crate::domain::is_immutable_setting_key(&setting.name) {
                        return refuse(format!(
                            "session request setting {:?} is an appliance invariant",
                            setting.name
                        ));
                    }
                    if crate::domain::is_privileged_setting_key(&setting.name) {
                        return refuse(format!(
                            "session request setting {:?} is not valid for global_unprivileged",
                            setting.name
                        ));
                    }
                }
                crate::domain::SCOPE_DEFAULTS => {
                    if crate::domain::is_immutable_setting_key(&setting.name) {
                        return refuse(format!(
                            "session request setting {:?} is an appliance invariant",
                            setting.name
                        ));
                    }
                }
                _ => unreachable!("the scope was validated above"),
            }
        }
    }
    validate_update_device_settings_unset(request, &scope)?;
    if let (Some(settings), Some(keys)) = (&request.settings, &request.unset_keys) {
        for setting in settings {
            if keys.contains(&setting.name) {
                return refuse(format!(
                    "session request both sets and unsets {:?}",
                    setting.name
                ));
            }
        }
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.passcode.is_some(), "passcode")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_update_device_settings_unset(
    request: &ActionRequest,
    scope: &str,
) -> Result<(), Refusal> {
    if let Some(keys) = &request.unset_keys {
        for key in keys {
            if scope == crate::domain::SCOPE_GLOBAL_PRIVILEGED
                && crate::domain::is_privileged_setting_key(key)
            {
                return refuse(format!(
                    "session request unsetKeys cannot remove required privileged key {key:?}"
                ));
            }
            if scope != crate::domain::SCOPE_GLOBAL_PRIVILEGED
                && crate::domain::is_immutable_setting_key(key)
            {
                return refuse(format!(
                    "session request unsetKeys cannot remove appliance invariant {key:?}"
                ));
            }
            if scope == crate::domain::SCOPE_GLOBAL_UNPRIVILEGED
                && crate::domain::is_privileged_setting_key(key)
            {
                return refuse(format!(
                    "session request unsetKeys cannot remove privileged key {key:?} from global_unprivileged"
                ));
            }
        }
    }
    Ok(())
}

fn validate_rollback_device_settings(
    request: &ActionRequest,
    source: &str,
    source_is_profile: bool,
) -> Result<(), Refusal> {
    if !source_is_profile || source == crate::domain::GUEST_PROFILE_ID {
        return refuse(
            "rollback-device-settings is only valid from a live permanent profile session",
        );
    }
    require(&request.scope, "scope")?;
    if request.target_revision_id.is_none() {
        return refuse("rollback-device-settings needs targetRevisionId");
    }
    forbidden(request.settings.is_some(), "settings")?;
    forbidden(request.unset_keys.is_some(), "unsetKeys")?;
    forbidden(request.guest_passcode.is_some(), "guestPasscode")?;
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.passcode.is_some(), "passcode")?;
    forbidden(request.power_action.is_some(), "powerAction")?;
    Ok(())
}

fn validate_power(request: &ActionRequest) -> Result<(), Refusal> {
    // Power is valid from the chooser/onboarding (menu setting applies)
    // and from a permanent profile session (user/admin; Guest is denied
    // by the action handler). Kiosk is a session override owned by a
    // later slice, not a client-supplied field.
    let power = require(&request.power_action, "powerAction")?;
    if !POWER_ACTIONS.contains(&power.as_str()) {
        return refuse("session request powerAction is not recognised");
    }
    forbidden(request.target_user_id.is_some(), "targetUserId")?;
    forbidden(request.actor_user_id.is_some(), "actorUserId")?;
    forbidden(request.display_name.is_some(), "displayName")?;
    forbidden(request.avatar.is_some(), "avatar")?;
    forbidden(request.passcode.is_some(), "passcode")?;
    Ok(())
}

// ---------------------------------------------------------------- strict JSON

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value with unique object keys")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Strict(Value::Bool(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Strict(Value::Number(value.into())))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Strict(Value::Number(value.into())))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        match serde_json::Number::from_f64(value) {
            Some(number) => Ok(Strict(Value::Number(number))),
            None => Err(E::custom("non-finite number")),
        }
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Strict(Value::String(value.to_owned())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Strict(Value::String(value)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Strict(Value::Null))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        Strict::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = access.next_element::<Strict>()? {
            items.push(item.0);
        }
        Ok(Strict(Value::Array(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut map = Map::new();
        while let Some((key, value)) = access.next_entry::<String, Strict>()? {
            if map.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate JSON key {key:?}")));
            }
            map.insert(key, value.0);
        }
        Ok(Strict(Value::Object(map)))
    }
}

pub(crate) fn strict_json(raw: &[u8], label: &str) -> Result<Value, Refusal> {
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    let value = Strict::deserialize(&mut deserializer)
        .map_err(|err| Refusal(format!("{label}: invalid JSON: {err}")))?;
    deserializer
        .end()
        .map_err(|err| Refusal(format!("{label}: trailing data: {err}")))?;
    if !value.0.is_object() {
        return refuse(format!("{label}: root must be a JSON object"));
    }
    Ok(value.0)
}

pub(crate) fn typed<T: serde::de::DeserializeOwned>(
    value: Value,
    label: &str,
) -> Result<T, Refusal> {
    serde_json::from_value(value).map_err(|err| Refusal(format!("{label}: {err}")))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn random_hex(bytes: usize) -> Result<String, Refusal> {
    let mut buffer = vec![0u8; bytes];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|err| Refusal(format!("cannot open /dev/urandom: {err}")))?;
    file.read_exact(&mut buffer)
        .map_err(|err| Refusal(format!("cannot read /dev/urandom: {err}")))?;
    Ok(hex(&buffer))
}

pub fn canonical(value: serde_json::Value) -> Vec<u8> {
    // serde_json's default map is a BTreeMap, so this is key-sorted like the
    // Python canonical writer, plus the trailing newline.
    let mut text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    text.into_bytes()
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<(), Refusal> {
    let parent = path
        .parent()
        .ok_or_else(|| Refusal(format!("path has no parent: {}", path.display())))?;
    paths::assert_no_symlinks(parent)?;
    if let Ok(st) = sys::lstat(path) {
        if sys::is_symlink(st.st_mode) {
            return refuse(format!(
                "symlink refused at destination: {}",
                path.display()
            ));
        }
    }
    let name = path
        .file_name()
        .ok_or_else(|| Refusal(format!("path has no file name: {}", path.display())))?
        .to_string_lossy()
        .to_string();
    let suffix = random_hex(8)?;
    let tmp = parent.join(format!(".{name}.{suffix}"));
    let fd = sys::open_create_exclusive(&tmp, mode)
        .map_err(|err| Refusal(format!("cannot create {}: {err}", tmp.display())))?;
    let mut offset = 0;
    while offset < data.len() {
        match sys::write_fd(fd, &data[offset..]) {
            Ok(0) => {
                sys::close(fd);
                let _ = sys::unlink(&tmp);
                return refuse("short write while publishing state");
            }
            Ok(written) => offset += written,
            Err(err) => {
                sys::close(fd);
                let _ = sys::unlink(&tmp);
                return refuse(format!("cannot write {}: {err}", tmp.display()));
            }
        }
    }
    if let Err(err) = sys::fsync(fd) {
        sys::close(fd);
        let _ = sys::unlink(&tmp);
        return refuse(format!("cannot fsync {}: {err}", tmp.display()));
    }
    sys::close(fd);
    if let Err(err) = sys::rename(&tmp, path) {
        let _ = sys::unlink(&tmp);
        return refuse(format!("cannot publish {}: {err}", path.display()));
    }
    sys::fsync_dir(parent).map_err(|err| Refusal(format!("cannot fsync directory: {err}")))?;
    Ok(())
}

pub fn write_state(
    session_root: &Path,
    phase: &str,
    active: Option<&str>,
    target: Option<&str>,
    nonce: Option<&str>,
    last_request_id: Option<&str>,
    boot_id: &str,
) -> Result<(), Refusal> {
    let payload = json!({
        "schema": STATE_SCHEMA,
        "version": VERSION,
        "phase": phase,
        "active": active,
        "target": target,
        "nonce": nonce,
        "lastRequestId": last_request_id,
        "bootId": boot_id,
    });
    atomic_write(&session_root.join(STATE_FILE), &canonical(payload), 0o640)
}

pub fn write_last(
    session_root: &Path,
    profile_id: &str,
    committed_at: &str,
) -> Result<(), Refusal> {
    let payload = json!({
        "schema": LAST_SCHEMA,
        "version": VERSION,
        "profileId": profile_id,
        "committedAt": committed_at,
    });
    atomic_write(&session_root.join(LAST_FILE), &canonical(payload), 0o640)
}

pub fn write_notice(
    session_root: &Path,
    kind: &str,
    profile_id: Option<&str>,
    message: &str,
    at: &str,
) -> Result<(), Refusal> {
    let payload = json!({
        "schema": NOTICE_SCHEMA,
        "version": VERSION,
        "kind": kind,
        "profileId": profile_id,
        "message": message,
        "at": at,
    });
    atomic_write(&session_root.join(NOTICE_FILE), &canonical(payload), 0o640)
}

pub fn read_state(session_root: &Path) -> Result<Option<SessionState>, Refusal> {
    let path = session_root.join(STATE_FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let raw = paths::read_regular_file(&path, "session-state")?;
    let value = strict_json(&raw, "session-state")?;
    let state: SessionState = typed(value, "session-state")?;
    if state.schema != STATE_SCHEMA || state.version != VERSION {
        return refuse("session-state schema or version mismatch");
    }
    if !PHASES.contains(&state.phase.as_str()) {
        return refuse("session-state phase is not recognised");
    }
    for (name, value) in [("active", &state.active), ("target", &state.target)] {
        if let Some(text) = value {
            if !domain::is_uuid(text) {
                return refuse(format!("session-state {name} is not a profile id"));
            }
        }
    }
    if let Some(nonce) = &state.nonce {
        if !is_hex32(nonce) {
            return refuse("session-state nonce is not a 128-bit hex value");
        }
    }
    if let Some(request_id) = &state.last_request_id {
        if !is_hex32(request_id) {
            return refuse("session-state lastRequestId is not a 32-hex value");
        }
    }
    if state.boot_id.is_empty() {
        return refuse("session-state bootId is missing");
    }
    Ok(Some(state))
}

pub fn read_last(session_root: &Path) -> Result<Option<LastProfile>, Refusal> {
    let path = session_root.join(LAST_FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let raw = paths::read_regular_file(&path, "last-profile")?;
    let value = strict_json(&raw, "last-profile")?;
    let last: LastProfile = typed(value, "last-profile")?;
    if last.schema != LAST_SCHEMA || last.version != VERSION {
        return refuse("last-profile schema or version mismatch");
    }
    if !domain::is_uuid4(&last.profile_id) {
        return refuse("last-profile profileId is not a canonical UUIDv4");
    }
    if last.committed_at.is_empty() {
        return refuse("last-profile committedAt is missing");
    }
    Ok(Some(last))
}

pub fn is_hex32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn request_path(session_root: &Path) -> PathBuf {
    session_root.join(REQUEST_FILE)
}

pub fn remove_request(session_root: &Path) {
    let _ = sys::unlink(&request_path(session_root));
}

pub fn request_present(session_root: &Path) -> bool {
    std::fs::symlink_metadata(request_path(session_root)).is_ok()
}

/// Opens the request with O_NOFOLLOW and validates the file metadata before
/// reading a single byte.
pub fn read_request_file(session_root: &Path) -> Result<Vec<u8>, Refusal> {
    let path = request_path(session_root);
    let fd = sys::open_read_no_follow(&path)
        .map_err(|err| Refusal(format!("switch request cannot be opened: {err}")))?;
    let st = match sys::fstat(fd) {
        Ok(st) => st,
        Err(err) => {
            sys::close(fd);
            return refuse(format!("cannot stat switch request: {err}"));
        }
    };
    if !sys::is_regular(st.st_mode) {
        sys::close(fd);
        return refuse("switch request is not a regular file");
    }
    if st.st_uid != sys::geteuid() {
        sys::close(fd);
        return refuse("switch request owner is not the service user");
    }
    if st.st_size as usize > MAX_REQUEST_BYTES {
        sys::close(fd);
        return refuse("switch request exceeds the size limit");
    }
    let mut data = Vec::with_capacity(st.st_size as usize);
    let mut buffer = [0u8; 512];
    loop {
        match sys::read_fd(fd, &mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                data.extend_from_slice(&buffer[..count]);
                if data.len() > MAX_REQUEST_BYTES {
                    sys::close(fd);
                    return refuse("switch request exceeds the size limit");
                }
            }
            Err(err) => {
                sys::close(fd);
                return refuse(format!("cannot read switch request: {err}"));
            }
        }
    }
    sys::close(fd);
    Ok(data)
}

pub fn parse_ready(line: &[u8], nonce: &str, expected_id: &str) -> bool {
    if line.len() > MAX_READY_BYTES || !line.ends_with(b"\n") {
        return false;
    }
    let body = &line[..line.len() - 1];
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(_) => return false,
    };
    let parts: Vec<&str> = text.split(' ').collect();
    parts.len() == 3 && parts[0] == "READY" && parts[1] == nonce && parts[2] == expected_id
}

#[cfg(test)]
mod tests;
