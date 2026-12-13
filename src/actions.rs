//! Authorization and execution of `nitropie.session-request` actions.
//!
//! The supervisor validates the wire envelope in `protocol`; this module owns
//! the policy: who may do what, which flags gate it, and the destructive
//! effects (profile directories, the Guest tree, the device database and the
//! factory reset). It is a pure-ish boundary: everything it needs is in
//! `ActionContext`, so the tests drive it with a scripted command runner.

use crate::device::{Device, UserRow};
use crate::domain::SettingValue;
use crate::error::Refusal;
use crate::protocol::{Action, ActionEnvelope};
use crate::system_ops::CommandRunner;
use std::path::{Path, PathBuf};

#[cfg(test)]
use crate::domain;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteHint {
    Chooser,
    Onboarding,
    Profile(String),
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub route: RouteHint,
    /// The user/profile set and the derived files must be rebuilt before the
    /// next child starts.
    pub rebuild: bool,
    /// Session-user-owned paths the caller must remove through the confined
    /// remover.
    pub cleanup: Vec<PathBuf>,
}

#[derive(Debug)]
pub enum ActionError {
    /// A user error (wrong passcode, disabled feature, ...). The session stays
    /// usable and shows the message.
    Refused(String),
    /// An infrastructure failure; the supervisor refuses the request.
    Fatal(Refusal),
}

impl From<Refusal> for ActionError {
    fn from(err: Refusal) -> Self {
        ActionError::Fatal(err)
    }
}

pub struct ActionContext<'a> {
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
}

/// The single login-authority predicate shared by `select-profile` and the
/// legacy switch request. A kiosk-only hash (no login requirement) and a
/// first-login profile (`must_set_password`) do not gate entry; a profile that
/// requires a login passcode does.
pub fn entry_requires_passcode(user: &UserRow) -> bool {
    user.require_for_login && !user.must_set_password
}

pub fn perform(
    envelope: &ActionEnvelope,
    live_source: &str,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    if envelope.source() != live_source {
        return Err(ActionError::Fatal(Refusal(
            "session request source does not match the live child".to_string(),
        )));
    }
    let device_path = Device::path_for(context.session_root);
    let mut device = Device::open(&device_path)?;
    let request = &envelope.request;
    match envelope.action {
        Action::SelectProfile => profiles::select_profile(request, &device),
        Action::SelectGuest => profiles::select_guest(&device, context),
        Action::CreateAdmin => profiles::create_admin(request, &mut device, context),
        Action::CreateUser => profiles::create_user(request, &mut device, context),
        Action::Logout => profiles::logout(envelope, request, &device, context),
        Action::UpdateProfile => profiles::update_profile(envelope, request, &mut device),
        Action::DeleteUser => profiles::delete_user(envelope, request, &mut device, context),
        Action::UpdateUserRole => profiles::update_user_role(envelope, request, &mut device),
        Action::UpdateDeviceSettings => {
            device_settings::update_device_settings(envelope, request, &mut device, context)
        }
        Action::RollbackDeviceSettings => {
            device_settings::rollback_device_settings(envelope, request, &mut device, context)
        }
        Action::FactoryReset => {
            factory_reset::factory_reset(envelope, request, device, context, device_path)
        }
        Action::SetPasscode => passcodes::set_passcode(envelope, request, &mut device),
        Action::ResetGuestPasscode => {
            passcodes::reset_guest_passcode(envelope, &mut device, context)
        }
        Action::Power => power::power(envelope, request, &device, context),
    }
}

mod device_settings;
mod factory_reset;
mod passcodes;
mod power;
mod profiles;

#[cfg(test)]
mod tests;
