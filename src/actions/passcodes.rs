use super::{ActionContext, ActionError, ActionOutcome, RouteHint};
use crate::device::Device;
use crate::domain;
use crate::error::Refusal;
use crate::protocol::{ActionEnvelope, ActionRequest};

pub(super) fn set_passcode(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &mut Device,
) -> Result<ActionOutcome, ActionError> {
    let actor_id = envelope.source().to_string();
    if actor_id == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile has no passcode".to_string(),
        ));
    }
    let user = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    let passcode = request.passcode.as_deref();
    let clear = request.clear_passcode.unwrap_or(false);
    let require_login = request.require_for_login;
    let require_kiosk = request.require_for_kiosk;

    if passcode.is_some() && clear {
        return Err(ActionError::Refused(
            "a passcode cannot be set and cleared at once".to_string(),
        ));
    }
    if clear && (require_login == Some(true) || require_kiosk == Some(true)) {
        return Err(ActionError::Refused(
            "clearing the passcode resets both requirement flags".to_string(),
        ));
    }
    if passcode.is_none() && !clear && require_login.is_none() && require_kiosk.is_none() {
        return Err(ActionError::Refused(
            "no passcode change was requested".to_string(),
        ));
    }
    if clear && user.is_admin() {
        return Err(ActionError::Refused(
            "an admin passcode cannot be cleared".to_string(),
        ));
    }

    let material = passcode.is_some() || clear;
    let has_hash = !clear && (passcode.is_some() || user.passcode_hash.is_some());
    let effective_login = if clear {
        false
    } else {
        require_login.unwrap_or(user.require_for_login)
    };
    let effective_kiosk = if clear {
        false
    } else {
        require_kiosk.unwrap_or(user.require_for_kiosk)
    };
    if user.is_admin() && !effective_login {
        return Err(ActionError::Refused(
            "an admin must require a login passcode".to_string(),
        ));
    }
    if effective_kiosk && !has_hash {
        return Err(ActionError::Refused(
            "requiring a passcode for kiosk exit needs a passcode".to_string(),
        ));
    }
    if effective_login && !has_hash && !user.must_set_password {
        return Err(ActionError::Refused(
            "requiring a login passcode needs a passcode".to_string(),
        ));
    }
    if !material
        && effective_login == user.require_for_login
        && effective_kiosk == user.require_for_kiosk
    {
        return Err(ActionError::Refused(
            "the passcode state would not change".to_string(),
        ));
    }

    let committed = device.update_passcode(
        &user.id,
        &crate::device::PasscodeUpdate {
            passcode,
            clear,
            require_for_login: require_login,
            require_for_kiosk: require_kiosk,
        },
    )?;
    // The catalog and bundle are regenerated before the relaunch, so the
    // screen re-reads the committed flags and hasPasscode.
    Ok(ActionOutcome {
        route: RouteHint::Profile(committed.id),
        rebuild: true,
        cleanup: Vec::new(),
    })
}

pub(super) fn reset_guest_passcode(
    envelope: &ActionEnvelope,
    device: &mut Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    let actor_id = envelope.source().to_string();
    if actor_id == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile cannot reset the Guest passcode".to_string(),
        ));
    }
    let actor = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    if !actor.is_admin() {
        return Err(ActionError::Refused(
            "only an admin may reset the Guest passcode".to_string(),
        ));
    }
    match device.update_device_settings(
        &actor.id,
        crate::domain::SCOPE_GLOBAL_PRIVILEGED,
        &crate::device::DeviceSettingsUpdate {
            settings: &[],
            enforced: None,
            unset_keys: &[],
            guest_passcode: Some(crate::passcode::DEFAULT_GUEST_PASSCODE),
            summary: "Reset the Guest passcode to the factory code",
        },
        context.now,
    ) {
        Ok(_) => Ok(ActionOutcome {
            route: RouteHint::Profile(actor.id),
            rebuild: true,
            cleanup: Vec::new(),
        }),
        Err(Refusal(message)) => Err(ActionError::Refused(message)),
    }
}
