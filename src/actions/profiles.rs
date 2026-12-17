use super::{entry_requires_passcode, ActionContext, ActionError, ActionOutcome, RouteHint};
use crate::device::Device;
use crate::domain;
use crate::error::Refusal;
use crate::protocol::{ActionEnvelope, ActionRequest};

pub(super) fn select_profile(
    request: &ActionRequest,
    device: &Device,
) -> Result<ActionOutcome, ActionError> {
    let target = request
        .target_user_id
        .as_deref()
        .expect("protocol requires targetUserId");
    if target == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile is selected with select-guest".to_string(),
        ));
    }
    let user = device
        .user_by_id(target)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    if entry_requires_passcode(&user) {
        let Some(hash) = user.passcode_hash.as_deref() else {
            return Err(ActionError::Refused(
                "this profile requires a login passcode but none is set".to_string(),
            ));
        };
        let supplied = request.passcode.as_deref().unwrap_or("");
        if !crate::passcode::verify(hash, supplied) {
            return Err(ActionError::Refused("wrong passcode".to_string()));
        }
    }
    Ok(ActionOutcome {
        route: RouteHint::Profile(user.id),
        rebuild: false,
        cleanup: Vec::new(),
    })
}

pub(super) fn select_guest(
    device: &Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    if !device.bool_setting("global_privileged", "EnableGuestProfile")? {
        return Err(ActionError::Refused(
            "Guest mode is disabled on this device".to_string(),
        ));
    }
    Ok(ActionOutcome {
        route: RouteHint::Profile(domain::GUEST_PROFILE_ID.to_string()),
        rebuild: true,
        cleanup: vec![context.runtime_root.join("guest")],
    })
}

pub(super) fn create_admin(
    request: &ActionRequest,
    device: &mut Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    if device.user_count()? != 0 {
        return Err(ActionError::Refused(
            "this device already has a profile".to_string(),
        ));
    }
    let display_name = request
        .display_name
        .as_deref()
        .expect("protocol requires displayName");
    let avatar = request.avatar.as_deref().expect("protocol requires avatar");
    let passcode = request
        .passcode
        .as_deref()
        .expect("protocol requires passcode");
    let user = device.create_admin(display_name, avatar, passcode, context.now)?;
    Ok(ActionOutcome {
        route: RouteHint::Profile(user.id),
        rebuild: true,
        cleanup: Vec::new(),
    })
}

pub(super) fn create_user(
    request: &ActionRequest,
    device: &mut Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    if !device.bool_setting("global_privileged", "AllowSelfSignup")? {
        return Err(ActionError::Refused(
            "self-signup is disabled on this device".to_string(),
        ));
    }
    let display_name = request
        .display_name
        .as_deref()
        .expect("protocol requires displayName");
    let avatar = request.avatar.as_deref().expect("protocol requires avatar");
    let user = device.create_user(
        display_name,
        avatar,
        request.passcode.as_deref(),
        context.now,
    )?;
    Ok(ActionOutcome {
        route: RouteHint::Profile(user.id),
        rebuild: true,
        cleanup: Vec::new(),
    })
}

pub(super) fn logout(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    if envelope.source() == domain::GUEST_PROFILE_ID {
        // The live database is the authority: a required Guest passcode
        // must verify before anything is wiped. A refusal leaves the
        // Guest tree untouched and the supervisor relaunches Guest.
        let required = device.bool_setting("global_privileged", "GuestRequirePasscode")?;
        if required {
            let hash = device
                .settings("global_privileged")?
                .into_iter()
                .find(|row| row.key == "GuestPasscodeHash" && row.value_type == "string")
                .map(|row| row.value_text)
                .ok_or_else(|| {
                    ActionError::Refused("the Guest passcode is not configured".to_string())
                })?;
            let supplied = request.passcode.as_deref().unwrap_or("");
            if supplied.is_empty() {
                return Err(ActionError::Refused(
                    "the Guest passcode is required".to_string(),
                ));
            }
            if !crate::passcode::verify(&hash, supplied) {
                return Err(ActionError::Refused("wrong passcode".to_string()));
            }
        }
    } else if request.passcode.is_some() {
        return Err(ActionError::Refused(
            "a logout passcode is only valid for Guest".to_string(),
        ));
    }
    Ok(ActionOutcome {
        route: RouteHint::Chooser,
        // Never rebuild on logout: a refresh would rebind Guest and
        // recreate the tree that was just wiped.
        rebuild: false,
        cleanup: if envelope.source() == domain::GUEST_PROFILE_ID {
            vec![context.runtime_root.join("guest")]
        } else {
            Vec::new()
        },
    })
}

pub(super) fn update_profile(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &mut Device,
) -> Result<ActionOutcome, ActionError> {
    let actor_id = envelope.source().to_string();
    if actor_id == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile cannot edit a profile".to_string(),
        ));
    }
    let user = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    let committed = match device.update_profile(
        &user.id,
        request.display_name.as_deref(),
        request.avatar.as_deref(),
    ) {
        Ok(row) => row,
        Err(Refusal(message)) => return Err(ActionError::Refused(message)),
    };
    // The refresh regenerates the catalog (displayName/avatar) and the
    // settings bundle metadata seed before the same profile relaunches.
    Ok(ActionOutcome {
        route: RouteHint::Profile(committed.id),
        rebuild: true,
        cleanup: Vec::new(),
    })
}

pub(super) fn delete_user(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &mut Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    let target = request
        .target_user_id
        .as_deref()
        .expect("protocol requires targetUserId");
    if target == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile is not a deletable profile".to_string(),
        ));
    }
    let actor_id = envelope.source().to_string();
    let actor = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    // An admin confirms a deletion with the shared passcode. A user has
    // no re-authentication step and may not supply one.
    if actor.is_admin() {
        let Some(hash) = actor.passcode_hash.as_deref() else {
            return Err(ActionError::Refused(
                "the admin has no passcode to confirm the deletion".to_string(),
            ));
        };
        let supplied = request.passcode.as_deref().unwrap_or("");
        if supplied.is_empty() {
            return Err(ActionError::Refused(
                "the admin passcode is required".to_string(),
            ));
        }
        if !crate::passcode::verify(hash, supplied) {
            return Err(ActionError::Refused("wrong passcode".to_string()));
        }
    } else if request.passcode.is_some() {
        return Err(ActionError::Refused(
            "only an admin may re-authenticate a deletion".to_string(),
        ));
    }
    if let Err(Refusal(message)) = device.delete_user(&actor_id, target, context.now) {
        return Err(match message {
            message
                if message == format!("no profile matches {actor_id:?}")
                    || message == format!("no profile matches {target:?}") =>
            {
                ActionError::Refused("no such profile".to_string())
            }
            message
                if message == "a user may only delete their own profile"
                    || message == "the last admin profile cannot be deleted" =>
            {
                ActionError::Refused(message)
            }
            message => ActionError::Fatal(Refusal(message)),
        });
    }
    let cleanup = Vec::new();
    let remaining = device.user_count()?;
    let route = if remaining == 0 {
        RouteHint::Onboarding
    } else if target == actor_id {
        RouteHint::Chooser
    } else {
        RouteHint::Profile(actor_id)
    };
    Ok(ActionOutcome {
        route,
        rebuild: true,
        cleanup,
    })
}

pub(super) fn update_user_role(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &mut Device,
) -> Result<ActionOutcome, ActionError> {
    let target = request
        .target_user_id
        .as_deref()
        .expect("protocol requires targetUserId");
    let role = request.role.as_deref().expect("protocol requires role");
    if target == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile has no permanent role".to_string(),
        ));
    }
    let actor_id = envelope.source().to_string();
    let actor = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    if !actor.is_admin() {
        return Err(ActionError::Refused(
            "only an admin may change a profile role".to_string(),
        ));
    }
    let target_user = device
        .user_by_id(target)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    if target_user.role == role {
        return Err(ActionError::Refused(
            "the profile already has that role".to_string(),
        ));
    }
    if target_user.is_admin() && role == crate::domain::ROLE_USER && device.admin_count()? <= 1 {
        return Err(ActionError::Refused(
            "the last admin profile cannot be demoted".to_string(),
        ));
    }
    device.set_role(&actor_id, target, role)?;
    Ok(ActionOutcome {
        route: RouteHint::Profile(actor_id),
        rebuild: true,
        cleanup: Vec::new(),
    })
}
