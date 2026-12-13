use super::{ActionContext, ActionError, ActionOutcome, RouteHint};
use crate::device::{Device, UserRow};
use crate::domain;
use crate::error::Refusal;
use crate::protocol::{ActionEnvelope, ActionRequest};

fn authorize_device_scope(actor: &UserRow, scope: &str) -> Result<(), ActionError> {
    match scope {
        crate::domain::SCOPE_GLOBAL_UNPRIVILEGED => Ok(()),
        crate::domain::SCOPE_GLOBAL_PRIVILEGED | crate::domain::SCOPE_DEFAULTS => {
            if actor.is_admin() {
                Ok(())
            } else {
                Err(ActionError::Refused(
                    "only an admin may change this device settings scope".to_string(),
                ))
            }
        }
        _ => Err(ActionError::Refused(format!(
            "unknown device settings scope {scope:?}"
        ))),
    }
}

pub(super) fn update_device_settings(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &mut Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    let actor_id = envelope.source().to_string();
    if actor_id == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile cannot change device settings".to_string(),
        ));
    }
    let actor = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    let scope = request.scope.as_deref().expect("protocol requires scope");
    authorize_device_scope(&actor, scope)?;
    let summary = request
        .summary
        .as_deref()
        .expect("protocol requires summary");
    let settings = request.settings.as_deref().unwrap_or(&[]);
    let unset_keys = request.unset_keys.as_deref().unwrap_or(&[]);
    if scope == crate::domain::SCOPE_DEFAULTS
        && context.settings_policy.iter().any(|entry| {
            settings.iter().any(|setting| setting.name == entry.name)
                || unset_keys.contains(&entry.name)
        })
    {
        return Err(ActionError::Refused(
            "the setting is managed by system configuration".to_string(),
        ));
    }
    match device.update_device_settings(
        &actor.id,
        scope,
        &crate::device::DeviceSettingsUpdate {
            settings,
            enforced: request.enforced,
            unset_keys,
            guest_passcode: request.guest_passcode.as_deref(),
            summary,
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

pub(super) fn rollback_device_settings(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &mut Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    let actor_id = envelope.source().to_string();
    if actor_id == domain::GUEST_PROFILE_ID {
        return Err(ActionError::Refused(
            "the Guest profile cannot change device settings".to_string(),
        ));
    }
    let actor = device
        .user_by_id(&actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    let scope = request.scope.as_deref().expect("protocol requires scope");
    authorize_device_scope(&actor, scope)?;
    let target = request
        .target_revision_id
        .expect("protocol requires targetRevisionId");
    if scope == crate::domain::SCOPE_DEFAULTS {
        device
            .validate_policy_rollback(target, context.settings_policy)
            .map_err(|error| ActionError::Refused(error.0))?;
    }
    match device.rollback_device_settings(
        &actor.id,
        scope,
        target,
        request.summary.as_deref(),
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
