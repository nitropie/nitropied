use super::{ActionContext, ActionError, ActionOutcome, RouteHint};
use crate::device::Device;
use crate::domain;
use crate::protocol::{ActionEnvelope, ActionRequest, CHOOSER_SOURCE, ONBOARDING_SOURCE};
use crate::system_ops;

pub(super) fn power(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: &Device,
    context: &ActionContext,
) -> Result<ActionOutcome, ActionError> {
    let action = request
        .power_action
        .as_deref()
        .expect("protocol requires powerAction");
    match envelope.source() {
        // The chooser Start menu always offers the power actions.
        CHOOSER_SOURCE | ONBOARDING_SOURCE => {}
        // Guest is ephemeral and never gets the power menu.
        domain::GUEST_PROFILE_ID => {
            return Err(ActionError::Refused(
                "the Guest profile cannot power the device".to_string(),
            ));
        }
        // A permanent session: the authoritative device role decides.
        // Kiosk is a session-scoped override owned by the kiosk slice;
        // until that state exists the permanent role
        // is the only authority, and a client-supplied role is never
        // trusted.
        source => {
            let user = device
                .user_by_id(source)?
                .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
            if user.role != crate::domain::ROLE_ADMIN && user.role != crate::domain::ROLE_USER {
                return Err(ActionError::Refused(
                    "this session cannot power the device".to_string(),
                ));
            }
        }
    }
    system_ops::power(action, context.runner)?;
    let route = if action == "suspend" {
        match envelope.source() {
            CHOOSER_SOURCE => RouteHint::Chooser,
            ONBOARDING_SOURCE => RouteHint::Onboarding,
            source => RouteHint::Profile(source.to_string()),
        }
    } else {
        RouteHint::Quit
    };
    Ok(ActionOutcome {
        route,
        rebuild: false,
        cleanup: Vec::new(),
    })
}
