use super::{ActionContext, ActionError, ActionOutcome, RouteHint};
use crate::device::{Device, UserRow};
use crate::paths;
use crate::protocol::{ActionEnvelope, ActionRequest};
use crate::system_ops;
use crate::wipe;
use std::path::PathBuf;

pub(super) fn factory_reset(
    envelope: &ActionEnvelope,
    request: &ActionRequest,
    device: Device,
    context: &ActionContext,
    device_path: PathBuf,
) -> Result<ActionOutcome, ActionError> {
    let actor_id = envelope.source();
    let actor: UserRow = device
        .user_by_id(actor_id)?
        .ok_or_else(|| ActionError::Refused("no such profile".to_string()))?;
    if !actor.is_admin() {
        return Err(ActionError::Refused(
            "only an admin may factory reset the device".to_string(),
        ));
    }
    let Some(hash) = actor.passcode_hash.as_deref() else {
        return Err(ActionError::Refused(
            "the admin has no passcode to confirm the reset".to_string(),
        ));
    };
    let supplied = request.passcode.as_deref().unwrap_or("");
    if !crate::passcode::verify(hash, supplied) {
        return Err(ActionError::Refused("wrong passcode".to_string()));
    }
    system_ops::clear_wifi_and_bluetooth(context.bluetooth, context.wifi)?;
    drop(device);
    let plan = wipe::factory_plan(
        context.session_root,
        context.runtime_root,
        context.profiles_root,
        context.backup_root,
    )?;
    paths::remove_confined(&plan.daemon, &[context.session_root])?;
    Device::reset_to_factory(
        &device_path,
        context.seed_defaults,
        context.now,
        Some(context.now),
    )?;
    Ok(ActionOutcome {
        route: RouteHint::Onboarding,
        rebuild: true,
        cleanup: plan.runner,
    })
}
