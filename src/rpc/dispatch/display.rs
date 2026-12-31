//! The display requests: status and resolve, and the apply, confirm and revert
//! transaction.

use super::super::wire::{DisplayAction, RpcRequest, RpcResponse};
use crate::display::{Accept, DisplayControl, DisplayStatus, Preference};
use crate::error::Refusal;

/// Serves one display request. `actor` is the authorized admin or operator
/// for the mutating actions and `now` stamps a confirmed selection.
pub(super) fn response(
    request: &RpcRequest,
    action: DisplayAction,
    control: &dyn DisplayControl,
    actor: &str,
    now: &str,
) -> RpcResponse {
    let status = |result: Result<DisplayStatus, Refusal>| {
        result.map(|status| serde_json::to_value(status).expect("the display status serializes"))
    };
    let result = match action {
        DisplayAction::Status => status(control.status()),
        DisplayAction::Resolve => resolve(request, control),
        DisplayAction::Apply => apply(request, control, &status),
        DisplayAction::Confirm => status(control.confirm(actor, now)),
        DisplayAction::Revert => status(control.revert()),
    };
    match result {
        Ok(result) => RpcResponse::ok(&request.request_id, result),
        Err(err) => RpcResponse::refused(&request.request_id, err.0),
    }
}

fn apply(
    request: &RpcRequest,
    control: &dyn DisplayControl,
    status: &dyn Fn(Result<DisplayStatus, Refusal>) -> Result<serde_json::Value, Refusal>,
) -> Result<serde_json::Value, Refusal> {
    let output = request
        .payload
        .output
        .as_deref()
        .ok_or_else(|| Refusal("display-apply needs an output".to_string()))?;
    let mode = request
        .payload
        .mode
        .as_deref()
        .ok_or_else(|| Refusal("display-apply needs a mode".to_string()))?;
    status(control.apply(output, mode))
}

fn resolve(
    request: &RpcRequest,
    control: &dyn DisplayControl,
) -> Result<serde_json::Value, Refusal> {
    let prefer = request
        .payload
        .prefer
        .as_deref()
        .ok_or_else(|| Refusal("display-resolve needs a prefer value".to_string()))?;
    let prefer = Preference::parse(prefer)?;
    let accept = Accept::from_sizes(request.payload.accept.clone())?;
    let answer = control.resolve(prefer, &accept)?;
    Ok(serde_json::to_value(answer).expect("the display answer serializes"))
}

#[cfg(test)]
mod tests;
