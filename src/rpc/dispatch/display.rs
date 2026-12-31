//! The display requests: `display-status` and `display-resolve`.

use super::super::wire::{DisplayAction, RpcRequest, RpcResponse};
use crate::display::{Accept, DisplayControl, Preference};
use crate::error::Refusal;

pub(super) fn response(
    request: &RpcRequest,
    action: DisplayAction,
    control: &dyn DisplayControl,
) -> RpcResponse {
    let result = match action {
        DisplayAction::Status => control
            .status()
            .map(|status| serde_json::to_value(status).expect("the display status serializes")),
        DisplayAction::Resolve => resolve(request, control),
    };
    match result {
        Ok(result) => RpcResponse::ok(&request.request_id, result),
        Err(err) => RpcResponse::refused(&request.request_id, err.0),
    }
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
