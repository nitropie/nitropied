use super::wire::{
    encode_frame, frame_length, read_exact_deadline, write_all_deadline, RpcRequest, RpcResponse,
    MAX_RESPONSE_BYTES,
};
use crate::error::Refusal;
use crate::sys;
use std::path::Path;
use std::time::Duration;
use std::time::Instant;

/// Sends one request and waits for its response. The client never retries.
pub fn call(
    socket: &Path,
    request: &RpcRequest,
    timeout: Duration,
) -> Result<RpcResponse, Refusal> {
    let body = serde_json::to_vec(request)
        .map_err(|err| Refusal(format!("cannot encode the rpc request: {err}")))?;
    let frame = encode_frame(&body);
    let fd = sys::connect_unix(socket).map_err(|err| {
        Refusal(format!(
            "cannot connect to nitropied at {}: {err}",
            socket.display()
        ))
    })?;
    let deadline = Instant::now() + timeout;
    let outcome = (|| -> Result<RpcResponse, Refusal> {
        sys::set_nonblocking(fd, true)
            .map_err(|err| Refusal(format!("cannot configure the rpc socket: {err}")))?;
        write_all_deadline(fd, &frame, deadline)
            .map_err(|err| Refusal(format!("cannot send the rpc request: {err}")))?;
        let header = read_exact_deadline(fd, 4, deadline)?;
        let length = frame_length([header[0], header[1], header[2], header[3]]);
        if length > MAX_RESPONSE_BYTES {
            return Err(Refusal(format!(
                "rpc response exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        let body = read_exact_deadline(fd, length, deadline)?;
        serde_json::from_slice(&body)
            .map_err(|err| Refusal(format!("rpc response is not valid JSON: {err}")))
    })();
    sys::close(fd);
    outcome.map_err(|err| {
        if err.0.contains("timed out") {
            Refusal(format!(
                "nitropied did not answer within {} seconds",
                timeout.as_secs()
            ))
        } else {
            err
        }
    })
}
