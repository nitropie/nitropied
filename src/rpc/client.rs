use super::wire::{
    frame_length, read_exact_deadline, write_all_deadline, RpcRequest, RpcResponse,
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
};
use crate::error::Refusal;
use crate::sys;
use std::path::Path;
use std::time::Duration;
use std::time::Instant;

/// Serializes the request directly into a length-prefixed frame, avoiding an
/// intermediate body buffer that would hold another plaintext copy.
fn encode_request_frame(request: &RpcRequest) -> Result<Vec<u8>, Refusal> {
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(&[0u8; 4]);
    if let Err(err) = serde_json::to_writer(&mut frame, request) {
        sys::zeroize_volatile(&mut frame);
        return Err(Refusal(format!("cannot encode the rpc request: {err}")));
    }
    let length = frame.len() - 4;
    if length > MAX_REQUEST_BYTES {
        sys::zeroize_volatile(&mut frame);
        return Err(Refusal(format!(
            "rpc request exceeds {MAX_REQUEST_BYTES} bytes"
        )));
    }
    frame[..4].copy_from_slice(&(length as u32).to_be_bytes());
    Ok(frame)
}

/// Sends one request and waits for its response. The client never retries.
/// The request frame can carry credentials and is scrubbed on every path.
pub fn call(
    socket: &Path,
    request: &RpcRequest,
    timeout: Duration,
) -> Result<RpcResponse, Refusal> {
    let mut frame = encode_request_frame(request)?;
    let outcome = (|| -> Result<RpcResponse, Refusal> {
        let fd = sys::connect_unix(socket).map_err(|err| {
            Refusal(format!(
                "cannot connect to nitropied at {}: {err}",
                socket.display()
            ))
        })?;
        let deadline = Instant::now() + timeout;
        let result = (|| -> Result<RpcResponse, Refusal> {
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
            let mut body = read_exact_deadline(fd, length, deadline)?;
            let response = serde_json::from_slice(&body)
                .map_err(|err| Refusal(format!("rpc response is not valid JSON: {err}")));
            sys::zeroize_volatile(&mut body);
            response
        })();
        sys::close(fd);
        result
    })();
    sys::zeroize_volatile(&mut frame);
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
