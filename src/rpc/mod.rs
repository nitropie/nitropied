//! The live RPC surface of `nitropied`: one framed JSON request per Unix-socket
//! connection, with kernel-provided peer credentials.
//!
//! Framing: a four-byte big-endian length, then that many bytes of UTF-8 JSON.
//! The daemon never blocks its supervision loop on a client: the listener and
//! every pending connection are driven from the same `poll` call that watches
//! the child, each connection carries a read deadline, and the pending set is
//! bounded.

mod auth;
mod client;
mod dispatch;
mod frame;
mod server;
mod wire;

pub use auth::{
    authorize_display, authorize_display_admin, authorize_subscribe, cgroup_is_inside,
    cgroup_text_is_inside, check_live_identity, read_own_cgroup, requested_topics, LiveAuthority,
    PeerCred, SessionTrust,
};
pub use client::call;
pub(crate) use dispatch::RequestReplay;
pub use dispatch::{
    dispatch, is_valid_device_path, Dispatched, LiveContext, RequestHistory,
    MAX_SESSION_REQUEST_IDS,
};
pub(crate) use frame::{FrameRead, FrameReader};
pub use server::{RpcServer, Slots};
pub use wire::{
    encode_frame, frame_length, unavailable_bluetooth_snapshot, unavailable_display_snapshot,
    unavailable_wifi_snapshot,
};
pub(crate) use wire::{read_exact_deadline, write_all_deadline};
pub use wire::{
    Handled, Op, ProfileSummary, RpcEvent, RpcPayload, RpcRequest, RpcResponse, Status, Topic,
    CLI_TIMEOUT, SERVER_READ_TIMEOUT, SERVER_WRITE_TIMEOUT, SOCKET_FILE,
};

#[cfg(test)]
pub(super) mod tests;
