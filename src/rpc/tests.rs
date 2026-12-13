use super::auth::{LiveAuthority, PeerCred, SessionTrust};
use super::wire::{RpcPayload, RpcRequest};
use crate::domain::SettingValue;
use std::path::PathBuf;

pub(super) fn request(action: &str) -> RpcRequest {
    RpcRequest::new(
        "0123456789abcdef0123456789abcdef".to_string(),
        action,
        Some("aaa11111-1111-4111-8111-111111111111".to_string()),
        Some("ffffffffffffffffffffffffffffffff".to_string()),
        RpcPayload::default(),
    )
}

pub(super) fn cred(uid: u32, pid: i32) -> PeerCred {
    PeerCred { uid, gid: 100, pid }
}

pub(super) fn trust(daemon_uid: u32) -> SessionTrust {
    SessionTrust {
        daemon_uid,
        session_uid: daemon_uid,
        session_cgroup: None,
    }
}

pub(super) const SUBSCRIBE_NONCE: &str = "ffffffffffffffffffffffffffffffff";

pub(super) fn subscribe_request(topics: &[&str]) -> RpcRequest {
    let mut request = request("subscribe");
    request.payload.topics = Some(topics.iter().map(|topic| topic.to_string()).collect());
    request
}

pub(super) fn live_with(source: &str, pid: i32) -> LiveAuthority {
    LiveAuthority {
        pid: Some(pid),
        source: Some(source.to_string()),
        nonce: Some(SUBSCRIBE_NONCE.to_string()),
    }
}

pub(super) const DS_ADMIN: &str = "11111111-1111-4111-8111-111111111111";
pub(super) const DS_USER: &str = "22222222-2222-4222-8222-222222222222";
pub(super) const DS_NOW: &str = "2026-12-01T00:00:00Z";
pub(super) const DS_LATER: &str = "2026-12-01T01:00:00Z";

pub(super) fn device_settings_db(label: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "nitropied-device-settings-{}-{label}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("device-settings root");
    let database = root.join("device.db");
    let users = [
        crate::device::NewUser::imported_admin(DS_ADMIN, "Alpha", "dog", DS_NOW),
        crate::device::NewUser::imported_user(DS_USER, "Beta", "cat", DS_NOW),
    ];
    crate::device::Device::create(
        &database,
        &[SettingValue {
            name: "Theme".to_string(),
            kind: "string".to_string(),
            value: "linear".to_string(),
        }],
        &users,
        DS_NOW,
    )
    .expect("create the device-settings database");
    (root, database)
}

pub(super) fn device_settings_request(
    action: &str,
    source: &str,
    scope: Option<&str>,
) -> RpcRequest {
    let mut request = request(action);
    request.source_profile_id = Some(source.to_string());
    request.session_nonce = Some(SUBSCRIBE_NONCE.to_string());
    request.payload.scope = scope.map(str::to_string);
    request
}
