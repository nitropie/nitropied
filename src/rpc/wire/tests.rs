use crate::device::UserRow;
use crate::protocol::Action;
use std::time::Duration;
use std::time::Instant;

use super::*;
use crate::rpc::tests::request;

#[test]
fn framing_roundtrips_and_caps_the_length() {
    let body = br#"{"schema":"x"}"#;
    let frame = encode_frame(body);
    assert_eq!(&frame[..4], &(body.len() as u32).to_be_bytes());
    assert_eq!(&frame[4..], body);
    assert_eq!(frame_length([0, 0, 1, 0]), 256);
}

#[test]
fn read_exact_never_over_reads_across_frames() {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;

    let (mut writer, reader) = std::os::unix::net::UnixStream::pair().expect("pair");
    writer
        .write_all(&encode_frame(b"hello"))
        .expect("first frame");
    writer
        .write_all(&encode_frame(b"world"))
        .expect("second frame");
    let deadline = Instant::now() + Duration::from_secs(2);
    let header = read_exact_deadline(reader.as_raw_fd(), 4, deadline).expect("first header");
    let length = frame_length([header[0], header[1], header[2], header[3]]);
    assert_eq!(length, 5);
    let body = read_exact_deadline(reader.as_raw_fd(), length, deadline).expect("first body");
    assert_eq!(&body, b"hello");
    let header = read_exact_deadline(reader.as_raw_fd(), 4, deadline).expect("second header");
    let length = frame_length([header[0], header[1], header[2], header[3]]);
    let body = read_exact_deadline(reader.as_raw_fd(), length, deadline).expect("second body");
    assert_eq!(&body, b"world");
}

#[test]
fn request_and_payload_drop_scrub_synthetic_credentials() {
    let mut request = request("factory-reset");
    request.payload.passcode = Some("482913".to_string());
    request.payload.guest_passcode = Some("654321".to_string());
    request.payload.passphrase = Some(crate::wifi::Secret::new("correct-horse"));
    request.payload.scrub_credentials();
    assert!(request.payload.passcode.is_none());
    assert!(request.payload.guest_passcode.is_none());
    assert!(request.payload.passphrase.is_none());
    request.payload.passcode = Some("482913".to_string());
    let action = request.clone().into_action_request(Action::SetPasscode);
    assert_eq!(action.passcode.as_deref(), Some("482913"));
    drop(request);
    drop(action);
}

#[test]
fn decodes_a_valid_request_and_rejects_a_bad_schema() {
    let request = request("set-passcode");
    let body = serde_json::to_vec(&request).expect("encode");
    let decoded = decode_request(&body).expect("decode");
    assert_eq!(decoded.action, "set-passcode");

    let mut wrong = request.clone();
    wrong.schema = "nitropie.rpc-request-tampered".to_string();
    let body = serde_json::to_vec(&wrong).expect("encode");
    assert!(decode_request(&body).is_err());

    let mut bad_id = request;
    bad_id.request_id = "not-hex".to_string();
    let body = serde_json::to_vec(&bad_id).expect("encode");
    assert!(decode_request(&body).is_err());
}

#[test]
fn rejects_unknown_fields_in_the_envelope_and_payload() {
    let body = br#"{"schema":"nitropie.rpc-request","version":1,
            "requestId":"0123456789abcdef0123456789abcdef","action":"profile-list",
            "payload":{"unexpected":true}}"#;
    assert!(decode_request(body).is_err());
}

#[test]
fn operator_and_live_ops_parse() {
    assert_eq!(Op::parse("profile-list"), Some(Op::ProfileList));
    assert_eq!(
        Op::parse("profile-password-reset"),
        Some(Op::ProfilePasswordReset)
    );
    assert_eq!(Op::parse("session-status"), Some(Op::SessionStatus));
    assert!(Op::SessionStatus.is_operator());
    assert_eq!(
        Op::parse("set-passcode"),
        Some(Op::Live(Action::SetPasscode))
    );
    assert_eq!(Op::parse("not-an-action"), None);
}

#[test]
fn the_cli_projection_never_carries_a_hash() {
    let user = UserRow {
        id: "aaa11111-1111-4111-8111-111111111111".to_string(),
        display_name: "Alpha".to_string(),
        avatar_id: "dog".to_string(),
        role: "admin".to_string(),
        passcode_hash: Some("pbkdf2_sha256$100000$c2FsdA==$aGFzaA==".to_string()),
        require_for_login: true,
        require_for_kiosk: false,
        must_set_password: false,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_used_seq: 0,
        last_used_at: None,
    };
    let summary = ProfileSummary::from(&user);
    assert!(summary.has_passcode);
    let json = serde_json::to_string(&summary).expect("json");
    assert!(!json.contains("pbkdf2"));
    assert!(!json.contains("passcodeHash"));
}

#[test]
fn the_event_golden_fixture_matches_the_wire_contract() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/bluetooth-event.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    let snapshot = crate::bluetooth::BluetoothSnapshot::default();
    let event = RpcEvent::new(
        Topic::Bluetooth,
        serde_json::to_value(&snapshot).expect("snapshot"),
    );
    assert_eq!(serde_json::to_value(&event).expect("event"), golden);
}

#[test]
fn the_unavailable_snapshot_is_the_canonical_default() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/bluetooth-unavailable.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    assert_eq!(unavailable_bluetooth_snapshot(), golden);
}

// ------------------------------------------------------------ bluetooth
