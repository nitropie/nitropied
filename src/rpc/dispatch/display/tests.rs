use super::super::{dispatch, Dispatched, LiveContext, RequestHistory};
use crate::display::fakes::{monitor, FakeDrm};
use crate::display::{DisplayConfig, DisplayControl, LiveDisplay, Size};
use crate::rpc::auth::LiveAuthority;
use crate::rpc::tests::{cred, live_with, request, trust, DS_ADMIN, DS_USER, SUBSCRIBE_NONCE};
use crate::rpc::wire::{decode_request, Op, RpcRequest, RpcResponse, Status};
use std::path::Path;

const SESSION_UID: u32 = 1000;
const GUEST: &str = "00000000-0000-4000-8000-000000000000";

fn serve(
    display: &dyn DisplayControl,
    uid: u32,
    pid: i32,
    live: &LiveAuthority,
    request: &RpcRequest,
) -> RpcResponse {
    let context = LiveContext {
        device_db: Path::new("/nonexistent/device.db"),
        session_root: Path::new("/nonexistent/session"),
        runtime_root: Path::new("/nonexistent/session"),
        profiles_root: Path::new("/nonexistent/profiles"),
        backup_root: Path::new("/nonexistent/backups"),
        seed_defaults: &[],
        settings_policy: &[],
        runner: &crate::system_ops::SystemRunner::new(),
        now: "2026-01-01T00:00:00Z",
        bluetooth: &crate::bluetooth::NoBluetooth,
        wifi: &crate::wifi::NoWifi,
        display,
    };
    match dispatch(
        &cred(uid, pid),
        request,
        &trust(SESSION_UID),
        live,
        &mut RequestHistory::new(),
        &context,
    )
    .expect("dispatch")
    {
        Dispatched::Reply { response, refresh } => {
            assert!(!refresh);
            response
        }
        Dispatched::Applied { .. } => panic!("display requests never apply an action"),
    }
}

fn live_display() -> LiveDisplay {
    LiveDisplay::new(
        DisplayConfig::default(),
        Box::new(FakeDrm(Ok(vec![monitor()]))),
    )
}

fn resolve_request(prefer: Option<&str>, accept: Option<Vec<Size>>) -> RpcRequest {
    let mut request = request("display-resolve");
    request.payload.prefer = prefer.map(str::to_string);
    request.payload.accept = accept;
    request
}

#[test]
fn display_actions_parse_to_their_ops() {
    for (name, expected) in [
        ("display-status", "display-status"),
        ("display-resolve", "display-resolve"),
    ] {
        let op = request(name).op().expect("op");
        assert!(matches!(op, Op::Display(_)), "{name}");
        assert_eq!(op.name(), expected);
        assert!(!op.is_operator(), "{name} is not an operator-only action");
    }
}

#[test]
fn every_profile_source_may_read_status_and_resolve() {
    let display = live_display();
    let sources = [
        Some(GUEST),
        Some(crate::protocol::CHOOSER_SOURCE),
        Some(crate::protocol::ONBOARDING_SOURCE),
        Some(DS_ADMIN),
        Some(DS_USER),
        Some("99999999-9999-4999-8999-999999999999"),
        None,
    ];
    let live = live_with(DS_ADMIN, 4242);
    for source in sources {
        for action in ["display-status", "display-resolve"] {
            let mut request = resolve_request(Some("default"), None);
            request.action = action.to_string();
            request.source_profile_id = source.map(str::to_string);
            request.session_nonce = Some(SUBSCRIBE_NONCE.to_string());
            let response = serve(&display, SESSION_UID, 9999, &live, &request);
            assert_eq!(
                response.status,
                Status::Ok,
                "{source:?} {action}: {response:?}"
            );
        }
    }
}

#[test]
fn display_reads_need_no_live_child() {
    let display = live_display();
    let response = serve(
        &display,
        SESSION_UID,
        9999,
        &LiveAuthority::default(),
        &request("display-status"),
    );
    assert_eq!(response.status, Status::Ok);
}

#[test]
fn the_daemon_user_and_root_may_read_display_state() {
    let display = live_display();
    for uid in [SESSION_UID, 0] {
        let response = serve(
            &display,
            uid,
            9999,
            &LiveAuthority::default(),
            &request("display-status"),
        );
        assert_eq!(response.status, Status::Ok, "uid {uid}");
    }
}

#[test]
fn an_unauthorized_uid_is_refused_before_the_backend_is_touched() {
    struct Forbidden;
    impl DisplayControl for Forbidden {
        fn status(&self) -> Result<crate::display::DisplayStatus, crate::error::Refusal> {
            panic!("an unauthorized peer must not reach the backend")
        }
        fn resolve(
            &self,
            _prefer: crate::display::Preference,
            _accept: &crate::display::Accept,
        ) -> Result<crate::display::Answer, crate::error::Refusal> {
            panic!("an unauthorized peer must not reach the backend")
        }
    }
    for action in ["display-status", "display-resolve"] {
        let mut request = resolve_request(Some("default"), None);
        request.action = action.to_string();
        let response = serve(&Forbidden, 2000, 4242, &live_with(DS_ADMIN, 4242), &request);
        assert_eq!(response.status, Status::Refused, "{action}");
        assert_eq!(
            response.error.as_deref(),
            Some("rpc peer uid is not the daemon user, the session user or root")
        );
        assert!(response.result.is_none());
    }
}

#[test]
fn status_returns_the_documented_fields() {
    let response = serve(
        &live_display(),
        SESSION_UID,
        9999,
        &LiveAuthority::default(),
        &request("display-status"),
    );
    let result = response.result.expect("result");
    for key in [
        "outputs",
        "cap",
        "capIgnored",
        "defaultMode",
        "stored",
        "pending",
        "device",
        "problem",
    ] {
        assert!(result.get(key).is_some(), "status lacks {key}");
    }
    assert_eq!(result["device"]["mode"]["id"], "1920x1080@60.00");
    assert!(result["stored"].is_null());
    assert!(result["pending"].is_null());
}

#[test]
fn resolve_returns_output_mode_and_reason() {
    let response = serve(
        &live_display(),
        SESSION_UID,
        9999,
        &LiveAuthority::default(),
        &resolve_request(Some("max:1280x720"), None),
    );
    assert_eq!(response.status, Status::Ok, "{response:?}");
    let result = response.result.expect("result");
    assert_eq!(result["reason"], "max");
    assert_eq!(result["mode"]["id"], "1280x720@60.00");
    assert_eq!(result["output"]["name"], "HDMI-A-1");
    assert_eq!(result["output"]["card"], crate::display::fakes::CARD);
    assert_eq!(result["output"]["index"], 0);
}

#[test]
fn resolve_honors_the_accept_list() {
    let accept = Some(vec![Size {
        width: 720,
        height: 480,
    }]);
    let response = serve(
        &live_display(),
        SESSION_UID,
        9999,
        &LiveAuthority::default(),
        &resolve_request(Some("max:1920x1080"), accept),
    );
    let result = response.result.expect("result");
    assert_eq!(result["mode"]["id"], "720x480@60.00");
}

#[test]
fn malformed_resolve_requests_are_refused_with_a_reason() {
    let display = live_display();
    let size = |width, height| Size { width, height };
    let cases = [
        (resolve_request(None, None), "needs a prefer"),
        (
            resolve_request(Some("fast"), None),
            "not a display preference",
        ),
        (
            resolve_request(Some("max:0x0"), None),
            "display width must be",
        ),
        (
            resolve_request(Some("default"), Some(vec![])),
            "must not be empty",
        ),
        (
            resolve_request(Some("default"), Some(vec![size(0, 720)])),
            "display width",
        ),
    ];
    for (request, needle) in cases {
        let response = serve(
            &display,
            SESSION_UID,
            9999,
            &LiveAuthority::default(),
            &request,
        );
        assert_eq!(response.status, Status::Refused, "{needle}");
        let error = response.error.unwrap_or_default();
        assert!(error.contains(needle), "{needle}: {error}");
    }
}

#[test]
fn a_backend_failure_is_refused_with_its_message() {
    let broken = LiveDisplay::new(
        DisplayConfig::default(),
        Box::new(FakeDrm(Err("no card".to_string()))),
    );
    for request in [
        request("display-status"),
        resolve_request(Some("default"), None),
    ] {
        let response = serve(
            &broken,
            SESSION_UID,
            9999,
            &LiveAuthority::default(),
            &request,
        );
        assert_eq!(response.status, Status::Refused);
        assert_eq!(
            response.error.as_deref(),
            Some("cannot read the display outputs: no card")
        );
    }
}

#[test]
fn the_wire_carries_prefer_and_a_typed_accept_list() {
    let body = serde_json::json!({
        "schema": "nitropie.rpc-request",
        "version": 1,
        "requestId": "0123456789abcdef0123456789abcdef",
        "action": "display-resolve",
        "payload": {
            "prefer": "max:1920x1080",
            "accept": [{"width": 1280, "height": 720}]
        }
    });
    let request = decode_request(body.to_string().as_bytes()).expect("decode");
    assert_eq!(request.payload.prefer.as_deref(), Some("max:1920x1080"));
    assert_eq!(
        request.payload.accept.as_deref().map(<[Size]>::len),
        Some(1)
    );
    for bad in [
        serde_json::json!("any"),
        serde_json::json!([{"width": 1280}]),
        serde_json::json!([{"width": 1280, "height": 720, "depth": 8}]),
    ] {
        let mut body = body.clone();
        body["payload"]["accept"] = bad.clone();
        assert!(
            decode_request(body.to_string().as_bytes()).is_err(),
            "{bad} must not decode"
        );
    }
}
