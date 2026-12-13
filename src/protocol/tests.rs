use super::*;

#[test]
fn ready_line_exact() {
    let nonce = "a".repeat(32);
    let line = format!("READY {nonce} bbb35f7a-a579-4721-8510-2f777c27225a\n");
    assert!(parse_ready(
        line.as_bytes(),
        &nonce,
        "bbb35f7a-a579-4721-8510-2f777c27225a"
    ));
    assert!(!parse_ready(
        line.as_bytes(),
        &nonce,
        "aaa11111-1111-4111-8111-111111111111"
    ));
    assert!(!parse_ready(
        line.as_bytes(),
        &"b".repeat(32),
        "bbb35f7a-a579-4721-8510-2f777c27225a"
    ));
    assert!(!parse_ready(b"READY\n", &nonce, "x"));
    assert!(!parse_ready(
        format!("READY  {nonce} x\n").as_bytes(),
        &nonce,
        "x"
    ));
    assert!(!parse_ready(
        format!("READY {nonce} x").as_bytes(),
        &nonce,
        "x"
    ));
}

#[test]
fn canonical_json_sorts_keys() {
    let data = canonical(json!({"b": 1, "a": 2}));
    assert_eq!(data, b"{\"a\":2,\"b\":1}\n".to_vec());
}

// The exact bytes the ES-DE fork client writes (shared golden fixture).
const GOLDEN_SWITCH_REQUEST: &str = include_str!("../../tests/data/switch-request.golden.json");

#[test]
fn golden_switch_request_is_accepted() {
    let raw = GOLDEN_SWITCH_REQUEST.as_bytes();
    assert_eq!(raw.last(), Some(&b'\n'));
    let value = strict_json(raw, "golden").expect("strict parse");
    let request: SwitchRequest = typed(value, "golden").expect("typed parse");
    assert_eq!(request.schema, REQUEST_SCHEMA);
    assert_eq!(request.version, 1);
    assert_eq!(request.session_nonce, "aaaabbbbccccddddeeeeffff00001111");
    assert_eq!(request.source_profile_id, "chooser");
    assert_eq!(
        request.target_profile_id,
        "22222222-2222-4222-8222-222222222222"
    );
    assert!(request.idle);
    assert_eq!(request.flush.len(), 4);
    for (name, result) in &request.flush {
        assert!(["collections", "metadata", "overlays", "settings"].contains(&name.as_str()));
        assert!(result == "ok" || result == "nothingToDo");
    }
    assert!(crate::domain::is_uuid4(&request.target_profile_id));
    assert!(is_hex32(&request.request_id));
    assert!(is_hex32(&request.session_nonce));
}

fn action_value(action: &str, source: &str) -> serde_json::Value {
    json!({
        "schema": ACTION_SCHEMA,
        "version": VERSION,
        "requestId": "a".repeat(32),
        "sessionNonce": "b".repeat(32),
        "action": action,
        "sourceProfileId": source,
    })
}

fn parse_action(value: serde_json::Value) -> Result<ActionEnvelope, Refusal> {
    let raw = serde_json::to_vec(&value).expect("json");
    let parsed = strict_json(&raw, "test")?;
    let typed: ActionRequest = typed(parsed, "test")?;
    validate_action(typed)
}

#[test]
fn golden_actions_are_accepted() {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/actions");
    for name in ACTIONS {
        let raw = std::fs::read(directory.join(format!("{name}.json")))
            .expect("the action golden must exist");
        assert_eq!(raw.last(), Some(&b'\n'), "{name}");
        let parsed = strict_json(&raw, "golden action").expect("strict json");
        let typed: ActionRequest = typed(parsed, "golden action").expect("typed");
        let envelope = validate_action(typed).expect("valid action");
        assert_eq!(envelope.action.as_str(), name);
        assert_eq!(envelope.request.schema, ACTION_SCHEMA);
    }
}

#[test]
fn set_passcode_is_self_only_and_validates_the_controls() {
    // The .5 digits-only shape stays valid.
    let mut value = action_value("set-passcode", "22222222-2222-4222-8222-222222222222");
    value["passcode"] = json!("123456");
    assert!(parse_action(value.clone()).is_ok());
    value["passcode"] = json!("12345");
    assert!(parse_action(value.clone()).is_err(), "short passcode");
    value["passcode"] = json!("123456");
    value["clearPasscode"] = json!(true);
    assert!(parse_action(value.clone()).is_ok());
    value["requireForLogin"] = json!(true);
    value["requireForKiosk"] = json!(false);
    assert!(parse_action(value.clone()).is_ok());
    value["targetUserId"] = json!("33333333-3333-4333-8333-333333333333");
    assert!(
        parse_action(value.clone()).is_err(),
        "set-passcode is self-only"
    );

    // The controls belong to set-passcode only.
    let mut value = action_value("logout", "22222222-2222-4222-8222-222222222222");
    value["clearPasscode"] = json!(true);
    assert!(parse_action(value.clone()).is_err());
    value = action_value("update-profile", "22222222-2222-4222-8222-222222222222");
    value["displayName"] = json!("New");
    value["requireForLogin"] = json!(true);
    assert!(parse_action(value).is_err());

    // Only a live permanent profile may commit its own passcode.
    let mut value = action_value("set-passcode", CHOOSER_SOURCE);
    value["passcode"] = json!("123456");
    assert!(parse_action(value).is_err());
    let mut value = action_value("set-passcode", ONBOARDING_SOURCE);
    value["passcode"] = json!("123456");
    assert!(parse_action(value).is_err());
    let mut value = action_value("set-passcode", crate::domain::GUEST_PROFILE_ID);
    value["passcode"] = json!("123456");
    assert!(parse_action(value).is_err(), "Guest has no passcode row");
}

#[test]
fn update_profile_is_self_only_and_needs_a_field() {
    let mut value = action_value("update-profile", "22222222-2222-4222-8222-222222222222");
    assert!(
        parse_action(value.clone()).is_err(),
        "update-profile needs displayName or avatar"
    );
    value["displayName"] = json!("Renamed");
    assert!(parse_action(value.clone()).is_ok());
    value["avatar"] = json!("cat");
    assert!(parse_action(value.clone()).is_ok());
    let mut invalid = action_value("update-profile", "22222222-2222-4222-8222-222222222222");
    invalid["displayName"] = json!(" padded");
    assert!(parse_action(invalid).is_err(), "invalid display name");
    let mut invalid = action_value("update-profile", "22222222-2222-4222-8222-222222222222");
    invalid["avatar"] = json!("Not An Avatar");
    assert!(parse_action(invalid).is_err(), "invalid avatar");
    value["passcode"] = json!("123456");
    assert!(parse_action(value.clone()).is_err(), "no passcode field");
    let mut value = action_value("update-profile", CHOOSER_SOURCE);
    value["displayName"] = json!("Renamed");
    assert!(parse_action(value).is_err());
}

#[test]
fn device_settings_actions_are_shape_checked_and_self_only() {
    let source = "22222222-2222-4222-8222-222222222222";
    let mut value = action_value("update-device-settings", source);
    value["scope"] = json!("global_unprivileged");
    value["summary"] = json!("Set display");
    value["settings"] = json!([{"name": "DisplayBrightness", "type": "int", "value": "50"}]);
    assert!(parse_action(value.clone()).is_ok());

    // At least one of settings, unsetKeys or guestPasscode is required.
    let mut empty = action_value("update-device-settings", source);
    empty["scope"] = json!("global_unprivileged");
    empty["summary"] = json!("Nothing");
    assert!(parse_action(empty.clone()).is_err());
    empty["unsetKeys"] = json!([]);
    assert!(parse_action(empty).is_err());

    // The scope and summary are mandatory and bounded.
    let mut missing = action_value("update-device-settings", source);
    missing["summary"] = json!("x");
    missing["settings"] = json!([{"name": "A", "type": "bool", "value": "true"}]);
    assert!(parse_action(missing).is_err());
    let mut long = value.clone();
    long["summary"] = json!("x".repeat(121));
    assert!(parse_action(long).is_err());

    // The raw Guest hash may never ride in settings.
    let mut raw = value.clone();
    raw["scope"] = json!("global_privileged");
    raw["settings"] = json!([{"name": "GuestPasscodeHash", "type": "string", "value": "x"}]);
    assert!(parse_action(raw).is_err());

    // Immutable appliance invariants and privileged keys are scope errors.
    let mut invariant = value.clone();
    invariant["settings"] = json!([{"name": "ROMDirectory", "type": "string", "value": "/r"}]);
    assert!(parse_action(invariant).is_err());
    let mut cross = value.clone();
    cross["settings"] = json!([{"name": "EnableGuestProfile", "type": "bool", "value": "false"}]);
    assert!(parse_action(cross).is_err());

    // guestPasscode is privileged-only and digits-only.
    let mut guest = value.clone();
    guest["scope"] = json!("defaults");
    guest["guestPasscode"] = json!("654321");
    assert!(parse_action(guest).is_err());
    let mut short = value.clone();
    short["scope"] = json!("global_privileged");
    short["guestPasscode"] = json!("12345");
    assert!(parse_action(short).is_err());

    // Chooser, onboarding and Guest are never valid sources.
    for source in [
        CHOOSER_SOURCE,
        ONBOARDING_SOURCE,
        crate::domain::GUEST_PROFILE_ID,
    ] {
        let mut value = action_value("update-device-settings", source);
        value["scope"] = json!("global_unprivileged");
        value["summary"] = json!("No");
        value["settings"] = json!([{"name": "A", "type": "bool", "value": "true"}]);
        assert!(parse_action(value).is_err(), "{source}");
    }

    // Rollback is self-only, needs a positive target, and carries no
    // settings payload.
    let mut rollback = action_value("rollback-device-settings", source);
    rollback["scope"] = json!("global_unprivileged");
    assert!(parse_action(rollback.clone()).is_err());
    rollback["targetRevisionId"] = json!(0);
    assert!(parse_action(rollback.clone()).is_err());
    rollback["targetRevisionId"] = json!(7);
    assert!(parse_action(rollback.clone()).is_ok());
    rollback["settings"] = json!([{"name": "A", "type": "bool", "value": "true"}]);
    assert!(parse_action(rollback).is_err());

    // The new fields are not valid for other actions.
    let mut logout = action_value("logout", source);
    logout["scope"] = json!("global_unprivileged");
    assert!(parse_action(logout).is_err());
}

#[test]
fn logout_passcode_is_guest_only() {
    let guest = crate::domain::GUEST_PROFILE_ID;
    let mut value = action_value("logout", guest);
    value["passcode"] = json!("1122343465");
    assert!(parse_action(value.clone()).is_ok());
    value["passcode"] = json!("12345");
    assert!(parse_action(value).is_err(), "short passcode");

    let mut value = action_value("logout", "22222222-2222-4222-8222-222222222222");
    value["passcode"] = json!("1122343465");
    assert!(
        parse_action(value).is_err(),
        "a permanent profile may not carry a logout passcode"
    );
}

#[test]
fn action_validation_rejects_unknown_and_misplaced_fields() {
    let mut value = action_value("nope", CHOOSER_SOURCE);
    assert!(parse_action(value.clone()).is_err());
    value["action"] = json!("select-profile");
    value["targetUserId"] = json!("22222222-2222-4222-8222-222222222222");
    value["passcode"] = json!("12345");
    assert!(parse_action(value.clone()).is_err(), "short passcode");
    value["passcode"] = json!("123456");
    assert!(parse_action(value.clone()).is_ok());
    value["displayName"] = json!("X");
    assert!(
        parse_action(value.clone()).is_err(),
        "select-profile must not carry displayName"
    );

    let mut value = action_value("select-profile", ONBOARDING_SOURCE);
    value["targetUserId"] = json!("22222222-2222-4222-8222-222222222222");
    assert!(
        parse_action(value).is_err(),
        "wrong source for select-profile"
    );

    let mut value = action_value("create-admin", ONBOARDING_SOURCE);
    value["displayName"] = json!("Ada");
    value["avatar"] = json!("dog");
    assert!(parse_action(value.clone()).is_err(), "missing passcode");
    value["passcode"] = json!("123456");
    assert!(parse_action(value).is_ok());

    let mut value = action_value("logout", "22222222-2222-4222-8222-222222222222");
    value["passcode"] = json!("123456");
    assert!(
        parse_action(value).is_err(),
        "logout must not carry a passcode"
    );

    let mut value = action_value("delete-user", "22222222-2222-4222-8222-222222222222");
    value["actorUserId"] = json!("33333333-3333-4333-8333-333333333333");
    value["targetUserId"] = json!("33333333-3333-4333-8333-333333333333");
    assert!(parse_action(value).is_err(), "actor must match the source");

    let mut value = action_value("power", CHOOSER_SOURCE);
    value["powerAction"] = json!("halt");
    assert!(parse_action(value.clone()).is_err(), "unknown power action");
    value["powerAction"] = json!("reboot");
    assert!(parse_action(value.clone()).is_ok());
    // A permanent profile session may power the device; the action handler
    // applies the role/Guest rules. The protocol no longer blocks profiles.
    value["sourceProfileId"] = json!("22222222-2222-4222-8222-222222222222");
    assert!(parse_action(value.clone()).is_ok());
    value["sourceProfileId"] = json!("00000000-0000-4000-8000-000000000000");
    assert!(parse_action(value).is_ok());

    let mut value = action_value("logout", "22222222-2222-4222-8222-222222222222");
    value["requestId"] = json!("short");
    assert!(parse_action(value).is_err(), "requestId must be 32 hex");

    let mut value = action_value("select-guest", CHOOSER_SOURCE);
    value["sessionNonce"] = json!("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz");
    assert!(parse_action(value).is_err(), "nonce must be hex");
}

#[test]
fn hex32_rules() {
    assert!(is_hex32(&"0".repeat(32)));
    assert!(!is_hex32(&"g".repeat(32)));
    assert!(!is_hex32("abc"));
}

#[test]
fn rejects_duplicate_top_level_keys() {
    let raw = br#"{"a":1,"a":2}"#;
    assert!(strict_json(raw, "t").is_err());
}

#[test]
fn rejects_duplicate_nested_keys() {
    let raw = br#"{"a":{"b":1,"b":2}}"#;
    assert!(strict_json(raw, "t").is_err());
}

#[test]
fn rejects_duplicate_keys_inside_flush_map() {
    let raw = br#"{"flush":{"overlays":"ok","overlays":"nothingToDo"}}"#;
    assert!(strict_json(raw, "t").is_err());
}

#[test]
fn rejects_trailing_data() {
    assert!(strict_json(br#"{"a":1} {"b":2}"#, "t").is_err());
}

#[test]
fn rejects_non_finite_and_bare_tokens() {
    assert!(strict_json(b"{\"a\":NaN}", "t").is_err());
    assert!(strict_json(b"{\"a\":Infinity}", "t").is_err());
}

#[test]
fn rejects_non_object_root() {
    assert!(strict_json(b"[1,2]", "t").is_err());
}

#[test]
fn accepts_sorted_duplicate_free_object() {
    assert!(strict_json(br#"{"a":1,"b":{"c":[1,2,3]}}"#, "t").is_ok());
}
