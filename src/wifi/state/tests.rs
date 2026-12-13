use super::*;
use serde_json::json;

fn make_bss(path: &str, ssid: &[u8], signal: i32, key_mgmt: &[&str]) -> WifiBss {
    WifiBss {
        path: path.to_string(),
        ssid: ssid.to_vec(),
        bssid: "AA:BB:CC:DD:EE:FF".to_string(),
        signal,
        frequency: 2412,
        key_mgmt: key_mgmt.iter().map(|suite| (*suite).to_string()).collect(),
    }
}

fn make_network(path: &str, ssid: &[u8], key_mgmt: &str) -> WifiSavedNetwork {
    WifiSavedNetwork {
        path: path.to_string(),
        ssid: ssid.to_vec(),
        key_mgmt: key_mgmt.to_string(),
        enabled: true,
    }
}

fn sorted_state() -> WifiState {
    let mut state = WifiState::new();
    state.set_available(true);
    state.set_interface_path("/fi/w1/wpa_supplicant1/Interfaces/1");
    state.set_interface_name("wlan0");
    state.set_interface_state("completed");
    state.set_active_ssid(b"Home");

    state.set_network(
        "/network/home",
        make_network("/network/home", b"Home", "WPA-PSK"),
    );
    state.set_network(
        "/network/alpha",
        make_network("/network/alpha", b"Alpha", "WPA-PSK"),
    );
    state.set_network(
        "/network/zulu",
        make_network("/network/zulu", b"Zulu", "WPA-PSK"),
    );

    state.set_bss(
        "/bss/home",
        make_bss("/bss/home", b"Home", -70, &["WPA-PSK"]),
    );
    state.set_bss(
        "/bss/alpha",
        make_bss("/bss/alpha", b"Alpha", -75, &["WPA-PSK"]),
    );
    state.set_bss(
        "/bss/beta",
        make_bss("/bss/beta", b"Beta", -40, &["WPA-PSK"]),
    );
    state.set_bss(
        "/bss/echo",
        make_bss("/bss/echo", b"Echo", -40, &["WPA-PSK"]),
    );
    state.set_bss(
        "/bss/gamma",
        make_bss("/bss/gamma", b"Gamma", -90, &["WPA-PSK"]),
    );

    state
}

fn golden_snapshot() -> WifiSnapshot {
    let mut state = WifiState::new();
    state.set_available(true);
    state.set_powered(true);
    state.set_interface_path("/fi/w1/wpa_supplicant1/Interfaces/0");
    state.set_interface_name("wlan0");
    state.set_interface_state("completed");
    state.set_active_ssid(b"Cafe");
    state.set_ip_address("192.168.1.42");
    state.set_network(
        "/network/cafe",
        make_network("/network/cafe", b"Cafe", "WPA-PSK"),
    );
    state.set_bss(
        "/bss/cafe",
        make_bss("/bss/cafe", b"Cafe", -54, &["WPA-PSK"]),
    );
    state.to_snapshot(1)
}

#[test]
fn ssids_are_decoded_and_encoded() {
    let nul_bytes = b"nul\0byte".to_vec();
    let raw_bytes = b"raw\0bytes".to_vec();

    assert_eq!(
        WifiState::decode_ssid("\"Cafe WiFi\""),
        b"Cafe WiFi".to_vec()
    );

    assert_eq!(
        WifiState::decode_ssid("436166652057694669"),
        b"Cafe WiFi".to_vec()
    );
    assert_eq!(
        WifiState::decode_ssid("436166C3A9"),
        b"Caf\xc3\xa9".to_vec()
    );

    assert_eq!(
        WifiState::decode_ssid(r#""quote\"inside""#),
        b"quote\"inside".to_vec()
    );
    assert_eq!(
        WifiState::decode_ssid(r#""back\\slash""#),
        b"back\\slash".to_vec()
    );
    assert_eq!(
        WifiState::decode_ssid(r#""tab\there""#),
        b"tab\there".to_vec()
    );
    assert_eq!(WifiState::decode_ssid(r#""nul\x00byte""#), nul_bytes);

    assert_eq!(WifiState::decode_ssid("plain"), b"plain".to_vec());

    assert_eq!(WifiState::encode_ssid(b"Cafe WiFi"), r#""Cafe WiFi""#);
    assert_eq!(
        WifiState::encode_ssid(b"with space and ~"),
        r#""with space and ~""#
    );

    assert_eq!(
        WifiState::encode_ssid(b"with\"quote"),
        "776974682271756f7465"
    );
    assert_eq!(
        WifiState::encode_ssid(b"back\\slash"),
        "6261636b5c736c617368"
    );
    assert_eq!(WifiState::encode_ssid(b"nul\0byte"), "6e756c0062797465");
    assert_eq!(WifiState::encode_ssid(b"Caf\xc3\xa9"), "436166c3a9");

    assert!(WifiState::encode_ssid(b"").is_empty());

    assert_eq!(
        WifiState::decode_ssid(&WifiState::encode_ssid(b"Round Trip")),
        b"Round Trip".to_vec()
    );
    assert_eq!(
        WifiState::decode_ssid(&WifiState::encode_ssid(&raw_bytes)),
        raw_bytes
    );
}

#[test]
fn bssids_are_deduplicated_by_ssid() {
    let mut state = WifiState::new();
    state.set_available(true);

    state.set_bss("/bss/1", make_bss("/bss/1", b"Cafe", -80, &["WPA-PSK"]));
    state.set_bss("/bss/2", make_bss("/bss/2", b"Cafe", -35, &["SAE"]));
    state.set_bss("/bss/3", make_bss("/bss/3", b"Cafe", -60, &["WPA-PSK"]));

    state.set_bss("/bss/hidden", make_bss("/bss/hidden", b"", -20, &[]));
    state.set_bss("/bss/zero", make_bss("/bss/zero", b"\0\0", -20, &[]));

    state.set_bss(
        "/bss/other",
        make_bss("/bss/other", b"Other", -55, &["WPA-PSK"]),
    );

    let snapshot = state.to_snapshot(1);
    assert_eq!(snapshot.networks.len(), 2);

    let cafe = snapshot
        .networks
        .iter()
        .find(|network| network.ssid == "Cafe")
        .expect("Cafe network");
    assert!(cafe.visible);
    assert!(!cafe.saved);
    assert!(!cafe.connected);
    assert_eq!(cafe.rssi, -35);
    assert_eq!(cafe.signal, 100);
    assert_eq!(cafe.security, WifiSecurity::Personal);
    assert_eq!(cafe.preferred_key_mgmt, WifiKeyMgmt::Sae);

    state.remove_bss("/bss/other");
    assert_eq!(state.to_snapshot(2).networks.len(), 1);
}

#[test]
fn networks_are_ordered_by_state_then_signal_then_name() {
    let snapshot = sorted_state().to_snapshot(9);

    assert_eq!(snapshot.sequence, 9);
    assert!(snapshot.available);
    assert!(snapshot.connected);
    assert_eq!(snapshot.active_ssid, "Home");
    assert_eq!(snapshot.networks.len(), 6);

    let ssids: Vec<&str> = snapshot
        .networks
        .iter()
        .map(|network| network.ssid.as_str())
        .collect();
    assert_eq!(
        ssids,
        vec!["Home", "Alpha", "Beta", "Echo", "Gamma", "Zulu"]
    );

    assert!(snapshot.networks[0].connected);
    assert!(snapshot.networks[0].saved);
    assert!(snapshot.networks[0].visible);

    assert!(!snapshot.networks[1].connected);
    assert!(snapshot.networks[1].saved);
    assert!(snapshot.networks[1].visible);

    assert!(!snapshot.networks[2].saved);
    assert!(snapshot.networks[2].visible);

    assert!(snapshot.networks[5].saved);
    assert!(!snapshot.networks[5].visible);
    assert_eq!(snapshot.networks[5].rssi, -100);
    assert_eq!(snapshot.networks[5].signal, 0);
    assert_eq!(snapshot.networks[5].security, WifiSecurity::Personal);
    assert_eq!(snapshot.networks[5].preferred_key_mgmt, WifiKeyMgmt::WpaPsk);
}

#[test]
fn signal_strength_becomes_a_percentage() {
    assert_eq!(WifiState::signal_percentage(-35), 100);
    assert_eq!(WifiState::signal_percentage(-50), 100);
    assert_eq!(WifiState::signal_percentage(-75), 50);
    assert_eq!(WifiState::signal_percentage(-99), 2);
    assert_eq!(WifiState::signal_percentage(-100), 0);
    assert_eq!(WifiState::signal_percentage(-120), 0);

    assert_eq!(WifiState::signal_percentage(0), 0);
    assert_eq!(WifiState::signal_percentage(10), 0);
}

#[test]
fn security_is_classified_from_key_management() {
    assert_eq!(
        WifiState::classify_security::<&str>(&[]),
        WifiSecurity::Open
    );
    assert_eq!(
        WifiState::preferred_key_mgmt::<&str>(&[]),
        WifiKeyMgmt::None
    );

    assert_eq!(WifiState::classify_security(&["NONE"]), WifiSecurity::Open);
    assert_eq!(WifiState::preferred_key_mgmt(&["NONE"]), WifiKeyMgmt::None);

    assert_eq!(
        WifiState::classify_security(&["WPA-PSK"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["WPA-PSK"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-psk"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-psk"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["WPA-PSK-SHA256"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["WPA-PSK-SHA256"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["WPA-PSK", "SAE"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["WPA-PSK", "SAE"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["SAE"]),
        WifiSecurity::Personal
    );
    assert_eq!(WifiState::preferred_key_mgmt(&["SAE"]), WifiKeyMgmt::Sae);

    assert_eq!(
        WifiState::classify_security(&["WPA-EAP"]),
        WifiSecurity::Enterprise
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["WPA-EAP"]),
        WifiKeyMgmt::WpaEap
    );

    assert_eq!(
        WifiState::classify_security(&["WPA-EAP", "WPA-PSK"]),
        WifiSecurity::Enterprise
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["WPA-EAP", "WPA-PSK"]),
        WifiKeyMgmt::WpaEap
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-psk-sha256"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-psk-sha256"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-ft-psk"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-ft-psk"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["ft-psk"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["ft-psk"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["ft-sae"]),
        WifiSecurity::Personal
    );
    assert_eq!(WifiState::preferred_key_mgmt(&["ft-sae"]), WifiKeyMgmt::Sae);

    assert_eq!(
        WifiState::classify_security(&["ft-sae-ext-key"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["ft-sae-ext-key"]),
        WifiKeyMgmt::Sae
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-ft-psk", "sae"]),
        WifiSecurity::Personal
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-ft-psk", "sae"]),
        WifiKeyMgmt::WpaPsk
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-eap-sha256"]),
        WifiSecurity::Enterprise
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-eap-sha256"]),
        WifiKeyMgmt::WpaEap
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-ft-eap"]),
        WifiSecurity::Enterprise
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-ft-eap"]),
        WifiKeyMgmt::WpaEap
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-eap-suite-b"]),
        WifiSecurity::Enterprise
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-eap-suite-b"]),
        WifiKeyMgmt::WpaEap
    );

    assert_eq!(
        WifiState::classify_security(&["wpa-eap-sha384"]),
        WifiSecurity::Enterprise
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["wpa-eap-sha384"]),
        WifiKeyMgmt::WpaEap
    );

    assert_eq!(WifiState::classify_security(&["OWE"]), WifiSecurity::Open);
    assert_eq!(WifiState::preferred_key_mgmt(&["OWE"]), WifiKeyMgmt::None);
    assert_eq!(
        WifiState::classify_security(&["WPA-NONE"]),
        WifiSecurity::Open
    );
    assert_eq!(
        WifiState::preferred_key_mgmt(&["WPA-NONE"]),
        WifiKeyMgmt::None
    );
}

#[test]
fn passphrases_are_validated() {
    let symbols = b" ~!@#$%^&*()_+{}";

    assert!(!WifiState::validate_passphrase(b""));
    assert!(!WifiState::validate_passphrase(b"1234567"));
    assert!(WifiState::validate_passphrase(b"12345678"));
    assert!(WifiState::validate_passphrase(&[b'a'; 63]));
    assert!(WifiState::validate_passphrase(symbols));

    assert!(!WifiState::validate_passphrase("pässword".as_bytes()));
    assert!(!WifiState::validate_passphrase(&[0x1f; 8]));
    assert!(!WifiState::validate_passphrase(&[0x7f; 8]));

    assert!(WifiState::validate_passphrase(&[b'a'; 64]));
    assert!(WifiState::validate_passphrase(&[b'A'; 64]));
    assert!(WifiState::validate_passphrase(&[b'0'; 64]));
    assert!(!WifiState::validate_passphrase(&[b'z'; 64]));

    let mut invalid = vec![b'a'; 63];
    invalid.push(b'g');
    assert!(!WifiState::validate_passphrase(&invalid));
}

#[test]
fn errors_do_not_echo_credentials() {
    let described = WifiState::describe_error(
        "fi.w1.wpa_supplicant1.InvalidArgs",
        "psk \"hunter2hunter2\" invalid",
    );
    assert_eq!(described, "The network settings were not accepted");
    assert!(!described.contains("hunter2"));

    assert_eq!(
        WifiState::describe_error("fi.w1.wpa_supplicant1.NetworkUnknown", ""),
        "The network is no longer known"
    );
    assert_eq!(
        WifiState::describe_error("fi.w1.wpa_supplicant1.InterfaceDisabled", ""),
        "The Wi-Fi interface is disabled"
    );
    assert_eq!(
        WifiState::describe_error("fi.w1.wpa_supplicant1.Interface.ScanError", ""),
        "The scan failed"
    );
    assert_eq!(
        WifiState::describe_error("fi.w1.wpa_supplicant1.ConnectChannelUnavailable", ""),
        "The Wi-Fi service is busy"
    );
    assert_eq!(
        WifiState::describe_error("fi.w1.wpa_supplicant1.ConnectUnspecifiedError", ""),
        "The Wi-Fi operation failed"
    );
    assert_eq!(
        WifiState::describe_error("org.freedesktop.DBus.Error.ServiceUnknown", ""),
        "The Wi-Fi service is not running"
    );
    assert_eq!(
        WifiState::describe_error("org.freedesktop.DBus.Error.AccessDenied", ""),
        "Access to the Wi-Fi service was denied"
    );

    assert_eq!(
        WifiState::describe_error("org.example.Error.Custom", "Something specific"),
        "Something specific"
    );
    assert_eq!(
        WifiState::describe_error("org.example.Error.Custom", ""),
        "org.example.Error.Custom"
    );

    let message = WifiState::passphrase_error();
    assert_eq!(message, "Password must be between 8 and 63 characters");
    assert!(!message.contains("hunter2"));
}

#[test]
fn password_failures_carry_retry_information() {
    let mut state = WifiState::new();
    state.set_last_error("The Wi-Fi password was not accepted", b"Cafe", true);

    let mut snapshot = state.to_snapshot(1);
    assert_eq!(snapshot.failed_ssid, "Cafe");
    assert!(snapshot.last_error_needs_password_retry);

    state.set_last_error("The scan failed", b"", true);
    snapshot = state.to_snapshot(2);
    assert!(snapshot.failed_ssid.is_empty());
    assert!(!snapshot.last_error_needs_password_retry);

    state.set_last_error("The Wi-Fi password was not accepted", b"Cafe", true);
    state.set_last_error("", b"", false);
    snapshot = state.to_snapshot(3);
    assert!(snapshot.failed_ssid.is_empty());
    assert!(!snapshot.last_error_needs_password_retry);

    state.set_last_error("The Wi-Fi password was not accepted", b"Cafe", true);
    state.clear();
    snapshot = state.to_snapshot(4);
    assert!(snapshot.failed_ssid.is_empty());
    assert!(!snapshot.last_error_needs_password_retry);
}

#[test]
fn repeated_errors_advance_the_error_sequence() {
    let mut state = WifiState::new();
    assert_eq!(state.to_snapshot(1).error_sequence, 0);

    state.set_last_error("The Wi-Fi password was not accepted", b"", false);
    let first = state.to_snapshot(2);
    assert_eq!(first.error_sequence, 1);
    assert_eq!(first.last_error, "The Wi-Fi password was not accepted");

    state.set_last_error("The Wi-Fi password was not accepted", b"", false);
    let second = state.to_snapshot(3);
    assert_eq!(second.error_sequence, 2);
    assert_eq!(second.last_error, first.last_error);

    state.set_last_error("", b"", false);
    assert_eq!(state.to_snapshot(4).error_sequence, 2);

    state.set_last_error("Another failure", b"", false);
    assert_eq!(state.to_snapshot(5).error_sequence, 3);

    state.clear();
    assert_eq!(state.to_snapshot(6).error_sequence, 0);
}

#[test]
fn interface_state_and_pending_reach_the_snapshot() {
    let mut state = WifiState::new();
    state.set_available(true);
    state.set_powered(true);
    state.set_hard_blocked(false);
    state.set_scanning(true);
    state.set_interface_path("/fi/w1/wpa_supplicant1/Interfaces/1");
    state.set_interface_name("wlan0");
    state.set_interface_state("scanning");
    state.set_ip_address("192.168.1.5");
    state.set_last_error("The Wi-Fi operation failed", b"", false);
    state.set_bss(
        "/bss/cafe",
        make_bss("/bss/cafe", b"Cafe", -60, &["WPA-PSK"]),
    );
    state.set_pending(b"Cafe", WifiOp::Connecting);

    let mut snapshot = state.to_snapshot(4);
    assert!(snapshot.available);
    assert!(snapshot.powered);
    assert!(!snapshot.hard_blocked);
    assert!(snapshot.scanning);
    assert_eq!(
        snapshot.interface_path,
        "/fi/w1/wpa_supplicant1/Interfaces/1"
    );
    assert_eq!(snapshot.interface_name, "wlan0");
    assert_eq!(snapshot.state, "scanning");
    assert!(!snapshot.connected);
    assert!(snapshot.active_ssid.is_empty());
    assert_eq!(snapshot.ip_address, "192.168.1.5");
    assert_eq!(snapshot.last_error, "The Wi-Fi operation failed");
    assert_eq!(snapshot.networks.len(), 1);
    assert_eq!(snapshot.networks[0].pending, WifiOp::Connecting);

    state.set_interface_state("completed");
    state.set_active_ssid(b"Cafe");
    state.set_scanning(false);
    state.clear_pending(b"Cafe");
    state.set_last_error("", b"", false);

    snapshot = state.to_snapshot(5);
    assert!(snapshot.connected);
    assert_eq!(snapshot.networks.len(), 1);
    assert!(snapshot.networks[0].connected);
    assert_eq!(snapshot.networks[0].pending, WifiOp::None);
    assert!(snapshot.last_error.is_empty());

    state.clear();
    let cleared = state.to_snapshot(6);
    assert!(!cleared.available);
    assert!(!cleared.powered);
    assert!(cleared.networks.is_empty());
    assert!(cleared.active_ssid.is_empty());
}

#[test]
fn the_snapshot_golden_fixture_round_trips() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/wifi-snapshot.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    let snapshot = golden_snapshot();

    assert_eq!(serde_json::to_value(&snapshot).expect("serialize"), golden);
    let parsed: WifiSnapshot = serde_json::from_value(golden).expect("deserialize");
    assert_eq!(parsed, snapshot);
}

#[test]
fn the_unavailable_golden_fixture_is_the_default_snapshot() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/wifi-unavailable.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    assert_eq!(
        serde_json::to_value(WifiSnapshot::default()).expect("serialize"),
        golden
    );
    assert_eq!(golden["available"], json!(false));
    assert_eq!(golden["networks"], json!([]));
    assert_eq!(golden["sequence"], json!(0));
}

#[test]
fn the_event_golden_fixture_carries_the_unavailable_snapshot() {
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/data/wifi-event.golden.json"))
            .expect("golden fixture is valid JSON");
    assert_eq!(golden["schema"], json!("nitropie.rpc-event"));
    assert_eq!(golden["version"], json!(1));
    assert_eq!(golden["topic"], json!("wifi"));
    assert_eq!(
        golden["snapshot"],
        serde_json::to_value(WifiSnapshot::default()).expect("serialize")
    );

    let snapshot: WifiSnapshot =
        serde_json::from_value(golden["snapshot"].clone()).expect("deserialize snapshot");
    assert_eq!(snapshot, WifiSnapshot::default());
}
