use super::*;
use crate::wifi::state::WifiBss;
use crate::wifi::worker::{RfkillEvent, Secret, WifiCommand};

const INTERFACE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";
const TARGET: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/Networks/0";

fn ready_core() -> Core {
    let mut core = Core::new(true, true);
    core.interface_path = INTERFACE.to_string();
    core.interface_name = "wlan0".to_string();
    core.interface_state = "disconnected".to_string();
    core.state.set_available(true);
    core.state.set_interface_path(INTERFACE);
    core.state.set_interface_name("wlan0");
    core.state.set_interface_state("disconnected");
    core.state.set_powered(true);
    core.radio_powered = true;
    core.published = core.state.to_snapshot(0);
    core
}

fn saved(core: &mut Core, ssid: &[u8], path: &str) {
    core.state.set_network(
        path,
        WifiSavedNetwork {
            path: path.to_string(),
            ssid: ssid.to_vec(),
            key_mgmt: "WPA-PSK".to_string(),
            enabled: true,
        },
    );
}

fn properties(pairs: &[(&str, PropertyValue)]) -> WifiProperties {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), value.clone()))
        .collect()
}

fn token_for(effects: &[Effect], step: Step) -> Token {
    effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Call { token, .. } if token.step == step => Some(token.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no {step:?} call in {effects:?}"))
}

fn logs(effects: &[Effect]) -> Vec<(&'static str, &str)> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Log { event, detail } => Some((*event, detail.as_str())),
            _ => None,
        })
        .collect()
}

fn call_count(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|effect| matches!(effect, Effect::Call { .. }))
        .count()
}

#[test]
fn connect_is_rejected_while_an_attempt_is_in_flight() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);
    core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Cafe".to_vec(),
    }));
    assert!(
        core.attempt.active,
        "the first connect must start an attempt"
    );

    let before = core.published().clone();
    let effects = core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Other".to_vec(),
    }));

    assert_eq!(
        call_count(&effects),
        0,
        "a rejected connect must not touch the bus: {effects:?}"
    );
    let warnings = logs(&effects);
    assert_eq!(warnings.len(), 1, "exactly one warning: {warnings:?}");
    assert_eq!(warnings[0].0, "wifi-command-rejected");
    assert!(
        warnings[0].1.contains("Other"),
        "the warning names the rejected SSID: {}",
        warnings[0].1
    );
    assert_eq!(
        core.published(),
        &before,
        "the published snapshot must stay unchanged"
    );
}

#[test]
fn connect_with_password_is_rejected_without_echoing_the_passphrase() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);
    core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Cafe".to_vec(),
    }));
    let before = core.published().clone();

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Other".to_vec(),
        passphrase: Secret::new("correct horse battery staple"),
    }));

    assert_eq!(
        call_count(&effects),
        0,
        "a rejected connect must not touch the bus: {effects:?}"
    );
    let warnings = logs(&effects);
    assert_eq!(warnings.len(), 1, "exactly one warning: {warnings:?}");
    assert!(
        warnings[0].1.contains("Other"),
        "the warning names the rejected SSID: {}",
        warnings[0].1
    );
    assert!(
        !warnings[0].1.contains("correct horse"),
        "the warning must never contain the passphrase: {}",
        warnings[0].1
    );
    assert_eq!(
        core.published(),
        &before,
        "the published snapshot must stay unchanged"
    );
}

#[test]
fn connect_is_rejected_while_a_forget_is_in_flight() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);
    core.handle(CoreEvent::Command(WifiCommand::Forget {
        ssid: b"Cafe".to_vec(),
    }));
    assert!(
        !core.forget.ssid.is_empty(),
        "the forget owns the network blocks"
    );

    let before = core.published().clone();
    let effects = core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Cafe".to_vec(),
    }));

    assert_eq!(
        call_count(&effects),
        0,
        "a rejected connect must not touch the bus: {effects:?}"
    );
    let warnings = logs(&effects);
    assert_eq!(warnings.len(), 1, "exactly one warning: {warnings:?}");
    assert_eq!(warnings[0].0, "wifi-command-rejected");
    assert!(warnings[0].1.contains("Cafe"), "{}", warnings[0].1);
    assert_eq!(
        core.published(),
        &before,
        "the published snapshot must stay unchanged"
    );
}

#[test]
fn forget_is_rejected_while_an_attempt_is_in_flight() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);
    core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Cafe".to_vec(),
    }));
    let before = core.published().clone();

    let effects = core.handle(CoreEvent::Command(WifiCommand::Forget {
        ssid: b"Cafe".to_vec(),
    }));

    assert_eq!(
        call_count(&effects),
        0,
        "a rejected forget must not touch the bus: {effects:?}"
    );
    assert!(core.forget.ssid.is_empty(), "the forget must not start");
    let warnings = logs(&effects);
    assert_eq!(warnings.len(), 1, "exactly one warning: {warnings:?}");
    assert_eq!(warnings[0].0, "wifi-command-rejected");
    assert!(warnings[0].1.contains("Cafe"), "{}", warnings[0].1);
    assert_eq!(
        core.published(),
        &before,
        "the published snapshot must stay unchanged"
    );
}

#[test]
fn forget_is_rejected_while_a_forget_is_in_flight() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);
    saved(
        &mut core,
        b"Cafe",
        "/fi/w1/wpa_supplicant1/Interfaces/0/Networks/1",
    );
    core.handle(CoreEvent::Command(WifiCommand::Forget {
        ssid: b"Cafe".to_vec(),
    }));
    let queue = core.forget.queue.clone();
    let before = core.published().clone();

    let effects = core.handle(CoreEvent::Command(WifiCommand::Forget {
        ssid: b"Cafe".to_vec(),
    }));

    assert_eq!(
        call_count(&effects),
        0,
        "a rejected forget must not touch the bus: {effects:?}"
    );
    assert_eq!(core.forget.queue, queue, "the queue must stay unchanged");
    let warnings = logs(&effects);
    assert_eq!(warnings.len(), 1, "exactly one warning: {warnings:?}");
    assert_eq!(warnings[0].0, "wifi-command-rejected");
    assert!(warnings[0].1.contains("Cafe"), "{}", warnings[0].1);
    assert_eq!(
        core.published(),
        &before,
        "the published snapshot must stay unchanged"
    );
}

#[test]
fn the_authentication_phase_waits_twenty_five_seconds() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);

    let effects = core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Cafe".to_vec(),
    }));
    let token = token_for(&effects, Step::SelectNetwork);
    let effects = core.handle(CoreEvent::Reply(token, Ok(ReplyValue::Unit)));

    let timer = effects.iter().find_map(|effect| match effect {
        Effect::SetConnectTimer(duration) => Some(*duration),
        _ => None,
    });
    assert_eq!(
        timer,
        Some(CONNECT_TIMEOUT),
        "the authentication phase must wait 25 seconds: {effects:?}"
    );
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(25));

    core.handle(CoreEvent::ConnectTimeout);

    let snapshot = core.published();
    assert_eq!(
        snapshot.last_error, "The connection attempt timed out",
        "the timeout must publish its canonical message"
    );
    assert_eq!(snapshot.failed_ssid, "");
    assert!(!snapshot.last_error_needs_password_retry);
    assert!(
        snapshot
            .networks
            .iter()
            .all(|network| network.pending == WifiOp::None),
        "the timed-out network must not stay pending"
    );
    assert!(!core.attempt.active, "the attempt must be over");
}

#[test]
fn authentication_failure_reasons_offer_a_password_retry() {
    for code in [-2i64, 14, -15, 23] {
        let mut core = waiting_attempt();
        core.handle(CoreEvent::Signal(SignalEvent::PropertiesChanged {
            path: INTERFACE.to_string(),
            properties: properties(&[
                ("State", PropertyValue::String("authenticating".to_string())),
                ("CurrentNetwork", PropertyValue::String(TARGET.to_string())),
                ("DisconnectReason", PropertyValue::Signed(code)),
            ]),
        }));

        let snapshot = core.published();
        assert_eq!(
            snapshot.last_error, "The Wi-Fi password was not accepted",
            "reason {code} must map to the password failure"
        );
        assert_eq!(snapshot.failed_ssid, "Cafe");
        assert!(
            snapshot.last_error_needs_password_retry,
            "reason {code} must offer a password retry"
        );
        assert!(!core.attempt.active, "reason {code} ends the attempt");
    }
}

#[test]
fn other_disconnect_reasons_do_not_claim_a_password_failure() {
    for code in [3i64, 16, 999] {
        let mut core = waiting_attempt();
        core.handle(CoreEvent::Signal(SignalEvent::PropertiesChanged {
            path: INTERFACE.to_string(),
            properties: properties(&[
                ("State", PropertyValue::String("authenticating".to_string())),
                ("CurrentNetwork", PropertyValue::String(TARGET.to_string())),
                ("DisconnectReason", PropertyValue::Signed(code)),
            ]),
        }));

        let snapshot = core.published();
        assert_eq!(
            snapshot.last_error, "",
            "reason {code} is not a password failure"
        );
        assert!(core.attempt.active, "reason {code} keeps the attempt");
    }
}

fn waiting_attempt() -> Core {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Cafe".to_vec(),
        passphrase: Secret::new("correct horse battery"),
    }));
    let token = token_for(&effects, Step::AddNetwork);
    let effects = core.handle(CoreEvent::Reply(
        token,
        Ok(ReplyValue::ObjectPath(TARGET.to_string())),
    ));
    let token = token_for(&effects, Step::SelectNetwork);
    core.handle(CoreEvent::Reply(token, Ok(ReplyValue::Unit)));
    core
}

#[test]
fn ipv4_polling_stops_after_fifteen_one_second_attempts() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);

    let effects = core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Cafe".to_vec(),
    }));
    let token = token_for(&effects, Step::SelectNetwork);
    core.handle(CoreEvent::Reply(token, Ok(ReplyValue::Unit)));

    let effects = core.handle(CoreEvent::Signal(SignalEvent::PropertiesChanged {
        path: INTERFACE.to_string(),
        properties: properties(&[
            ("State", PropertyValue::String("completed".to_string())),
            ("CurrentNetwork", PropertyValue::String(TARGET.to_string())),
        ]),
    }));
    assert!(
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::ResolveIpNow)),
        "a completed connection resolves the address once: {effects:?}"
    );

    let mut retries = 0;
    let mut intervals = Vec::new();
    let mut effects = core.handle(CoreEvent::IpPoll(None));
    while let Some(interval) = effects.iter().find_map(|effect| match effect {
        Effect::SetIpTimer(interval) => Some(*interval),
        _ => None,
    }) {
        intervals.push(interval);
        retries += 1;
        effects = core.handle(CoreEvent::IpPoll(None));
    }

    assert_eq!(
        retries, IP_POLL_ATTEMPTS,
        "the IPv4 poll budget must be 15 attempts, got {retries}"
    );
    assert_eq!(IP_POLL_ATTEMPTS, 15);
    assert!(
        intervals
            .iter()
            .all(|interval| *interval == Duration::from_secs(1)),
        "every poll must be one second apart: {intervals:?}"
    );
}

#[test]
fn a_resolved_address_stops_the_polling() {
    let mut core = ready_core();
    let effects = core.handle(CoreEvent::IpPoll(Some("192.0.2.7".to_string())));
    assert_eq!(core.published().ip_address, "192.0.2.7");
    assert!(effects
        .iter()
        .any(|effect| matches!(effect, Effect::CancelIpTimer)));
    assert!(!effects
        .iter()
        .any(|effect| matches!(effect, Effect::SetIpTimer(_))));
}

#[test]
fn leaving_interface_disabled_starts_an_automatic_scan() {
    let mut core = ready_core();
    core.interface_state = "interface_disabled".to_string();
    core.state.set_interface_state("interface_disabled");
    core.rfkill_known = false;

    let effects = core.handle(CoreEvent::Signal(SignalEvent::PropertiesChanged {
        path: INTERFACE.to_string(),
        properties: properties(&[("State", PropertyValue::String("disconnected".to_string()))]),
    }));

    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            Effect::Call { token, call: Call::Scan } if token.step == Step::AutoScan
        )),
        "the automatic scan must run when the interface leaves interface_disabled: {effects:?}"
    );
}

#[test]
fn rfkill_events_set_power_and_the_hard_block() {
    let mut core = ready_core();
    let effects = core.handle(CoreEvent::Rfkill(vec![RfkillEvent {
        idx: 0,
        kind: crate::wifi::worker::RFKILL_TYPE_WLAN,
        op: 2,
        soft: 1,
        hard: 1,
    }]));

    assert!(!core.published().powered, "soft block means unpowered");
    assert!(core.published().hard_blocked, "the hard block is mirrored");
    assert!(effects
        .iter()
        .any(|effect| matches!(effect, Effect::Publish)));

    let before = core.published().clone();
    let effects = core.handle(CoreEvent::Rfkill(vec![RfkillEvent {
        idx: 0,
        kind: 2,
        op: 2,
        soft: 0,
        hard: 0,
    }]));
    assert!(effects.is_empty(), "a non-WLAN switch is ignored");
    assert_eq!(core.published(), &before);
}

#[test]
fn powering_the_radio_is_written_before_the_snapshot_changes() {
    let mut core = ready_core();
    let effects = core.handle(CoreEvent::Command(WifiCommand::SetPowered(false)));
    assert!(
        matches!(effects.as_slice(), [Effect::WriteRfkill { powered: false }]),
        "the request must be written to rfkill first: {effects:?}"
    );

    core.handle(CoreEvent::RfkillWritten {
        powered: false,
        result: Ok(()),
    });
    assert!(!core.published().powered);

    let mut core = ready_core();
    core.rfkill_available = false;
    core.handle(CoreEvent::Command(WifiCommand::SetPowered(true)));
    assert_eq!(
        core.published().last_error,
        "The Wi-Fi radio cannot be controlled"
    );
}

#[test]
fn an_unsaved_open_network_is_added_without_a_password() {
    let mut core = ready_core();
    core.state.set_bss(
        "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0",
        WifiBss {
            path: "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0".to_string(),
            ssid: b"Open".to_vec(),
            ..WifiBss::default()
        },
    );

    let effects = core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Open".to_vec(),
    }));
    let block = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Call {
                call: Call::AddNetwork { block },
                ..
            } => Some(block),
            _ => None,
        })
        .expect("an unsaved open network is added");

    assert_eq!(block.key_mgmt, "NONE");
    assert!(block.psk.is_none());
    assert_eq!(block.ssid, b"Open");
}

#[test]
fn a_sae_network_sets_the_management_frame_protection() {
    let mut core = ready_core();
    core.state.set_bss(
        "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0",
        WifiBss {
            path: "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0".to_string(),
            ssid: b"Modern".to_vec(),
            key_mgmt: vec!["SAE".to_string()],
            ..WifiBss::default()
        },
    );

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Modern".to_vec(),
        passphrase: Secret::new("correct horse battery"),
    }));
    let block = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Call {
                call: Call::AddNetwork { block },
                ..
            } => Some(block),
            _ => None,
        })
        .expect("a SAE network is added");

    assert_eq!(block.key_mgmt, "SAE");
    assert_eq!(block.ieee80211w, Some(2));
    assert!(matches!(block.psk, Some(PskValue::Ascii(_))));
}

#[test]
fn a_sixty_four_hex_passphrase_becomes_the_raw_key() {
    let mut core = ready_core();
    core.state.set_bss(
        "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0",
        WifiBss {
            path: "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0".to_string(),
            ssid: b"Hex".to_vec(),
            key_mgmt: vec!["WPA-PSK".to_string()],
            ..WifiBss::default()
        },
    );

    let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Hex".to_vec(),
        passphrase: Secret::new(key),
    }));
    let block = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Call {
                call: Call::AddNetwork { block },
                ..
            } => Some(block),
            _ => None,
        })
        .expect("a hex network is added");

    assert_eq!(block.key_mgmt, "WPA-PSK");
    match &block.psk {
        Some(PskValue::Raw(bytes)) => {
            assert_eq!(bytes.len(), 32);
            assert_eq!(bytes[0], 0x00);
            assert_eq!(bytes[1], 0x11);
            assert_eq!(bytes[31], 0xff);
        }
        other => panic!("a 64-hex passphrase must be sent raw: {other:?}"),
    }
}

#[test]
fn an_invalid_passphrase_is_refused_before_the_attempt() {
    let mut core = ready_core();
    core.state.set_bss(
        "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0",
        WifiBss {
            path: "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0".to_string(),
            ssid: b"Modern".to_vec(),
            key_mgmt: vec!["WPA-PSK".to_string()],
            ..WifiBss::default()
        },
    );

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Modern".to_vec(),
        passphrase: Secret::new("short"),
    }));

    assert!(call_count(&effects) == 0, "{effects:?}");
    assert_eq!(
        core.published().last_error,
        "Password must be between 8 and 63 characters"
    );
    assert!(core.published().last_error_needs_password_retry);
    assert!(!core.attempt.active);
}

const BSS: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/0";
const CREATED: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/Networks/9";
const DUPLICATE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/Networks/10";

fn personal_bss(ssid: &[u8]) -> WifiBss {
    WifiBss {
        path: BSS.to_string(),
        ssid: ssid.to_vec(),
        key_mgmt: vec!["WPA-PSK".to_string()],
        ..WifiBss::default()
    }
}

#[test]
fn a_stale_add_network_reply_removes_the_orphan_block() {
    let mut core = ready_core();
    core.state.set_bss(
        BSS,
        WifiBss {
            path: BSS.to_string(),
            ssid: b"Open".to_vec(),
            ..WifiBss::default()
        },
    );

    let effects = core.handle(CoreEvent::Command(WifiCommand::Connect {
        ssid: b"Open".to_vec(),
    }));
    let token = token_for(&effects, Step::AddNetwork);

    core.handle(CoreEvent::Command(WifiCommand::Disconnect));
    let effects = core.handle(CoreEvent::Reply(
        token,
        Ok(ReplyValue::ObjectPath(CREATED.to_string())),
    ));

    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            Effect::Call { token, call: Call::RemoveNetwork { path } }
                if token.step == Step::Quiet && path == CREATED
        )),
        "the orphan block must be removed quietly: {effects:?}"
    );
    assert!(!core.attempt.active);
}

#[test]
fn a_failed_attempt_removes_only_the_block_it_created() {
    let mut core = ready_core();
    core.state.set_bss(BSS, personal_bss(b"Modern"));
    saved(&mut core, b"Modern", TARGET);

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Modern".to_vec(),
        passphrase: Secret::new("correct horse battery"),
    }));
    let token = token_for(&effects, Step::AddNetwork);
    let effects = core.handle(CoreEvent::Reply(
        token,
        Ok(ReplyValue::ObjectPath(CREATED.to_string())),
    ));
    let token = token_for(&effects, Step::SelectNetwork);
    let effects = core.handle(CoreEvent::Reply(
        token,
        Err("The Wi-Fi service is not available".to_string()),
    ));

    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            Effect::Call { token, call: Call::RemoveNetwork { path } }
                if token.step == Step::Quiet && path == CREATED
        )),
        "the block this attempt created is removed: {effects:?}"
    );
    assert!(
        !effects.iter().any(|effect| matches!(
            effect,
            Effect::Call { call: Call::RemoveNetwork { path }, .. } if path == TARGET
        )),
        "an existing block must survive a failed attempt: {effects:?}"
    );
    assert_eq!(
        core.published().last_error,
        "The Wi-Fi service is not available"
    );
    assert_eq!(core.published().failed_ssid, "Modern");
    assert!(core.published().last_error_needs_password_retry);
}

#[test]
fn a_created_network_finalizes_against_the_live_network_list() {
    let mut core = ready_core();
    core.state.set_bss(BSS, personal_bss(b"Modern"));

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Modern".to_vec(),
        passphrase: Secret::new("correct horse battery"),
    }));
    let token = token_for(&effects, Step::AddNetwork);
    let effects = core.handle(CoreEvent::Reply(
        token,
        Ok(ReplyValue::ObjectPath(CREATED.to_string())),
    ));
    let token = token_for(&effects, Step::SelectNetwork);
    core.handle(CoreEvent::Reply(token, Ok(ReplyValue::Unit)));

    core.handle(CoreEvent::Signal(SignalEvent::NetworkSelected {
        path: CREATED.to_string(),
    }));
    let effects = core.handle(CoreEvent::Signal(SignalEvent::PropertiesChanged {
        path: INTERFACE.to_string(),
        properties: properties(&[
            ("State", PropertyValue::String("completed".to_string())),
            ("CurrentNetwork", PropertyValue::String(CREATED.to_string())),
        ]),
    }));

    let networks_token = token_for(&effects, Step::FinalizeNetworks);
    assert!(
        effects.iter().any(|effect| matches!(
            effect,
            Effect::SetConnectTimer(duration) if *duration == FINALIZE_TIMEOUT
        )),
        "the reconciliation is bounded: {effects:?}"
    );

    let effects = core.handle(CoreEvent::Reply(
        networks_token,
        Ok(ReplyValue::NetworkPaths(vec![
            CREATED.to_string(),
            DUPLICATE.to_string(),
        ])),
    ));
    let mut pending: Vec<Token> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Call { token, .. } if token.step == Step::FinalizeNetworkProperties => {
                Some(token.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        pending.len(),
        2,
        "every unknown live path is resolved: {effects:?}"
    );

    let mut last = Vec::new();
    for token in pending.drain(..) {
        last = core.handle(CoreEvent::Reply(
            token,
            Ok(ReplyValue::Properties(properties(&[
                ("SSID", PropertyValue::Bytes(b"Modern".to_vec())),
                ("key_mgmt", PropertyValue::String("WPA-PSK".to_string())),
            ]))),
        ));
    }

    let remove = last
        .iter()
        .find_map(|effect| match effect {
            Effect::Call {
                token,
                call: Call::RemoveNetwork { path },
            } if token.step == Step::Finalize => Some((token.clone(), path.clone())),
            _ => None,
        })
        .expect("the duplicate block is removed");
    assert_eq!(remove.1, DUPLICATE);

    let effects = core.handle(CoreEvent::Reply(remove.0, Ok(ReplyValue::Unit)));
    let save = effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Call {
                token,
                call: Call::SaveConfig,
            } if token.step == Step::Finalize => Some(token.clone()),
            _ => None,
        })
        .expect("a created network is saved");
    core.handle(CoreEvent::Reply(save, Ok(ReplyValue::Unit)));

    assert!(core.published().connected);
    assert_eq!(core.published().active_ssid, "Modern");
    assert!(!core.published().last_error_needs_password_retry);
    assert!(!core.attempt.active);
}

#[test]
fn the_daemon_leaving_the_bus_clears_the_snapshot() {
    let mut core = ready_core();
    saved(&mut core, b"Cafe", TARGET);

    core.handle(CoreEvent::Signal(SignalEvent::NameOwnerChanged {
        name: SERVICE.to_string(),
        new_owner: String::new(),
    }));

    let snapshot = core.published();
    assert!(!snapshot.available);
    assert!(snapshot.networks.is_empty());
    assert_eq!(snapshot.interface_name, "");
    assert_eq!(snapshot.active_ssid, "");
}

#[test]
fn a_failure_signal_before_the_select_reply_still_publishes_the_auth_error() {
    let mut core = ready_core();
    core.state.set_bss(BSS, personal_bss(b"Modern"));

    let effects = core.handle(CoreEvent::Command(WifiCommand::ConnectWithPassword {
        ssid: b"Modern".to_vec(),
        passphrase: Secret::new("correct horse battery"),
    }));
    let add = token_for(&effects, Step::AddNetwork);
    let effects = core.handle(CoreEvent::Reply(
        add,
        Ok(ReplyValue::ObjectPath(CREATED.to_string())),
    ));
    let select = token_for(&effects, Step::SelectNetwork);

    core.handle(CoreEvent::Signal(SignalEvent::PropertiesChanged {
        path: INTERFACE.to_string(),
        properties: properties(&[
            ("State", PropertyValue::String("disconnected".to_string())),
            ("DisconnectReason", PropertyValue::Signed(-15)),
        ]),
    }));
    assert!(
        core.attempt.active,
        "the Selecting phase does not act on the early failure"
    );

    core.handle(CoreEvent::Reply(select, Ok(ReplyValue::Unit)));

    let snapshot = core.published();
    assert_eq!(snapshot.last_error, "The Wi-Fi password was not accepted");
    assert_eq!(snapshot.failed_ssid, "Modern");
    assert!(snapshot.last_error_needs_password_retry);
    assert!(!core.attempt.active);
    assert!(
        !snapshot
            .networks
            .iter()
            .any(|network| network.pending == WifiOp::Connecting),
        "the failed network is not left pending"
    );
}
