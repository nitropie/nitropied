use super::worker::{Secret, WifiCommand};
use crate::sys::zeroize_volatile;
use crate::wifi::state::{
    WifiBss, WifiKeyMgmt, WifiOp, WifiSavedNetwork, WifiSecurity, WifiSnapshot, WifiState,
};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

pub(crate) const SERVICE: &str = "fi.w1.wpa_supplicant1";
pub(crate) const SERVICE_PATH: &str = "/fi/w1/wpa_supplicant1";
pub(crate) const SERVICE_INTERFACE: &str = "fi.w1.wpa_supplicant1";
pub(crate) const INTERFACE_INTERFACE: &str = "fi.w1.wpa_supplicant1.Interface";
pub(crate) const BSS_INTERFACE: &str = "fi.w1.wpa_supplicant1.BSS";
pub(crate) const NETWORK_INTERFACE: &str = "fi.w1.wpa_supplicant1.Network";
pub(crate) const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
pub(crate) const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const FINALIZE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const IP_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const IP_POLL_ATTEMPTS: u32 = 15;

const CONNECT_TIMEOUT_MESSAGE: &str = "The connection attempt timed out";
const AUTH_FAILURE_MESSAGE: &str = "The Wi-Fi password was not accepted";
const CONNECTION_FAILED_MESSAGE: &str = "The connection attempt failed";
const SERVICE_UNAVAILABLE_MESSAGE: &str = "The Wi-Fi service is not available";
const NO_INTERFACE_MESSAGE: &str = "There is no Wi-Fi interface";
const ENTERPRISE_MESSAGE: &str = "Enterprise networks cannot be configured here";
const UNKNOWN_NETWORK_MESSAGE: &str = "The network is no longer known";
const RADIO_UNCONTROLLABLE_MESSAGE: &str = "The Wi-Fi radio cannot be controlled";
const RADIO_CHANGE_FAILED_MESSAGE: &str = "The Wi-Fi radio state could not be changed";
const ADD_NETWORK_FAILED_MESSAGE: &str = "The Wi-Fi service did not create the network";

fn is_authentication_failure(reason: i64) -> bool {
    matches!(reason.unsigned_abs(), 2 | 14 | 15 | 23)
}

fn is_in_progress_state(state: &str) -> bool {
    matches!(
        state,
        "authenticating" | "associating" | "associated" | "4way_handshake" | "group_handshake"
    )
}

fn is_disconnected_state(state: &str) -> bool {
    matches!(state, "disconnected" | "inactive")
}

fn is_hexadecimal_key(text: &[u8]) -> bool {
    text.len() == 64 && text.iter().all(|byte| byte.is_ascii_hexdigit())
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => byte - b'A' + 10,
    }
}

pub(crate) enum PskValue {
    Ascii(Secret),
    Raw(Vec<u8>),
}

impl Drop for PskValue {
    fn drop(&mut self) {
        if let PskValue::Raw(bytes) = self {
            zeroize_volatile(bytes);
        }
    }
}

impl fmt::Debug for PskValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PskValue([redacted])")
    }
}

pub(crate) struct NetworkBlock {
    pub(crate) ssid: Vec<u8>,
    pub(crate) key_mgmt: &'static str,
    pub(crate) ieee80211w: Option<u32>,
    pub(crate) psk: Option<PskValue>,
}

impl fmt::Debug for NetworkBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NetworkBlock")
            .field("ssid", &String::from_utf8_lossy(&self.ssid))
            .field("key_mgmt", &self.key_mgmt)
            .field("ieee80211w", &self.ieee80211w)
            .field("psk", &self.psk.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

#[derive(Debug)]
pub(crate) enum Call {
    Interfaces,
    Ifname {
        path: String,
    },
    InterfaceProperties {
        path: String,
    },
    ObjectProperties {
        path: String,
        interface: &'static str,
    },
    Scan,
    AddNetwork {
        block: NetworkBlock,
    },
    SelectNetwork {
        path: String,
    },
    RemoveNetwork {
        path: String,
    },
    SaveConfig,
    Disconnect,
    CurrentNetwork,
    Networks,
    SetNetworkEnabled {
        path: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Interfaces,
    Ifname,
    InterfaceProperties,
    BssProperties,
    NetworkProperties,
    Scan,
    AutoScan,
    AddNetwork,
    SelectNetwork,
    CurrentNetwork,
    DisconnectOld,
    FinalizeNetworks,
    FinalizeNetworkProperties,
    Finalize,
    RemoveNetworkForForget,
    SaveConfigForForget,
    Disconnect,
    Quiet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) step: Step,
    pub(crate) epoch: u64,
    pub(crate) serial: u64,
    pub(crate) path: String,
    pub(crate) ssid: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum Effect {
    Call { token: Token, call: Call },
    Publish,
    Log { event: &'static str, detail: String },
    SetConnectTimer(Duration),
    CancelConnectTimer,
    SetIpTimer(Duration),
    CancelIpTimer,
    ResolveIpNow,
    WriteRfkill { powered: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PropertyValue {
    Bool(bool),
    Signed(i64),
    Unsigned(u64),
    String(String),
    Bytes(Vec<u8>),
    Strings(Vec<String>),
    ObjectPaths(Vec<String>),
    NestedArrays(BTreeMap<String, Vec<String>>),
    NestedStrings(BTreeMap<String, String>),
}

pub(crate) type WifiProperties = BTreeMap<String, PropertyValue>;

fn property_string(properties: &WifiProperties, name: &str) -> Option<String> {
    match properties.get(name) {
        Some(PropertyValue::String(text)) => Some(text.clone()),
        _ => None,
    }
}

fn property_bool(properties: &WifiProperties, name: &str) -> Option<bool> {
    match properties.get(name) {
        Some(PropertyValue::Bool(value)) => Some(*value),
        _ => None,
    }
}

fn property_signed(properties: &WifiProperties, name: &str) -> Option<i64> {
    match properties.get(name) {
        Some(PropertyValue::Signed(value)) => Some(*value),
        Some(PropertyValue::Unsigned(value)) => i64::try_from(*value).ok(),
        _ => None,
    }
}

fn property_unsigned(properties: &WifiProperties, name: &str) -> Option<u64> {
    match properties.get(name) {
        Some(PropertyValue::Unsigned(value)) => Some(*value),
        Some(PropertyValue::Signed(value)) => u64::try_from(*value).ok(),
        _ => None,
    }
}

fn property_bytes(properties: &WifiProperties, name: &str) -> Option<Vec<u8>> {
    match properties.get(name) {
        Some(PropertyValue::Bytes(bytes)) => Some(bytes.clone()),
        _ => None,
    }
}

fn property_strings(properties: &WifiProperties, name: &str) -> Option<Vec<String>> {
    match properties.get(name) {
        Some(PropertyValue::Strings(values)) => Some(values.clone()),
        Some(PropertyValue::ObjectPaths(values)) => Some(values.clone()),
        _ => None,
    }
}

fn property_nested_arrays(properties: &WifiProperties, name: &str) -> Option<Vec<String>> {
    match properties.get(name) {
        Some(PropertyValue::NestedArrays(nested)) => nested.get("KeyMgmt").cloned(),
        _ => None,
    }
}

fn apply_ssid(properties: &WifiProperties, ssid: &mut Vec<u8>) {
    if let Some(bytes) =
        property_bytes(properties, "SSID").or_else(|| property_bytes(properties, "ssid"))
    {
        *ssid = bytes;
        return;
    }
    if let Some(text) =
        property_string(properties, "SSID").or_else(|| property_string(properties, "ssid"))
    {
        *ssid = WifiState::decode_ssid(&text);
    }
}

fn format_mac_address(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut address = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 {
            address.push(':');
        }
        address.push(DIGITS[(byte >> 4) as usize] as char);
        address.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    address
}

pub(crate) fn apply_bss_properties(properties: &WifiProperties, bss: &mut WifiBss) {
    apply_ssid(properties, &mut bss.ssid);

    if let Some(bytes) = property_bytes(properties, "BSSID") {
        bss.bssid = format_mac_address(&bytes);
    } else if let Some(text) = property_string(properties, "BSSID") {
        bss.bssid = text;
    }

    if let Some(signal) = property_signed(properties, "Signal") {
        bss.signal = i32::try_from(signal).unwrap_or(-100);
    }
    if let Some(frequency) = property_unsigned(properties, "Frequency") {
        bss.frequency = u32::try_from(frequency).unwrap_or(0);
    }

    for name in ["WPA", "RSN"] {
        if let Some(suites) = property_nested_arrays(properties, name) {
            bss.key_mgmt.extend(suites);
        }
    }
}

pub(crate) fn apply_network_properties(
    properties: &WifiProperties,
    network: &mut WifiSavedNetwork,
) {
    let mut source = properties.clone();
    if let Some(PropertyValue::NestedStrings(inner)) = properties.get("Properties") {
        source = inner
            .iter()
            .map(|(name, value)| (name.clone(), PropertyValue::String(value.clone())))
            .collect();
        if let Some(enabled) = properties.get("Enabled") {
            source.insert("Enabled".to_string(), enabled.clone());
        }
    }

    apply_ssid(&source, &mut network.ssid);

    if let Some(key_mgmt) = property_string(&source, "key_mgmt") {
        network.key_mgmt = key_mgmt;
    } else if let Some(mut suites) = property_strings(&source, "key_mgmt") {
        if !suites.is_empty() {
            network.key_mgmt = suites.remove(0);
        }
    }

    if let Some(disabled) = property_bool(&source, "disabled") {
        network.enabled = !disabled;
    } else if let Some(disabled) = property_string(&source, "disabled") {
        network.enabled = disabled == "0";
    } else if let Some(enabled) = property_bool(&source, "Enabled") {
        network.enabled = enabled;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignalEvent {
    InterfaceAdded,
    InterfaceRemoved {
        path: String,
    },
    ScanDone,
    BssAdded {
        path: String,
        properties: WifiProperties,
    },
    BssRemoved {
        path: String,
    },
    NetworkAdded {
        path: String,
        properties: WifiProperties,
    },
    NetworkRemoved {
        path: String,
    },
    NetworkSelected {
        path: String,
    },
    PropertiesChanged {
        path: String,
        properties: WifiProperties,
    },
    NameOwnerChanged {
        name: String,
        new_owner: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReplyValue {
    Unit,
    Interfaces(Vec<String>),
    Ifname(String),
    Properties(WifiProperties),
    NetworkPaths(Vec<String>),
    ObjectPath(String),
    CurrentNetwork(String),
}

#[derive(Debug)]
pub(crate) enum CoreEvent {
    Command(WifiCommand),
    Signal(SignalEvent),
    Reply(Token, Result<ReplyValue, String>),
    Rfkill(Vec<super::worker::RfkillEvent>),
    RfkillWritten {
        powered: bool,
        result: Result<(), String>,
    },
    ConnectTimeout,
    IpPoll(Option<String>),
    ServiceUnavailable,
    Refresh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Phase {
    #[default]
    None,
    DisconnectingOld,
    Adding,
    Selecting,
    WaitingAuth,
    Finalizing,
}

#[derive(Default)]
struct Attempt {
    active: bool,
    serial: u64,
    ssid: Vec<u8>,
    passphrase: Option<Secret>,
    created_network: bool,
    had_password: bool,
    phase: Phase,
    previous_ssid: Vec<u8>,
    target_network_path: String,
    created_network_path: String,
    saw_target_progress: bool,
    disconnect_done: bool,
    current_network_in_flight: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalizeKind {
    Remove,
    Enable,
    Save,
}

#[derive(Debug, Clone)]
struct FinalizeOp {
    kind: FinalizeKind,
    path: String,
}

#[derive(Default)]
struct Forget {
    ssid: Vec<u8>,
    error: String,
    queue: Vec<String>,
}

pub(crate) struct Core {
    state: WifiState,
    bss: BTreeMap<String, WifiBss>,
    networks: BTreeMap<String, WifiSavedNetwork>,
    interface_path: String,
    interface_name: String,
    interface_state: String,
    current_bss_path: String,
    current_network_path: String,
    last_disconnect_reason: i64,
    epoch: u64,
    attempt: Attempt,
    attempt_serial: u64,
    finalize_ops: Vec<FinalizeOp>,
    finalize_index: usize,
    finalize_paths: Vec<String>,
    finalize_pending: Vec<String>,
    finalize_reconciling: bool,
    forget: Forget,
    active_ssid: Vec<u8>,
    rfkill_known: bool,
    radio_powered: bool,
    rfkill_available: bool,
    bus_available: bool,
    ip_started: bool,
    ip_attempts: u32,
    sequence: u64,
    published: WifiSnapshot,
    effects: Vec<Effect>,
}

impl Core {
    pub(crate) fn new(bus_available: bool, rfkill_available: bool) -> Self {
        Self {
            state: WifiState::new(),
            bss: BTreeMap::new(),
            networks: BTreeMap::new(),
            interface_path: String::new(),
            interface_name: String::new(),
            interface_state: String::new(),
            current_bss_path: String::new(),
            current_network_path: String::new(),
            last_disconnect_reason: 0,
            epoch: 0,
            attempt: Attempt::default(),
            attempt_serial: 0,
            finalize_ops: Vec::new(),
            finalize_index: 0,
            finalize_paths: Vec::new(),
            finalize_pending: Vec::new(),
            finalize_reconciling: false,
            forget: Forget::default(),
            active_ssid: Vec::new(),
            rfkill_known: false,
            radio_powered: true,
            rfkill_available,
            bus_available,
            ip_started: false,
            ip_attempts: 0,
            sequence: 0,
            published: WifiState::new().to_snapshot(0),
            effects: Vec::new(),
        }
    }

    pub(crate) fn published(&self) -> &WifiSnapshot {
        &self.published
    }

    pub(crate) fn interface_name(&self) -> &str {
        &self.interface_name
    }

    pub(crate) fn handle(&mut self, event: CoreEvent) -> Vec<Effect> {
        self.effects.clear();
        match event {
            CoreEvent::Command(command) => self.handle_command(command),
            CoreEvent::Signal(signal) => self.handle_signal(signal),
            CoreEvent::Reply(token, result) => self.handle_reply(token, result),
            CoreEvent::Rfkill(events) => self.handle_rfkill(&events),
            CoreEvent::RfkillWritten { powered, result } => match result {
                Ok(()) => {
                    self.rfkill_known = true;
                    self.radio_powered = powered;
                    self.state.set_powered(powered);
                    self.publish();
                }
                Err(_) => self.set_error(RADIO_CHANGE_FAILED_MESSAGE),
            },
            CoreEvent::ConnectTimeout => self.on_connect_timeout(),
            CoreEvent::IpPoll(address) => self.poll_ip_address(address.as_deref()),
            CoreEvent::ServiceUnavailable => self.set_error(SERVICE_UNAVAILABLE_MESSAGE),
            CoreEvent::Refresh => self.request_interfaces(),
        }
        std::mem::take(&mut self.effects)
    }

    fn publish(&mut self) {
        self.sequence = self.sequence.saturating_add(1);
        self.published = self.state.to_snapshot(self.sequence);
        self.effects.push(Effect::Publish);
    }

    fn set_error(&mut self, error: &str) {
        self.state.set_last_error(error, &[], false);
        self.publish();
    }

    fn send(&mut self, step: Step, serial: u64, path: String, ssid: Vec<u8>, call: Call) {
        let token = Token {
            step,
            epoch: self.epoch,
            serial,
            path,
            ssid,
        };
        self.effects.push(Effect::Call { token, call });
    }

    fn log(&mut self, event: &'static str, detail: String) {
        self.effects.push(Effect::Log { event, detail });
    }

    fn has_interface(&self) -> bool {
        self.bus_available && !self.interface_path.is_empty()
    }

    fn ensure_bus(&mut self) -> bool {
        if self.has_interface() {
            return true;
        }
        let message = if self.bus_available {
            NO_INTERFACE_MESSAGE
        } else {
            SERVICE_UNAVAILABLE_MESSAGE
        };
        self.set_error(message);
        false
    }

    fn is_stale(&self, token: &Token) -> bool {
        if token.epoch != 0 && token.epoch != self.epoch {
            return true;
        }
        if token.serial != 0 && (!self.attempt.active || token.serial != self.attempt.serial) {
            return true;
        }
        false
    }

    fn find_network(&self, ssid: &[u8]) -> Option<crate::wifi::state::WifiNetwork> {
        let wanted = String::from_utf8_lossy(ssid);
        self.state
            .to_snapshot(0)
            .networks
            .into_iter()
            .find(|network| network.ssid == wanted)
    }

    fn handle_command(&mut self, command: WifiCommand) {
        if !self.ensure_bus() {
            return;
        }

        match &command {
            WifiCommand::Connect { ssid } if self.reject_while_busy("connect", ssid) => return,
            WifiCommand::ConnectWithPassword { ssid, .. }
                if self.reject_while_busy("connect-with-password", ssid) =>
            {
                return;
            }
            WifiCommand::Forget { ssid } if self.reject_while_busy("forget", ssid) => return,
            _ => {}
        }

        match command {
            WifiCommand::SetPowered(powered) => self.perform_set_powered(powered),
            WifiCommand::StartScan => self.perform_start_scan(true),
            WifiCommand::Connect { ssid } => self.perform_connect(&ssid),
            WifiCommand::ConnectWithPassword { ssid, passphrase } => {
                self.perform_connect_with_password(&ssid, passphrase);
            }
            WifiCommand::Disconnect => self.perform_disconnect(),
            WifiCommand::Forget { ssid } => self.perform_forget(&ssid),
        }
    }

    fn reject_while_busy(&mut self, action: &str, ssid: &[u8]) -> bool {
        if !self.attempt.active && self.forget.ssid.is_empty() {
            return false;
        }
        let in_flight = if self.attempt.active {
            "a connection attempt"
        } else {
            "a forget"
        };
        let detail = format!(
            "the {action} request for '{}' was rejected while {in_flight} is in flight",
            String::from_utf8_lossy(ssid)
        );
        self.log("wifi-command-rejected", detail);
        true
    }

    fn perform_set_powered(&mut self, powered: bool) {
        if !self.rfkill_available {
            self.set_error(RADIO_UNCONTROLLABLE_MESSAGE);
            return;
        }
        self.effects.push(Effect::WriteRfkill { powered });
    }

    fn perform_start_scan(&mut self, user_initiated: bool) {
        if !self.has_interface() {
            return;
        }
        let step = if user_initiated {
            Step::Scan
        } else {
            Step::AutoScan
        };
        let path = self.interface_path.clone();
        self.send(step, 0, path, Vec::new(), Call::Scan);
    }

    fn perform_connect(&mut self, ssid: &[u8]) {
        let paths = self.state.saved_network_paths(ssid);
        if let Some(path) = paths.first() {
            self.begin_attempt(ssid, None, false, path.clone(), false);
            return;
        }

        let target = self.find_network(ssid);
        if let Some(target) = &target {
            if target.security == WifiSecurity::Enterprise {
                self.state.set_last_error(ENTERPRISE_MESSAGE, &[], false);
                self.state.clear_pending(ssid);
                self.publish();
                return;
            }
        }

        let open = target
            .as_ref()
            .map(|target| target.security == WifiSecurity::Open)
            .unwrap_or(false);
        if !open {
            self.state
                .set_last_error(UNKNOWN_NETWORK_MESSAGE, &[], false);
            self.state.clear_pending(ssid);
            self.publish();
            return;
        }

        self.begin_attempt(ssid, None, true, String::new(), false);
    }

    fn perform_connect_with_password(&mut self, ssid: &[u8], passphrase: Secret) {
        let target = self.find_network(ssid);
        if let Some(target) = &target {
            if target.security == WifiSecurity::Enterprise {
                self.state.set_last_error(ENTERPRISE_MESSAGE, &[], false);
                self.state.clear_pending(ssid);
                self.publish();
                return;
            }
        }

        let open = target
            .as_ref()
            .map(|target| target.security == WifiSecurity::Open)
            .unwrap_or(false);
        if !open && !WifiState::validate_passphrase(passphrase.as_bytes()) {
            self.state
                .set_last_error(WifiState::passphrase_error(), ssid, true);
            self.state.clear_pending(ssid);
            self.publish();
            return;
        }

        self.begin_attempt(ssid, Some(passphrase), true, String::new(), true);
    }

    fn begin_attempt(
        &mut self,
        ssid: &[u8],
        passphrase: Option<Secret>,
        created_network: bool,
        target_network_path: String,
        had_password: bool,
    ) -> bool {
        if self.attempt.active || !self.forget.ssid.is_empty() || !self.has_interface() {
            return false;
        }

        self.effects.push(Effect::CancelConnectTimer);
        self.last_disconnect_reason = 0;
        self.attempt = Attempt {
            active: true,
            serial: self.attempt_serial.saturating_add(1),
            ssid: ssid.to_vec(),
            passphrase,
            created_network,
            had_password,
            phase: Phase::None,
            target_network_path,
            ..Attempt::default()
        };
        self.attempt_serial = self.attempt.serial;

        let switching = self.interface_state == "completed"
            || is_in_progress_state(&self.interface_state)
            || (!self.current_network_path.is_empty() && self.current_network_path != "/");

        self.attempt.previous_ssid = self.active_ssid.clone();
        if self.attempt.previous_ssid.is_empty() {
            self.attempt.previous_ssid =
                self.state.ssid_for_network_path(&self.current_network_path);
        }

        self.state.set_pending(ssid, WifiOp::Connecting);
        self.state.set_last_error("", &[], false);

        if switching && !self.attempt.previous_ssid.is_empty() && self.attempt.previous_ssid != ssid
        {
            self.state
                .set_pending(&self.attempt.previous_ssid, WifiOp::Disconnecting);
        }

        if switching {
            self.active_ssid.clear();
            self.state.set_active_ssid(b"");
            self.state.set_ip_address("");
        }

        self.publish();
        self.log(
            "wifi-connect-start",
            format!(
                "starting a connection attempt for '{}'",
                String::from_utf8_lossy(ssid)
            ),
        );

        if switching {
            self.attempt.phase = Phase::DisconnectingOld;
            self.disconnect_old_network();
            self.effects
                .push(Effect::SetConnectTimer(DISCONNECT_TIMEOUT));
        } else if created_network {
            self.attempt.phase = Phase::Adding;
            self.add_network_for_attempt();
        } else {
            self.attempt.phase = Phase::Selecting;
            let path = self.attempt.target_network_path.clone();
            self.select_network(&path);
        }

        true
    }

    fn disconnect_old_network(&mut self) {
        let serial = self.attempt.serial;
        let ssid = self.attempt.ssid.clone();
        let path = self.interface_path.clone();
        self.send(Step::DisconnectOld, serial, path, ssid, Call::Disconnect);
    }

    fn maybe_advance_after_disconnect(&mut self, force: bool) {
        if !self.attempt.active || self.attempt.phase != Phase::DisconnectingOld {
            return;
        }
        if !force && !self.attempt.disconnect_done {
            return;
        }
        if !force
            && (self.interface_state == "completed" || is_in_progress_state(&self.interface_state))
        {
            return;
        }

        self.effects.push(Effect::CancelConnectTimer);

        if !self.attempt.previous_ssid.is_empty() && self.attempt.previous_ssid != self.attempt.ssid
        {
            self.state
                .clear_pending(&self.attempt.previous_ssid.clone());
        }
        self.attempt.previous_ssid.clear();

        if self.attempt.created_network {
            self.attempt.phase = Phase::Adding;
            self.add_network_for_attempt();
        } else {
            self.attempt.phase = Phase::Selecting;
            let path = self.attempt.target_network_path.clone();
            self.select_network(&path);
        }
    }

    fn add_network_for_attempt(&mut self) {
        if !self.attempt.active {
            return;
        }

        let target = self.find_network(&self.attempt.ssid);
        let security = target
            .as_ref()
            .map(|target| target.security)
            .unwrap_or(WifiSecurity::Personal);
        let key_mgmt = target
            .as_ref()
            .map(|target| target.preferred_key_mgmt)
            .unwrap_or(WifiKeyMgmt::WpaPsk);

        let mut block = NetworkBlock {
            ssid: self.attempt.ssid.clone(),
            key_mgmt: "WPA-PSK",
            ieee80211w: None,
            psk: None,
        };

        if security == WifiSecurity::Open {
            block.key_mgmt = "NONE";
            let _ = self.attempt.passphrase.take();
        } else {
            if key_mgmt == WifiKeyMgmt::Sae {
                block.key_mgmt = "SAE";
                block.ieee80211w = Some(2);
            }
            if let Some(passphrase) = self.attempt.passphrase.take() {
                if !passphrase.as_bytes().is_empty() {
                    block.psk = Some(psk_value(passphrase));
                }
            }
        }

        let serial = self.attempt.serial;
        let ssid = self.attempt.ssid.clone();
        let path = self.interface_path.clone();
        self.send(
            Step::AddNetwork,
            serial,
            path,
            ssid,
            Call::AddNetwork { block },
        );
    }

    fn select_network(&mut self, path: &str) {
        let serial = self.attempt.serial;
        let ssid = self.attempt.ssid.clone();
        let interface = self.interface_path.clone();
        self.send(
            Step::SelectNetwork,
            serial,
            interface,
            ssid,
            Call::SelectNetwork {
                path: path.to_string(),
            },
        );
    }

    fn perform_disconnect(&mut self) {
        if self.attempt.active {
            let ssid = self.attempt.ssid.clone();
            if !self.attempt.previous_ssid.is_empty() && self.attempt.previous_ssid != ssid {
                self.state
                    .clear_pending(&self.attempt.previous_ssid.clone());
            }
            self.attempt = Attempt::default();
            self.attempt_serial = self.attempt_serial.saturating_add(1);
            self.effects.push(Effect::CancelConnectTimer);
            self.clear_finalize();
            self.state.clear_pending(&ssid);
            self.state.set_last_error("", &[], false);
        }

        let path = self.interface_path.clone();
        self.send(Step::Disconnect, 0, path, Vec::new(), Call::Disconnect);
    }

    fn perform_forget(&mut self, ssid: &[u8]) {
        let paths = self.state.saved_network_paths(ssid);
        if paths.is_empty() {
            return;
        }

        self.forget = Forget {
            ssid: ssid.to_vec(),
            error: String::new(),
            queue: paths,
        };
        self.state.set_pending(ssid, WifiOp::Forgetting);
        self.publish();

        self.remove_next_for_forget();
    }

    fn remove_next_for_forget(&mut self) {
        if self.forget.queue.is_empty() {
            self.save_config_after_forget();
            return;
        }

        let path = self.forget.queue.remove(0);
        let ssid = self.forget.ssid.clone();
        let interface = self.interface_path.clone();
        self.send(
            Step::RemoveNetworkForForget,
            0,
            interface,
            ssid,
            Call::RemoveNetwork { path },
        );
    }

    fn save_config_after_forget(&mut self) {
        let path = self.interface_path.clone();
        let ssid = self.forget.ssid.clone();
        self.send(Step::SaveConfigForForget, 0, path, ssid, Call::SaveConfig);
    }

    fn finish_forget(&mut self) {
        if !self.forget.ssid.is_empty() {
            self.state.clear_pending(&self.forget.ssid.clone());
        }
        let error = std::mem::take(&mut self.forget.error);
        self.forget = Forget::default();
        self.state.set_last_error(&error, &[], false);
        self.publish();
    }

    fn begin_finalizing(&mut self) {
        if !self.attempt.active || self.attempt.phase != Phase::WaitingAuth {
            return;
        }

        self.attempt.phase = Phase::Finalizing;
        self.clear_finalize();

        if self.attempt.created_network {
            self.finalize_reconciling = true;
            self.effects.push(Effect::CancelConnectTimer);
            self.effects.push(Effect::SetConnectTimer(FINALIZE_TIMEOUT));

            let path = self.interface_path.clone();
            let ssid = self.attempt.ssid.clone();
            let serial = self.attempt.serial;
            self.send(Step::FinalizeNetworks, serial, path, ssid, Call::Networks);
            return;
        }

        self.effects.push(Effect::CancelConnectTimer);
        self.build_finalize_ops_from_state();
    }

    fn clear_finalize(&mut self) {
        self.finalize_ops.clear();
        self.finalize_index = 0;
        self.finalize_paths.clear();
        self.finalize_pending.clear();
        self.finalize_reconciling = false;
    }

    fn build_finalize_ops_from_state(&mut self) {
        if !self.attempt.active || self.attempt.phase != Phase::Finalizing {
            return;
        }

        self.finalize_reconciling = false;
        self.effects.push(Effect::CancelConnectTimer);
        self.finalize_ops.clear();
        self.finalize_index = 0;
        self.finalize_paths.clear();
        self.finalize_pending.clear();

        if self.attempt.created_network {
            for path in self.state.saved_network_paths(&self.attempt.ssid.clone()) {
                if path != self.attempt.target_network_path {
                    self.finalize_ops.push(FinalizeOp {
                        kind: FinalizeKind::Remove,
                        path,
                    });
                }
            }
        }

        for path in self.state.all_network_paths() {
            if path == self.attempt.target_network_path {
                continue;
            }
            let removed = self
                .finalize_ops
                .iter()
                .any(|op| op.kind == FinalizeKind::Remove && op.path == path);
            if !removed {
                self.finalize_ops.push(FinalizeOp {
                    kind: FinalizeKind::Enable,
                    path,
                });
            }
        }

        if self.attempt.created_network {
            self.finalize_ops.push(FinalizeOp {
                kind: FinalizeKind::Save,
                path: String::new(),
            });
        }

        self.start_next_finalize_op();
    }

    fn build_finalize_ops_from_live_paths(&mut self) {
        if !self.attempt.active || self.attempt.phase != Phase::Finalizing {
            return;
        }

        self.finalize_reconciling = false;
        self.effects.push(Effect::CancelConnectTimer);
        self.finalize_ops.clear();
        self.finalize_index = 0;
        self.finalize_pending.clear();

        for path in self.finalize_paths.clone() {
            if path == self.attempt.target_network_path {
                continue;
            }
            let kind = if self.state.ssid_for_network_path(&path) == self.attempt.ssid {
                FinalizeKind::Remove
            } else {
                FinalizeKind::Enable
            };
            self.finalize_ops.push(FinalizeOp { kind, path });
        }

        self.finalize_ops.push(FinalizeOp {
            kind: FinalizeKind::Save,
            path: String::new(),
        });

        self.start_next_finalize_op();
    }

    fn start_next_finalize_op(&mut self) {
        if !self.attempt.active || self.attempt.phase != Phase::Finalizing {
            return;
        }

        if self.finalize_index >= self.finalize_ops.len() {
            self.complete_attempt();
            return;
        }

        let op = self.finalize_ops[self.finalize_index].clone();
        let call = match op.kind {
            FinalizeKind::Remove => Call::RemoveNetwork {
                path: op.path.clone(),
            },
            FinalizeKind::Enable => Call::SetNetworkEnabled {
                path: op.path.clone(),
            },
            FinalizeKind::Save => Call::SaveConfig,
        };
        let serial = self.attempt.serial;
        let ssid = self.attempt.ssid.clone();
        let token_path = match op.kind {
            FinalizeKind::Enable => op.path,
            FinalizeKind::Remove | FinalizeKind::Save => self.interface_path.clone(),
        };
        self.send(Step::Finalize, serial, token_path, ssid, call);
    }

    fn complete_attempt(&mut self) {
        if !self.attempt.active {
            return;
        }

        let ssid = self.attempt.ssid.clone();
        if !self.attempt.previous_ssid.is_empty() && self.attempt.previous_ssid != ssid {
            self.state
                .clear_pending(&self.attempt.previous_ssid.clone());
        }
        self.attempt = Attempt::default();
        self.attempt_serial = self.attempt_serial.saturating_add(1);
        self.clear_finalize();
        self.effects.push(Effect::CancelConnectTimer);

        self.state.clear_pending(&ssid);
        self.state.set_last_error("", &[], false);
        self.state.set_interface_state("completed");
        self.state.set_active_ssid(&ssid);
        self.interface_state = "completed".to_string();
        self.publish();
        self.log(
            "wifi-connected",
            format!("connected to '{}'", String::from_utf8_lossy(&ssid)),
        );

        self.ip_started = false;
        self.ip_attempts = 0;
        self.sync_active_connection();
    }

    fn fail_attempt(&mut self, reason: &str) {
        if !self.attempt.active {
            return;
        }

        let ssid = self.attempt.ssid.clone();
        let created_path = self.attempt.created_network_path.clone();
        let had_password = self.attempt.had_password;

        if !self.attempt.previous_ssid.is_empty() && self.attempt.previous_ssid != ssid {
            self.state
                .clear_pending(&self.attempt.previous_ssid.clone());
        }

        self.attempt = Attempt::default();
        self.attempt_serial = self.attempt_serial.saturating_add(1);
        self.clear_finalize();
        self.effects.push(Effect::CancelConnectTimer);

        self.state.clear_pending(&ssid);
        self.state
            .set_last_error(reason, if had_password { &ssid } else { &[] }, had_password);
        self.publish();
        self.log(
            "wifi-connect-failed",
            format!(
                "the connection attempt for '{}' failed: {reason}",
                String::from_utf8_lossy(&ssid)
            ),
        );

        if !created_path.is_empty() {
            self.call_remove_network_quiet(&created_path);
        }
    }

    fn poll_ip_address(&mut self, address: Option<&str>) {
        if let Some(address) = address {
            if !address.is_empty() {
                self.state.set_ip_address(address);
                self.publish();
                self.effects.push(Effect::CancelIpTimer);
                return;
            }
        }

        if self.ip_attempts >= IP_POLL_ATTEMPTS {
            return;
        }
        self.ip_attempts += 1;
        self.effects.push(Effect::SetIpTimer(IP_POLL_INTERVAL));
    }

    fn handle_signal(&mut self, signal: SignalEvent) {
        match signal {
            SignalEvent::InterfaceAdded => self.request_interfaces(),
            SignalEvent::InterfaceRemoved { path } => self.handle_interface_removed(&path),
            SignalEvent::ScanDone => {
                self.state.set_scanning(false);
                self.publish();
            }
            SignalEvent::BssAdded { path, properties } => {
                self.apply_bss(&path, &properties);
                self.sync_active_connection();
                self.publish();
            }
            SignalEvent::BssRemoved { path } => {
                self.bss.remove(&path);
                self.state.remove_bss(&path);
                self.publish();
            }
            SignalEvent::NetworkAdded { path, properties } => {
                self.apply_network(&path, &properties);
                self.sync_active_connection();
                self.publish();
            }
            SignalEvent::NetworkRemoved { path } => {
                if self.current_network_path == path {
                    self.current_network_path.clear();
                    self.sync_active_connection();
                }
                self.networks.remove(&path);
                self.state.remove_network(&path);
                self.publish();
            }
            SignalEvent::NetworkSelected { path } => self.handle_network_selected(&path),
            SignalEvent::PropertiesChanged { path, properties } => {
                self.handle_object_properties_changed(&path, &properties);
            }
            SignalEvent::NameOwnerChanged { name, new_owner } => {
                self.handle_name_owner_changed(&name, &new_owner);
            }
        }
    }

    fn apply_interface_properties(&mut self, properties: &WifiProperties) {
        let state = property_string(properties, "State");
        let previous_state = self.interface_state.clone();

        if let Some(state) = &state {
            self.interface_state = state.clone();
            self.state.set_interface_state(state);

            if !self.rfkill_known {
                self.radio_powered = state != "interface_disabled";
                self.state.set_powered(self.radio_powered);
            }
        }

        if state.as_deref().map(is_disconnected_state).unwrap_or(false) {
            self.current_network_path.clear();
            self.current_bss_path.clear();
        }

        if let Some(scanning) = property_bool(properties, "Scanning") {
            self.state.set_scanning(scanning);
        }

        if let Some(reason) = property_signed(properties, "DisconnectReason") {
            self.last_disconnect_reason = reason;
        }

        if let Some(current_bss) = property_string(properties, "CurrentBSS") {
            if !current_bss.is_empty() && current_bss != "/" {
                self.current_bss_path = current_bss;
            }
        }

        if let Some(current_network) = property_string(properties, "CurrentNetwork") {
            if !current_network.is_empty() && current_network != "/" {
                self.current_network_path = current_network;
            }
        }

        if self.attempt.active {
            match self.attempt.phase {
                Phase::DisconnectingOld => self.maybe_advance_after_disconnect(false),
                Phase::WaitingAuth => {
                    let target_current = !self.attempt.target_network_path.is_empty()
                        && self.current_network_path == self.attempt.target_network_path;

                    if target_current || state.as_deref().map(is_in_progress_state).unwrap_or(false)
                    {
                        self.attempt.saw_target_progress = true;
                    }

                    let authentication_failure = property_signed(properties, "DisconnectReason")
                        .map(is_authentication_failure)
                        .unwrap_or(false)
                        && (self.attempt.saw_target_progress || target_current);

                    if authentication_failure {
                        self.fail_attempt(AUTH_FAILURE_MESSAGE);
                    } else if self.interface_state == "completed" && target_current {
                        self.begin_finalizing();
                    } else if self.attempt.saw_target_progress
                        && state.is_some()
                        && is_in_progress_state(&previous_state)
                        && state.as_deref().map(is_disconnected_state).unwrap_or(false)
                    {
                        self.fail_attempt(CONNECTION_FAILED_MESSAGE);
                    }
                }
                _ => {}
            }
        }

        if self.attempt.active
            && self.attempt.phase == Phase::WaitingAuth
            && self.interface_state == "completed"
            && self.current_network_path != self.attempt.target_network_path
        {
            self.request_current_network();
        }

        if state.is_some()
            && previous_state == "interface_disabled"
            && state.as_deref() != Some("interface_disabled")
            && self.radio_powered
        {
            self.perform_start_scan(false);
        }

        self.sync_active_connection();
        self.publish();
    }

    fn sync_active_connection(&mut self) {
        if self.interface_state != "completed" {
            self.active_ssid.clear();
            self.state.set_active_ssid(b"");
            self.state.set_ip_address("");
            self.effects.push(Effect::CancelIpTimer);
            self.ip_attempts = 0;
            self.ip_started = false;
            return;
        }

        let attempt_in_flight = self.attempt.active
            && matches!(
                self.attempt.phase,
                Phase::DisconnectingOld | Phase::Adding | Phase::Selecting | Phase::WaitingAuth
            );
        if attempt_in_flight && self.current_network_path != self.attempt.target_network_path {
            self.active_ssid.clear();
            self.state.set_active_ssid(b"");
            self.state.set_ip_address("");
            self.effects.push(Effect::CancelIpTimer);
            self.ip_started = false;
            self.ip_attempts = 0;
            return;
        }

        let mut ssid = self.state.ssid_for_network_path(&self.current_network_path);
        if ssid.is_empty() {
            ssid = self.state.ssid_for_bss_path(&self.current_bss_path);
        }

        if !ssid.is_empty() {
            self.active_ssid = ssid.clone();
            self.state.set_active_ssid(&ssid);
        }

        if !self.ip_started && !self.active_ssid.is_empty() {
            self.ip_started = true;
            self.ip_attempts = 0;
            self.effects.push(Effect::ResolveIpNow);
        }
    }

    fn apply_bss(&mut self, path: &str, properties: &WifiProperties) {
        let mut bss = self.bss.get(path).cloned().unwrap_or_default();
        bss.path = path.to_string();
        apply_bss_properties(properties, &mut bss);
        self.bss.insert(path.to_string(), bss.clone());
        self.state.set_bss(path, bss);
    }

    fn apply_network(&mut self, path: &str, properties: &WifiProperties) {
        let mut network = self.networks.get(path).cloned().unwrap_or_default();
        network.path = path.to_string();
        apply_network_properties(properties, &mut network);
        self.networks.insert(path.to_string(), network.clone());
        self.state.set_network(path, network);
    }

    fn request_interfaces(&mut self) {
        if !self.bus_available {
            return;
        }
        self.send(
            Step::Interfaces,
            0,
            String::new(),
            Vec::new(),
            Call::Interfaces,
        );
    }

    fn select_interface(&mut self, path: &str, ifname: &str) {
        self.interface_path = path.to_string();
        self.interface_name = ifname.to_string();
        self.epoch = self.epoch.saturating_add(1);

        self.state.set_available(true);
        self.state.set_interface_path(path);
        self.state.set_interface_name(ifname);
        self.publish();

        self.request_interface_properties();
    }

    fn request_interface_properties(&mut self) {
        if self.interface_path.is_empty() {
            return;
        }
        let path = self.interface_path.clone();
        self.send(
            Step::InterfaceProperties,
            0,
            path.clone(),
            Vec::new(),
            Call::InterfaceProperties { path },
        );
    }

    fn request_object_properties(&mut self, path: &str, interface: &'static str, step: Step) {
        self.send(
            step,
            0,
            path.to_string(),
            Vec::new(),
            Call::ObjectProperties {
                path: path.to_string(),
                interface,
            },
        );
    }

    fn handle_interfaces_reply(&mut self, paths: &[String]) {
        if paths.is_empty() {
            self.state.set_available(false);
            self.publish();
            return;
        }

        for path in paths {
            self.send(
                Step::Ifname,
                0,
                path.clone(),
                Vec::new(),
                Call::Ifname { path: path.clone() },
            );
        }
    }

    fn handle_ifname_reply(&mut self, ifname: &str, path: &str) {
        if ifname.is_empty() || ifname.starts_with("p2p-") {
            return;
        }
        if !self.interface_path.is_empty() {
            return;
        }
        self.select_interface(path, ifname);
    }

    fn handle_interface_properties(&mut self, properties: &WifiProperties) {
        self.apply_interface_properties(properties);

        if let Some(paths) = property_strings(properties, "BSSs") {
            for path in paths {
                if !self.bss.contains_key(&path) {
                    self.request_object_properties(&path, BSS_INTERFACE, Step::BssProperties);
                }
            }
        }

        if let Some(paths) = property_strings(properties, "Networks") {
            for path in paths {
                if !self.networks.contains_key(&path) {
                    self.request_object_properties(
                        &path,
                        NETWORK_INTERFACE,
                        Step::NetworkProperties,
                    );
                }
            }
        }
    }

    fn handle_network_selected(&mut self, path: &str) {
        if path.is_empty() || path == "/" {
            return;
        }
        self.current_network_path = path.to_string();

        if self.attempt.active
            && self.attempt.phase == Phase::WaitingAuth
            && self.current_network_path == self.attempt.target_network_path
        {
            self.attempt.saw_target_progress = true;
            if self.interface_state == "completed" {
                self.begin_finalizing();
            }
        }

        self.sync_active_connection();
        self.publish();
    }

    fn request_current_network(&mut self) {
        if !self.attempt.active
            || self.attempt.current_network_in_flight
            || self.interface_path.is_empty()
        {
            return;
        }
        self.attempt.current_network_in_flight = true;
        let serial = self.attempt.serial;
        let ssid = self.attempt.ssid.clone();
        let path = self.interface_path.clone();
        self.send(
            Step::CurrentNetwork,
            serial,
            path,
            ssid,
            Call::CurrentNetwork,
        );
    }

    fn handle_object_properties_changed(&mut self, path: &str, properties: &WifiProperties) {
        if !self.interface_path.is_empty() && path == self.interface_path {
            self.apply_interface_properties(properties);
            return;
        }

        if self.bss.contains_key(path) {
            self.apply_bss(path, properties);
            self.publish();
            return;
        }

        if self.networks.contains_key(path) {
            self.apply_network(path, properties);
            self.publish();
        }
    }

    fn handle_interface_removed(&mut self, path: &str) {
        if self.interface_path == path {
            self.epoch = self.epoch.saturating_add(1);
            self.interface_path.clear();
            self.interface_name.clear();
            self.interface_state.clear();
            self.current_bss_path.clear();
            self.current_network_path.clear();
            self.bss.clear();
            self.networks.clear();
            self.state.set_available(false);
            self.publish();
        }

        self.request_interfaces();
    }

    fn handle_name_owner_changed(&mut self, name: &str, new_owner: &str) {
        if name != SERVICE {
            return;
        }

        self.epoch = self.epoch.saturating_add(1);
        self.attempt = Attempt::default();
        self.clear_finalize();
        self.attempt_serial = self.attempt_serial.saturating_add(1);
        self.effects.push(Effect::CancelConnectTimer);
        self.effects.push(Effect::CancelIpTimer);

        if !new_owner.is_empty() {
            self.request_interfaces();
            return;
        }

        self.interface_path.clear();
        self.interface_name.clear();
        self.interface_state.clear();
        self.current_bss_path.clear();
        self.current_network_path.clear();
        self.bss.clear();
        self.networks.clear();
        self.forget.queue.clear();
        self.state.clear();
        self.publish();
    }

    fn handle_rfkill(&mut self, events: &[super::worker::RfkillEvent]) {
        let mut changed = false;
        for event in events {
            if event.kind != super::worker::RFKILL_TYPE_WLAN {
                continue;
            }
            self.rfkill_known = true;
            self.radio_powered = event.soft == 0;
            self.state.set_powered(self.radio_powered);
            self.state.set_hard_blocked(event.hard != 0);
            changed = true;
        }
        if changed {
            self.publish();
        }
    }

    fn on_connect_timeout(&mut self) {
        if self.attempt.active && self.attempt.phase == Phase::DisconnectingOld {
            self.maybe_advance_after_disconnect(true);
        } else if self.attempt.active
            && self.attempt.phase == Phase::Finalizing
            && self.finalize_reconciling
        {
            self.build_finalize_ops_from_state();
        } else {
            self.fail_attempt(CONNECT_TIMEOUT_MESSAGE);
        }
    }

    fn handle_reply(&mut self, token: Token, result: Result<ReplyValue, String>) {
        if token.step == Step::AddNetwork {
            match result {
                Err(error) => {
                    if !self.is_stale(&token) {
                        self.fail_attempt(&error);
                    }
                }
                Ok(ReplyValue::ObjectPath(path)) if !path.is_empty() => {
                    if self.is_stale(&token) || !self.attempt.active {
                        self.call_remove_network_quiet(&path);
                        return;
                    }
                    self.attempt.created_network_path = path.clone();
                    self.attempt.target_network_path = path.clone();
                    self.attempt.phase = Phase::Selecting;
                    self.select_network(&path);
                }
                Ok(_) => {
                    if !self.is_stale(&token) {
                        self.fail_attempt(ADD_NETWORK_FAILED_MESSAGE);
                    }
                }
            }
            return;
        }

        if self.is_stale(&token) {
            return;
        }

        let failed = result.is_err();
        let error = match &result {
            Err(error) => error.clone(),
            Ok(_) => String::new(),
        };

        match token.step {
            Step::Interfaces => match result {
                Err(error) => self.set_error(&error),
                Ok(ReplyValue::Interfaces(paths)) => self.handle_interfaces_reply(&paths),
                Ok(_) => {}
            },
            Step::Ifname => {
                if let Ok(ReplyValue::Ifname(ifname)) = result {
                    self.handle_ifname_reply(&ifname, &token.path);
                }
            }
            Step::InterfaceProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.handle_interface_properties(&properties);
                }
            }
            Step::BssProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.apply_bss(&token.path, &properties);
                    self.sync_active_connection();
                    self.publish();
                }
            }
            Step::NetworkProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.apply_network(&token.path, &properties);
                    self.sync_active_connection();
                    self.publish();
                }
            }
            Step::Scan => {
                if failed {
                    self.set_error(&error);
                }
            }
            Step::AutoScan => {
                if failed {
                    self.log(
                        "wifi-auto-scan",
                        format!("the automatic scan after power-on was rejected: {error}"),
                    );
                }
            }
            Step::SelectNetwork => {
                if failed {
                    self.fail_attempt(&error);
                    return;
                }
                self.attempt.phase = Phase::WaitingAuth;
                self.attempt.saw_target_progress = false;

                let target_current = !self.attempt.target_network_path.is_empty()
                    && self.current_network_path == self.attempt.target_network_path;
                if target_current || is_in_progress_state(&self.interface_state) {
                    self.attempt.saw_target_progress = true;
                }

                if self.interface_state == "completed" {
                    if target_current {
                        self.begin_finalizing();
                    } else {
                        self.request_current_network();
                    }
                    return;
                }

                if is_disconnected_state(&self.interface_state)
                    && is_authentication_failure(self.last_disconnect_reason)
                {
                    self.fail_attempt(AUTH_FAILURE_MESSAGE);
                    return;
                }

                self.effects.push(Effect::SetConnectTimer(CONNECT_TIMEOUT));
            }
            Step::DisconnectOld => {
                if failed
                    && error != WifiState::describe_error("fi.w1.wpa_supplicant1.NotConnected", "")
                {
                    self.log(
                        "wifi-disconnect-old",
                        format!("Disconnect before switching failed: {error}"),
                    );
                }
                self.attempt.disconnect_done = true;
                self.maybe_advance_after_disconnect(false);
            }
            Step::CurrentNetwork => {
                self.attempt.current_network_in_flight = false;
                if failed {
                    return;
                }
                if let Ok(ReplyValue::CurrentNetwork(path)) = result {
                    if path.is_empty() || path == "/" {
                        return;
                    }
                    self.current_network_path = path;
                    if self.attempt.active
                        && self.attempt.phase == Phase::WaitingAuth
                        && self.current_network_path == self.attempt.target_network_path
                    {
                        self.attempt.saw_target_progress = true;
                        if self.interface_state == "completed" {
                            self.begin_finalizing();
                        }
                    }
                    self.sync_active_connection();
                    self.publish();
                }
            }
            Step::FinalizeNetworks => {
                if failed {
                    self.log(
                        "wifi-finalize",
                        format!("could not read the live network list: {error}"),
                    );
                    self.build_finalize_ops_from_state();
                    return;
                }
                let Ok(ReplyValue::NetworkPaths(paths)) = result else {
                    self.build_finalize_ops_from_state();
                    return;
                };
                self.finalize_paths = paths;
                self.finalize_pending.clear();
                for path in self.finalize_paths.clone() {
                    if !self.state.ssid_for_network_path(&path).is_empty() {
                        continue;
                    }
                    self.finalize_pending.push(path.clone());
                    self.request_object_properties(
                        &path,
                        NETWORK_INTERFACE,
                        Step::FinalizeNetworkProperties,
                    );
                }
                if self.finalize_pending.is_empty() {
                    self.build_finalize_ops_from_live_paths();
                }
            }
            Step::FinalizeNetworkProperties => {
                if let Ok(ReplyValue::Properties(properties)) = result {
                    self.apply_network(&token.path, &properties);
                }
                self.finalize_pending.retain(|path| path != &token.path);
                if self.finalize_pending.is_empty() {
                    self.build_finalize_ops_from_live_paths();
                }
            }
            Step::Finalize => {
                if failed {
                    self.log(
                        "wifi-finalize",
                        format!("a finalization call failed: {error}"),
                    );
                }
                self.finalize_index += 1;
                self.start_next_finalize_op();
            }
            Step::RemoveNetworkForForget => {
                if failed {
                    self.forget.error = error;
                }
                self.remove_next_for_forget();
            }
            Step::SaveConfigForForget => {
                if failed {
                    self.forget.error = error;
                }
                self.finish_forget();
            }
            Step::Quiet => {
                if failed {
                    self.log("wifi-cleanup", format!("a cleanup call failed: {error}"));
                }
            }
            Step::Disconnect => {
                if failed {
                    self.set_error(&error);
                    return;
                }
                for network in self.networks.values() {
                    self.state.clear_pending(&network.ssid.clone());
                }
                self.state.set_last_error("", &[], false);
                self.publish();
            }
            Step::AddNetwork => unreachable!("AddNetwork is handled above"),
        }
    }

    fn call_remove_network_quiet(&mut self, path: &str) {
        if !self.has_interface() {
            return;
        }
        let interface = self.interface_path.clone();
        self.send(
            Step::Quiet,
            0,
            interface,
            Vec::new(),
            Call::RemoveNetwork {
                path: path.to_string(),
            },
        );
    }
}

fn psk_value(passphrase: Secret) -> PskValue {
    if !is_hexadecimal_key(passphrase.as_bytes()) {
        return PskValue::Ascii(passphrase);
    }

    let mut key = Vec::with_capacity(32);
    for pair in passphrase.as_bytes().as_chunks::<2>().0 {
        key.push(hex_value(pair[0]) * 16 + hex_value(pair[1]));
    }
    let value = PskValue::Raw(key.clone());
    zeroize_volatile(&mut key);
    value
}

#[cfg(test)]
mod tests;
