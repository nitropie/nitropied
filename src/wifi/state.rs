//! The platform-independent reduction of wpa_supplicant D-Bus objects into a
//! [`WifiSnapshot`], ported from the frontend's `WifiState.cpp`.
//!
//! The wpa_supplicant worker feeds the BSS and Network objects it reads from
//! D-Bus into [`WifiState`] and publishes the snapshot it produces. Keeping the
//! reduction here instead of in the bus code makes the SSID handling, the
//! deduplication, the classification, the ordering and the passphrase
//! validation testable without a bus.
//!
//! The maps are `BTreeMap`s so the "first Network object wins" and "strongest
//! BSS wins" rules and every published ordering are deterministic by object
//! path, exactly as the C++ `std::map` was.
//!
//! SSIDs are raw bytes at the reducer boundary, like the C++ `std::string` was:
//! wpa_supplicant's `SSID` property is an `ay` and may contain NULs or bytes
//! that are not valid UTF-8. The published JSON contract requires a string, so
//! [`WifiState::to_snapshot`] converts with lossy UTF-8. An invalid UTF-8 SSID
//! therefore displays as replacement characters instead of its original bytes;
//! that is the one place the JSON wire contract cannot preserve the C++ bytes.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// The operation that is currently in flight for a network. The UI uses this to
/// disable the conflicting actions and to show that something is happening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WifiOp {
    #[default]
    None,
    Connecting,
    Disconnecting,
    Forgetting,
}

/// What a network asks of a client before it lets it join. Derived from the key
/// management suites the access point advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WifiSecurity {
    #[default]
    Open,
    Personal,
    Enterprise,
}

/// The key management to use when a network is added to wpa_supplicant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WifiKeyMgmt {
    #[default]
    None,
    WpaPsk,
    Sae,
    WpaEap,
}

/// One `fi.w1.wpa_supplicant1.BSS` object, as the parser reduced it from D-Bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiBss {
    pub path: String,
    /// The raw SSID bytes; empty or all-NUL means the access point hides it.
    pub ssid: Vec<u8>,
    pub bssid: String,
    /// Signal strength in dBm, -100 when the access point does not report one.
    pub signal: i32,
    pub frequency: u32,
    /// The KeyMgmt suites of the WPA and RSN information elements, as advertised
    /// by the access point. Empty for an open network that only reports Privacy.
    pub key_mgmt: Vec<String>,
}

impl Default for WifiBss {
    fn default() -> Self {
        Self {
            path: String::new(),
            ssid: Vec::new(),
            bssid: String::new(),
            signal: -100,
            frequency: 0,
            key_mgmt: Vec::new(),
        }
    }
}

/// One `fi.w1.wpa_supplicant1.Network` object, which is what wpa_supplicant
/// remembers about a network between connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiSavedNetwork {
    pub path: String,
    pub ssid: Vec<u8>,
    /// The configured key management, for example `WPA-PSK` or `NONE`. Used to
    /// classify a saved network that is currently out of range, where no BSS is
    /// available.
    pub key_mgmt: String,
    pub enabled: bool,
}

impl Default for WifiSavedNetwork {
    fn default() -> Self {
        Self {
            path: String::new(),
            ssid: Vec::new(),
            key_mgmt: String::new(),
            enabled: true,
        }
    }
}

/// One network in the published snapshot. The field names and the enum strings
/// are the canonical wire contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WifiNetwork {
    /// The SSID, which is the identity of the network. One entry is published
    /// per SSID even when several access points advertise it.
    pub ssid: String,
    pub security: WifiSecurity,
    pub preferred_key_mgmt: WifiKeyMgmt,
    /// True when an access point with this SSID is in range.
    pub visible: bool,
    /// True when wpa_supplicant has a Network object for this SSID, which is
    /// what makes it come back after a reboot.
    pub saved: bool,
    pub connected: bool,
    /// The strongest access point of this network in dBm, -100 when out of range.
    pub rssi: i32,
    /// 0..100 percentage derived from rssi, 0 when out of range.
    pub signal: i32,
    pub pending: WifiOp,
}

impl Default for WifiNetwork {
    fn default() -> Self {
        Self {
            ssid: String::new(),
            security: WifiSecurity::Open,
            preferred_key_mgmt: WifiKeyMgmt::None,
            visible: false,
            saved: false,
            connected: false,
            rssi: -100,
            signal: 0,
            pending: WifiOp::None,
        }
    }
}

/// The published Wi-Fi state. `available` is false until a usable wireless
/// interface was found; everything else is meaningless then.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WifiSnapshot {
    pub available: bool,
    pub powered: bool,
    /// True when the radio is blocked by a hardware or platform kill switch.
    pub hard_blocked: bool,
    pub interface_path: String,
    pub interface_name: String,
    /// The wpa_supplicant `Interface.State` property, for example `completed`
    /// or `disconnected`.
    pub state: String,
    pub scanning: bool,
    pub connected: bool,
    pub active_ssid: String,
    /// The IPv4 address of the interface, empty until a lease was acquired.
    pub ip_address: String,
    /// The last failure, in a form that can be shown to the user. Empty when
    /// there is none.
    pub last_error: String,
    /// The network whose password failed, when the last error can be retried
    /// with a new password.
    pub failed_ssid: String,
    pub last_error_needs_password_retry: bool,
    /// Increases every time a new failure is published, even when its text is
    /// identical to the previous one, so a repeated error is not mistaken for
    /// the one already shown.
    pub error_sequence: u64,
    /// Increases every time a snapshot is published.
    pub sequence: u64,
    pub networks: Vec<WifiNetwork>,
}

/// The reduction of the wpa_supplicant objects, the pending operations and the
/// last error into the snapshot the daemon publishes.
#[derive(Debug, Clone, Default)]
pub struct WifiState {
    bss: BTreeMap<String, WifiBss>,
    networks: BTreeMap<String, WifiSavedNetwork>,
    pending: BTreeMap<Vec<u8>, WifiOp>,
    available: bool,
    powered: bool,
    hard_blocked: bool,
    scanning: bool,
    interface_path: String,
    interface_name: String,
    interface_state: String,
    active_ssid: Vec<u8>,
    ip_address: String,
    last_error: String,
    failed_ssid: Vec<u8>,
    last_error_needs_password_retry: bool,
    error_sequence: u64,
}

fn is_hex_digit(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => byte - b'A' + 10,
    }
}

fn is_hexadecimal(text: &[u8]) -> bool {
    !text.is_empty() && text.len().is_multiple_of(2) && text.iter().all(|byte| is_hex_digit(*byte))
}

fn normalize_key_mgmt(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character == '-' {
                '_'
            } else {
                character.to_ascii_uppercase()
            }
        })
        .collect()
}

fn has_key_mgmt<S: AsRef<str>>(key_mgmt: &[S], suite: &str) -> bool {
    let expected = normalize_key_mgmt(suite);
    key_mgmt
        .iter()
        .any(|candidate| normalize_key_mgmt(candidate.as_ref()) == expected)
}

fn is_hidden_ssid(ssid: &[u8]) -> bool {
    ssid.iter().all(|byte| *byte == 0)
}

fn ssid_string(ssid: &[u8]) -> String {
    String::from_utf8_lossy(ssid).into_owned()
}

fn network_group(network: &WifiNetwork) -> u8 {
    if network.connected {
        0
    } else if network.saved && network.visible {
        1
    } else if network.visible {
        2
    } else {
        3
    }
}

fn compare_networks(left: &WifiNetwork, right: &WifiNetwork) -> Ordering {
    let left_group = network_group(left);
    let right_group = network_group(right);
    if left_group != right_group {
        return left_group.cmp(&right_group);
    }

    if (left_group == 1 || left_group == 2) && left.signal != right.signal {
        return right.signal.cmp(&left.signal);
    }

    left.ssid.cmp(&right.ssid)
}

impl WifiState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_bss(&mut self, path: &str, bss: WifiBss) {
        self.bss.insert(path.to_string(), bss);
    }

    pub fn remove_bss(&mut self, path: &str) {
        self.bss.remove(path);
    }

    pub fn set_network(&mut self, path: &str, network: WifiSavedNetwork) {
        self.networks.insert(path.to_string(), network);
    }

    pub fn remove_network(&mut self, path: &str) {
        self.networks.remove(path);
    }

    pub fn set_available(&mut self, available: bool) {
        self.available = available;
    }

    pub fn set_interface_path(&mut self, path: &str) {
        self.interface_path = path.to_string();
    }

    pub fn set_interface_name(&mut self, name: &str) {
        self.interface_name = name.to_string();
    }

    pub fn set_interface_state(&mut self, state: &str) {
        self.interface_state = state.to_string();
    }

    pub fn set_powered(&mut self, powered: bool) {
        self.powered = powered;
    }

    pub fn set_hard_blocked(&mut self, hard_blocked: bool) {
        self.hard_blocked = hard_blocked;
    }

    pub fn set_scanning(&mut self, scanning: bool) {
        self.scanning = scanning;
    }

    pub fn set_active_ssid(&mut self, ssid: &[u8]) {
        self.active_ssid = ssid.to_vec();
    }

    pub fn set_ip_address(&mut self, address: &str) {
        self.ip_address = address.to_string();
    }

    /// Sets the operation that is in flight for a network. `WifiOp::None`
    /// removes it.
    pub fn set_pending(&mut self, ssid: &[u8], op: WifiOp) {
        if op == WifiOp::None {
            self.pending.remove(ssid);
        } else {
            self.pending.insert(ssid.to_vec(), op);
        }
    }

    pub fn clear_pending(&mut self, ssid: &[u8]) {
        self.pending.remove(ssid);
    }

    /// Records the last failure. `failed_ssid` is the network whose password
    /// failed, and `needs_password_retry` says the UI may offer a password
    /// prompt for it.
    pub fn set_last_error(&mut self, error: &str, failed_ssid: &[u8], needs_password_retry: bool) {
        self.last_error = error.to_string();

        if !error.is_empty() {
            self.failed_ssid = failed_ssid.to_vec();
            self.last_error_needs_password_retry = needs_password_retry && !failed_ssid.is_empty();
            self.error_sequence = self.error_sequence.saturating_add(1);
        } else {
            self.failed_ssid.clear();
            self.last_error_needs_password_retry = false;
        }
    }

    /// The object paths of the saved Network objects with this SSID.
    /// wpa_supplicant can hold more than one after a failed connection attempt,
    /// which is what the connect path cleans up.
    pub fn saved_network_paths(&self, ssid: &[u8]) -> Vec<String> {
        self.networks
            .iter()
            .filter(|(_, network)| network.ssid == ssid)
            .map(|(path, _)| path.clone())
            .collect()
    }

    pub fn all_network_paths(&self) -> Vec<String> {
        self.networks.keys().cloned().collect()
    }

    /// The SSID behind a BSS or Network object path, empty when the path is
    /// unknown.
    pub fn ssid_for_bss_path(&self, path: &str) -> Vec<u8> {
        self.bss
            .get(path)
            .map(|bss| bss.ssid.clone())
            .unwrap_or_default()
    }

    pub fn ssid_for_network_path(&self, path: &str) -> Vec<u8> {
        self.networks
            .get(path)
            .map(|network| network.ssid.clone())
            .unwrap_or_default()
    }

    /// Forgets every object, used when wpa_supplicant leaves the bus.
    pub fn clear(&mut self) {
        self.bss.clear();
        self.networks.clear();
        self.pending.clear();
        self.available = false;
        self.powered = false;
        self.hard_blocked = false;
        self.scanning = false;
        self.interface_path.clear();
        self.interface_name.clear();
        self.interface_state.clear();
        self.active_ssid.clear();
        self.ip_address.clear();
        self.last_error.clear();
        self.failed_ssid.clear();
        self.last_error_needs_password_retry = false;
        self.error_sequence = 0;
    }

    /// Builds the snapshot. The deduplication, the classification and the
    /// ordering are applied here, so that the published snapshot is already
    /// what the UI shows.
    pub fn to_snapshot(&self, sequence: u64) -> WifiSnapshot {
        let mut snapshot = WifiSnapshot {
            sequence,
            available: self.available,
            powered: self.powered,
            hard_blocked: self.hard_blocked,
            interface_path: self.interface_path.clone(),
            interface_name: self.interface_name.clone(),
            state: self.interface_state.clone(),
            scanning: self.scanning,
            connected: self.interface_state == "completed",
            active_ssid: ssid_string(&self.active_ssid),
            ip_address: self.ip_address.clone(),
            last_error: self.last_error.clone(),
            failed_ssid: ssid_string(&self.failed_ssid),
            last_error_needs_password_retry: self.last_error_needs_password_retry,
            error_sequence: self.error_sequence,
            networks: Vec::new(),
        };

        let mut saved_networks: BTreeMap<&[u8], &WifiSavedNetwork> = BTreeMap::new();
        for network in self.networks.values() {
            if network.ssid.is_empty() {
                continue;
            }
            saved_networks
                .entry(network.ssid.as_slice())
                .or_insert(network);
        }

        let mut strongest_bss: BTreeMap<&[u8], &WifiBss> = BTreeMap::new();
        for bss in self.bss.values() {
            if is_hidden_ssid(&bss.ssid) {
                continue;
            }
            match strongest_bss.get(bss.ssid.as_slice()) {
                Some(existing) if bss.signal <= existing.signal => {}
                _ => {
                    strongest_bss.insert(bss.ssid.as_slice(), bss);
                }
            }
        }

        for (ssid, bss) in &strongest_bss {
            let entry = WifiNetwork {
                ssid: ssid_string(ssid),
                visible: true,
                rssi: bss.signal,
                signal: Self::signal_percentage(bss.signal),
                security: Self::classify_security(&bss.key_mgmt),
                preferred_key_mgmt: Self::preferred_key_mgmt(&bss.key_mgmt),
                saved: saved_networks.contains_key(*ssid),
                connected: snapshot.connected
                    && !self.active_ssid.is_empty()
                    && *ssid == self.active_ssid.as_slice(),
                pending: self.pending.get(*ssid).copied().unwrap_or(WifiOp::None),
            };
            snapshot.networks.push(entry);
        }

        for (ssid, network) in &saved_networks {
            if strongest_bss.contains_key(*ssid) {
                continue;
            }

            let mut entry = WifiNetwork {
                ssid: ssid_string(ssid),
                visible: false,
                rssi: -100,
                signal: 0,
                saved: true,
                connected: snapshot.connected
                    && !self.active_ssid.is_empty()
                    && *ssid == self.active_ssid.as_slice(),
                pending: self.pending.get(*ssid).copied().unwrap_or(WifiOp::None),
                ..WifiNetwork::default()
            };

            if !network.key_mgmt.is_empty() {
                entry.security = Self::classify_security(std::slice::from_ref(&network.key_mgmt));
                entry.preferred_key_mgmt =
                    Self::preferred_key_mgmt(std::slice::from_ref(&network.key_mgmt));
            }

            snapshot.networks.push(entry);
        }

        snapshot.networks.sort_by(compare_networks);
        snapshot
    }

    /// Decodes the wpa_supplicant string form of an SSID: either a quoted ASCII
    /// string with backslash escapes, or the hexadecimal form of the raw bytes.
    /// A value that is neither is returned unchanged.
    pub fn decode_ssid(encoded: &str) -> Vec<u8> {
        let bytes = encoded.as_bytes();
        if bytes.is_empty() {
            return Vec::new();
        }

        if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
            let closing_quote = bytes.len() - 1;
            let mut decoded = Vec::with_capacity(closing_quote - 1);
            let mut index = 1;
            while index < closing_quote {
                let character = bytes[index];
                if character != b'\\' {
                    decoded.push(character);
                    index += 1;
                    continue;
                }

                index += 1;
                if index >= closing_quote {
                    break;
                }

                let escaped = bytes[index];

                match escaped {
                    b'n' => decoded.push(b'\n'),
                    b'r' => decoded.push(b'\r'),
                    b't' => decoded.push(b'\t'),
                    b'e' => decoded.push(0x1b),
                    b'x' if index + 2 < closing_quote
                        && is_hex_digit(bytes[index + 1])
                        && is_hex_digit(bytes[index + 2]) =>
                    {
                        decoded
                            .push(hex_value(bytes[index + 1]) * 16 + hex_value(bytes[index + 2]));
                        index += 2;
                    }
                    _ => decoded.push(escaped),
                }
                index += 1;
            }

            return decoded;
        }

        if is_hexadecimal(bytes) {
            let mut decoded = Vec::with_capacity(bytes.len() / 2);
            for pair in bytes.as_chunks::<2>().0 {
                decoded.push(hex_value(pair[0]) * 16 + hex_value(pair[1]));
            }
            return decoded;
        }

        bytes.to_vec()
    }

    /// Encodes an SSID for D-Bus: a quoted ASCII string when every byte is
    /// printable ASCII and neither a quote nor a backslash, otherwise the
    /// lowercase hexadecimal form of the raw bytes. An empty SSID stays empty.
    pub fn encode_ssid(ssid: &[u8]) -> String {
        if ssid.is_empty() {
            return String::new();
        }

        let quotable = ssid
            .iter()
            .all(|byte| (0x20..=0x7e).contains(byte) && *byte != b'"' && *byte != b'\\');

        if quotable {
            let mut encoded = String::with_capacity(ssid.len() + 2);
            encoded.push('"');
            encoded.push_str(std::str::from_utf8(ssid).expect("printable ASCII is UTF-8"));
            encoded.push('"');
            return encoded;
        }

        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(ssid.len() * 2);
        for byte in ssid {
            encoded.push(DIGITS[usize::from(byte >> 4)] as char);
            encoded.push(DIGITS[usize::from(byte & 0x0f)] as char);
        }
        encoded
    }

    pub fn classify_security<S: AsRef<str>>(key_mgmt: &[S]) -> WifiSecurity {
        const ENTERPRISE: [&str; 13] = [
            "WPA-EAP",
            "WPA-EAP-SHA256",
            "WPA-EAP-SHA384",
            "WPA-EAP-SUITE-B",
            "WPA-EAP-SUITE-B-192",
            "WPA-FT-EAP",
            "FT-EAP",
            "FT-EAP-SHA384",
            "WPA-FILS-SHA256",
            "WPA-FILS-SHA384",
            "WPA-FT-FILS-SHA256",
            "WPA-FT-FILS-SHA384",
            "IEEE8021X",
        ];
        if ENTERPRISE.iter().any(|suite| has_key_mgmt(key_mgmt, suite)) {
            return WifiSecurity::Enterprise;
        }

        const PERSONAL: [&str; 8] = [
            "WPA-PSK",
            "WPA-PSK-SHA256",
            "WPA-FT-PSK",
            "FT-PSK",
            "SAE",
            "SAE-EXT-KEY",
            "FT-SAE",
            "FT-SAE-EXT-KEY",
        ];
        if PERSONAL.iter().any(|suite| has_key_mgmt(key_mgmt, suite)) {
            return WifiSecurity::Personal;
        }

        WifiSecurity::Open
    }

    /// The key management to use when connecting. SAE is only chosen when the
    /// access point does not also advertise WPA-PSK, as the transition mode of
    /// Broadcom brcmfmac cards stalls.
    pub fn preferred_key_mgmt<S: AsRef<str>>(key_mgmt: &[S]) -> WifiKeyMgmt {
        const ENTERPRISE: [&str; 13] = [
            "WPA-EAP",
            "WPA-EAP-SHA256",
            "WPA-EAP-SHA384",
            "WPA-EAP-SUITE-B",
            "WPA-EAP-SUITE-B-192",
            "WPA-FT-EAP",
            "FT-EAP",
            "FT-EAP-SHA384",
            "WPA-FILS-SHA256",
            "WPA-FILS-SHA384",
            "WPA-FT-FILS-SHA256",
            "WPA-FT-FILS-SHA384",
            "IEEE8021X",
        ];
        if ENTERPRISE.iter().any(|suite| has_key_mgmt(key_mgmt, suite)) {
            return WifiKeyMgmt::WpaEap;
        }

        const PSK: [&str; 4] = ["WPA-PSK", "WPA-PSK-SHA256", "WPA-FT-PSK", "FT-PSK"];
        if PSK.iter().any(|suite| has_key_mgmt(key_mgmt, suite)) {
            return WifiKeyMgmt::WpaPsk;
        }

        const SAE: [&str; 4] = ["SAE", "SAE-EXT-KEY", "FT-SAE", "FT-SAE-EXT-KEY"];
        if SAE.iter().any(|suite| has_key_mgmt(key_mgmt, suite)) {
            return WifiKeyMgmt::Sae;
        }

        WifiKeyMgmt::None
    }

    /// 0..100 percentage for an RSSI in dBm. Values at or above 0 mean that no
    /// signal was reported, which is treated as 0.
    pub fn signal_percentage(rssi: i32) -> i32 {
        if rssi >= 0 || rssi <= -100 {
            return 0;
        }

        std::cmp::min(100, 2 * (rssi + 100))
    }

    /// True for 8..63 printable ASCII bytes (0x20..=0x7e), or exactly 64
    /// hexadecimal digits.
    pub fn validate_passphrase(passphrase: &[u8]) -> bool {
        if passphrase.len() == 64 {
            return passphrase.iter().all(|byte| is_hex_digit(*byte));
        }

        if !(8..=63).contains(&passphrase.len()) {
            return false;
        }

        passphrase.iter().all(|byte| (0x20..=0x7e).contains(byte))
    }

    /// The message for a rejected passphrase. It never contains the attempted
    /// value.
    pub fn passphrase_error() -> &'static str {
        "Password must be between 8 and 63 characters"
    }

    /// Turns an error name and message, normally a `fi.w1.wpa_supplicant1.*`
    /// name, into a message for the user. A known name always maps to a fixed
    /// description that does not repeat the D-Bus message, so a diagnostic
    /// string can never echo a credential.
    pub fn describe_error(error_name: &str, message: &str) -> String {
        let description = match error_name {
            "fi.w1.wpa_supplicant1.InvalidArgs" => "The network settings were not accepted",
            "fi.w1.wpa_supplicant1.UnknownError" => "The Wi-Fi operation failed",
            "fi.w1.wpa_supplicant1.NetworkUnknown" => "The network is no longer known",
            "fi.w1.wpa_supplicant1.NotConnected" => "There is no active Wi-Fi connection",
            "fi.w1.wpa_supplicant1.InterfaceDisabled" => "The Wi-Fi interface is disabled",
            "fi.w1.wpa_supplicant1.InterfaceUnknown" => "The Wi-Fi interface is not available",
            "fi.w1.wpa_supplicant1.ConnectChannelUnavailable" => "The Wi-Fi service is busy",
            "fi.w1.wpa_supplicant1.ConnectChannelUnsupported" => "The operation is not supported",
            "fi.w1.wpa_supplicant1.ConnectUnspecifiedError" => "The Wi-Fi operation failed",
            "fi.w1.wpa_supplicant1.Interface.ScanError" => "The scan failed",
            "org.freedesktop.DBus.Error.ServiceUnknown" => "The Wi-Fi service is not running",
            "org.freedesktop.DBus.Error.NoReply" => "The Wi-Fi service did not reply",
            "org.freedesktop.DBus.Error.TimedOut" => "The Wi-Fi service did not reply in time",
            "org.freedesktop.DBus.Error.AccessDenied" => "Access to the Wi-Fi service was denied",
            _ => {
                if !message.is_empty() {
                    return message.to_string();
                }
                return error_name.to_string();
            }
        };

        description.to_string()
    }
}

#[cfg(test)]
mod tests;
