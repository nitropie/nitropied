//! The platform-independent reduction of BlueZ D-Bus objects into a
//! [`BluetoothSnapshot`], ported from the frontend's `BluetoothState.cpp`.
//!
//! The BlueZ worker feeds the objects it reads from D-Bus into
//! [`BluetoothState`] and publishes the snapshot it produces. Keeping the
//! reduction here instead of in the bus code makes the classification, the
//! ordering and the error mapping testable without a bus.
//!
//! The maps are `BTreeMap`s so the "first adapter object wins" rule and every
//! published ordering are deterministic by object path.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The only interfaces that are kept.
pub const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";
pub const DEVICE_INTERFACE: &str = "org.bluez.Device1";
pub const BATTERY_INTERFACE: &str = "org.bluez.Battery1";

/// A D-Bus property reduced to the value types the BlueZ interfaces use.
/// Signed integers are kept as `i64` and unsigned ones as `u64`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BluetoothPropertyValue {
    Bool(bool),
    Signed(i64),
    Unsigned(u64),
    Text(String),
    TextList(Vec<String>),
}

/// The properties of one interface, by property name.
pub type BluetoothProperties = BTreeMap<String, BluetoothPropertyValue>;
/// The interfaces of one object, by interface name.
pub type BluetoothInterfaces = BTreeMap<String, BluetoothProperties>;
/// The managed objects of `org.freedesktop.DBus.ObjectManager`, by object path.
pub type BluetoothObjectMap = BTreeMap<String, BluetoothInterfaces>;

/// The operation that is currently in flight for a device. The UI disables the
/// conflicting actions and shows that something is happening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BluetoothOp {
    #[default]
    None,
    Pairing,
    Connecting,
    Disconnecting,
    Removing,
}

/// What a device is, from the point of view of the UI. Derived from the service
/// UUIDs, the icon and the appearance, so it also works before a device was
/// ever connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BluetoothDeviceKind {
    #[default]
    Other,
    Controller,
    Keyboard,
    Mouse,
    Headset,
    Speaker,
}

/// One device in the published snapshot. The field names and the enum strings
/// are the canonical wire contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BluetoothDevice {
    /// The BlueZ object path, which is the identity of the device.
    pub path: String,
    pub address: String,
    pub name: String,
    /// The BlueZ `Icon` property, for example `input-gaming` or `audio-card`.
    pub icon: String,
    /// The BlueZ service UUIDs, used to classify the device.
    pub uuids: Vec<String>,
    /// The Bluetooth appearance value, 0 when the device does not report one.
    pub appearance: u32,
    /// The Bluetooth device class, 0 when the device does not report one.
    /// Devices that only speak Bluetooth Low Energy have no class.
    pub device_class: u32,
    pub paired: bool,
    pub connected: bool,
    pub trusted: bool,
    /// Battery percentage, -1 when there is no `org.bluez.Battery1`.
    pub battery: i32,
    /// Signal strength, 0 when unknown.
    pub rssi: i32,
    pub kind: BluetoothDeviceKind,
    pub pending: BluetoothOp,
}

impl Default for BluetoothDevice {
    fn default() -> Self {
        Self {
            path: String::new(),
            address: String::new(),
            name: String::new(),
            icon: String::new(),
            uuids: Vec::new(),
            appearance: 0,
            device_class: 0,
            paired: false,
            connected: false,
            trusted: false,
            battery: -1,
            rssi: 0,
            kind: BluetoothDeviceKind::Other,
            pending: BluetoothOp::None,
        }
    }
}

/// The published hardware state. `available` is false until a usable adapter
/// was found; everything else is meaningless then.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BluetoothSnapshot {
    pub available: bool,
    pub powered: bool,
    pub adapter_path: String,
    pub adapter_name: String,
    pub adapter_address: String,
    pub discovering: bool,
    /// The last failure in a form that can be shown to the user.
    pub last_error: String,
    /// Increases every time a snapshot is published.
    pub sequence: u64,
    pub devices: Vec<BluetoothDevice>,
}

/// The reduction of the managed objects, the pending operations and the last
/// error into the snapshot the daemon publishes.
#[derive(Debug, Clone, Default)]
pub struct BluetoothState {
    objects: BluetoothObjectMap,
    pending: BTreeMap<String, BluetoothOp>,
    last_error: String,
}

/// True for the three interfaces the snapshot keeps; everything else is dropped
/// while parsing.
pub fn is_kept_interface(interface_name: &str) -> bool {
    interface_name == ADAPTER_INTERFACE
        || interface_name == DEVICE_INTERFACE
        || interface_name == BATTERY_INTERFACE
}

fn lowered(text: &str) -> String {
    text.to_ascii_lowercase()
}

fn equals_ignore_case(left: &str, right: &str) -> bool {
    left.len() == right.len() && lowered(left) == lowered(right)
}

fn get_bool(properties: &BluetoothProperties, name: &str, fallback: bool) -> bool {
    match properties.get(name) {
        Some(BluetoothPropertyValue::Bool(value)) => *value,
        _ => fallback,
    }
}

fn get_unsigned(properties: &BluetoothProperties, name: &str, fallback: u64) -> u64 {
    match properties.get(name) {
        Some(BluetoothPropertyValue::Unsigned(value)) => *value,
        Some(BluetoothPropertyValue::Signed(value)) if *value >= 0 => *value as u64,
        _ => fallback,
    }
}

fn get_signed(properties: &BluetoothProperties, name: &str, fallback: i64) -> i64 {
    match properties.get(name) {
        Some(BluetoothPropertyValue::Signed(value)) => *value,
        Some(BluetoothPropertyValue::Unsigned(value)) => i64::try_from(*value).unwrap_or(fallback),
        _ => fallback,
    }
}

fn get_string(properties: &BluetoothProperties, name: &str) -> String {
    match properties.get(name) {
        Some(BluetoothPropertyValue::Text(value)) => value.clone(),
        _ => String::new(),
    }
}

fn get_strings(properties: &BluetoothProperties, name: &str) -> Vec<String> {
    match properties.get(name) {
        Some(BluetoothPropertyValue::TextList(values)) => values.clone(),
        _ => Vec::new(),
    }
}

fn has_uuid(device: &BluetoothDevice, uuid: &str) -> bool {
    device
        .uuids
        .iter()
        .any(|candidate| equals_ignore_case(candidate, uuid))
}

fn device_group(device: &BluetoothDevice) -> u8 {
    if device.connected {
        0
    } else if device.paired {
        1
    } else {
        2
    }
}

fn rssi_rank(device: &BluetoothDevice) -> i32 {
    if device.rssi == 0 {
        i32::MIN
    } else {
        device.rssi
    }
}

fn compare_devices(left: &BluetoothDevice, right: &BluetoothDevice) -> std::cmp::Ordering {
    let (left_group, right_group) = (device_group(left), device_group(right));
    if left_group != right_group {
        return left_group.cmp(&right_group);
    }

    // Only the scan results move with the signal. A device without an RSSI (0)
    // sorts after the ones that report one, which is correct because RSSI
    // values are negative.
    if left_group == 2 && left.rssi != right.rssi {
        return rssi_rank(right).cmp(&rssi_rank(left));
    }

    if left.name != right.name {
        return left.name.cmp(&right.name);
    }
    left.path.cmp(&right.path)
}

impl BluetoothState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the state with the result of `GetManagedObjects`.
    pub fn set_managed_objects(&mut self, objects: &BluetoothObjectMap) {
        self.objects.clear();
        for (path, interfaces) in objects {
            let kept: BluetoothInterfaces = interfaces
                .iter()
                .filter(|(name, _)| is_kept_interface(name))
                .map(|(name, properties)| (name.clone(), properties.clone()))
                .collect();
            if !kept.is_empty() {
                self.objects.insert(path.clone(), kept);
            }
        }
    }

    /// Applies one `InterfacesAdded` signal of `org.freedesktop.DBus.ObjectManager`.
    pub fn apply_interfaces_added(&mut self, path: &str, interfaces: &BluetoothInterfaces) {
        let kept: Vec<(&String, &BluetoothProperties)> = interfaces
            .iter()
            .filter(|(name, _)| is_kept_interface(name))
            .collect();
        if kept.is_empty() {
            return;
        }
        let object = self.objects.entry(path.to_string()).or_default();
        for (name, properties) in kept {
            object.insert(name.clone(), properties.clone());
        }
    }

    /// Applies one `InterfacesRemoved` signal.
    pub fn apply_interfaces_removed(&mut self, path: &str, interfaces: &[String]) {
        let Some(object) = self.objects.get_mut(path) else {
            return;
        };
        for interface in interfaces {
            object.remove(interface);
        }
        if object.is_empty() {
            self.objects.remove(path);
        }
    }

    /// Applies one `PropertiesChanged` signal. The invalidated properties are
    /// removed from the object; interfaces that are not kept are ignored.
    pub fn apply_properties_changed(
        &mut self,
        path: &str,
        interface_name: &str,
        changed: &BluetoothProperties,
        invalidated: &[String],
    ) {
        if !is_kept_interface(interface_name) {
            return;
        }
        let Some(object) = self.objects.get_mut(path) else {
            return;
        };
        let Some(interface) = object.get_mut(interface_name) else {
            return;
        };
        for (name, value) in changed {
            interface.insert(name.clone(), value.clone());
        }
        for name in invalidated {
            interface.remove(name);
        }
    }

    /// Forgets every object, used when `org.bluez` leaves the bus.
    pub fn clear(&mut self) {
        self.objects.clear();
        self.pending.clear();
    }

    /// The operation that is in flight for a device.
    pub fn set_pending(&mut self, device_path: &str, op: BluetoothOp) {
        if op == BluetoothOp::None {
            self.pending.remove(device_path);
        } else {
            self.pending.insert(device_path.to_string(), op);
        }
    }

    pub fn clear_pending(&mut self, device_path: &str) {
        self.pending.remove(device_path);
    }

    pub fn set_last_error(&mut self, error: &str) {
        self.last_error = error.to_string();
    }

    /// Builds the snapshot. The classification, the discovery filter and the
    /// ordering are applied here, so the published snapshot is already what the
    /// UI shows.
    pub fn to_snapshot(&self, sequence: u64) -> BluetoothSnapshot {
        let mut snapshot = BluetoothSnapshot {
            sequence,
            last_error: self.last_error.clone(),
            ..BluetoothSnapshot::default()
        };

        // The adapter of an appliance is the only one, so the first adapter
        // object wins.
        if let Some((path, adapter)) = self.objects.iter().find_map(|(path, interfaces)| {
            interfaces
                .get(ADAPTER_INTERFACE)
                .map(|properties| (path, properties))
        }) {
            snapshot.available = true;
            snapshot.adapter_path = path.clone();
            snapshot.powered = get_bool(adapter, "Powered", false);
            snapshot.discovering = get_bool(adapter, "Discovering", false);
            snapshot.adapter_address = get_string(adapter, "Address");
            snapshot.adapter_name = get_string(adapter, "Alias");
            if snapshot.adapter_name.is_empty() {
                snapshot.adapter_name = get_string(adapter, "Name");
            }
        }

        for (path, interfaces) in &self.objects {
            let Some(device) = interfaces.get(DEVICE_INTERFACE) else {
                continue;
            };

            let mut entry = BluetoothDevice {
                path: path.clone(),
                address: get_string(device, "Address"),
                name: get_string(device, "Alias"),
                icon: get_string(device, "Icon"),
                uuids: get_strings(device, "UUIDs"),
                appearance: get_unsigned(device, "Appearance", 0) as u32,
                device_class: get_unsigned(device, "Class", 0) as u32,
                paired: get_bool(device, "Paired", false),
                connected: get_bool(device, "Connected", false),
                trusted: get_bool(device, "Trusted", false),
                rssi: get_signed(device, "RSSI", 0) as i32,
                ..BluetoothDevice::default()
            };
            if entry.name.is_empty() {
                entry.name = get_string(device, "Name");
            }
            if let Some(battery) = interfaces.get(BATTERY_INTERFACE) {
                entry.battery = get_unsigned(battery, "Percentage", 0) as i32;
            }
            entry.pending = self
                .pending
                .get(&entry.path)
                .copied()
                .unwrap_or(BluetoothOp::None);
            entry.kind = classify(&entry);

            // While scanning, an unnamed device that is not paired and does not
            // report a device class is an advertiser: it has nothing to show and
            // would fill the list.
            if snapshot.discovering
                && entry.name.is_empty()
                && !entry.paired
                && entry.device_class == 0
            {
                continue;
            }

            snapshot.devices.push(entry);
        }

        snapshot.devices.sort_by(compare_devices);
        snapshot
    }
}

/// Classifies a device from its service UUIDs, its icon and its appearance.
///
/// The icon is what BlueZ itself derived from the device class and the service
/// UUIDs, so it is the best single signal. Service UUIDs come next, as they are
/// advertised by a device that was never connected, and the appearance last, as
/// it is the only thing that identifies an LE gamepad.
pub fn classify(device: &BluetoothDevice) -> BluetoothDeviceKind {
    let icon = lowered(&device.icon);

    if icon == "audio-headset" || icon == "audio-headphones" {
        return BluetoothDeviceKind::Headset;
    }
    if icon == "audio-card" {
        return BluetoothDeviceKind::Speaker;
    }

    // A headset reports a hands-free or headset profile, a speaker usually only
    // A2DP.
    if has_uuid(device, "00001108-0000-1000-8000-00805f9b34fb")
        || has_uuid(device, "0000111e-0000-1000-8000-00805f9b34fb")
    {
        return BluetoothDeviceKind::Headset;
    }
    if has_uuid(device, "0000110a-0000-1000-8000-00805f9b34fb")
        || has_uuid(device, "0000110b-0000-1000-8000-00805f9b34fb")
    {
        return BluetoothDeviceKind::Speaker;
    }

    if icon == "input-keyboard" {
        return BluetoothDeviceKind::Keyboard;
    }
    if icon == "input-mouse" {
        return BluetoothDeviceKind::Mouse;
    }
    if icon == "input-gaming" {
        return BluetoothDeviceKind::Controller;
    }

    // The subcategory of the appearance value: keyboards, mice, joysticks and
    // gamepads.
    match device.appearance & 0x03ff {
        0x03c1 => BluetoothDeviceKind::Keyboard,
        0x03c2 => BluetoothDeviceKind::Mouse,
        0x03c3 | 0x03c4 => BluetoothDeviceKind::Controller,
        _ => BluetoothDeviceKind::Other,
    }
}

/// Turns an error name and message, normally `org.bluez.Error.*`, into a
/// message for the user.
pub fn describe_error(error_name: &str, message: &str) -> String {
    let description = match error_name {
        "org.bluez.Error.Failed" => "The Bluetooth operation failed",
        "org.bluez.Error.InProgress" => "The Bluetooth operation is already in progress",
        "org.bluez.Error.AlreadyExists" => "The device is already known",
        "org.bluez.Error.DoesNotExist" => "The device is no longer known",
        "org.bluez.Error.NotSupported" => "The operation is not supported by the device",
        "org.bluez.Error.NotReady" => "The Bluetooth adapter is not ready",
        "org.bluez.Error.NotAuthorized" => "The operation is not authorized",
        "org.bluez.Error.NotPermitted" => "The operation is not permitted",
        "org.bluez.Error.InvalidArguments" => "The operation was not accepted",
        "org.bluez.Error.AuthenticationFailed" => "The authentication failed",
        "org.bluez.Error.AuthenticationTimeout" => "The authentication timed out",
        "org.bluez.Error.AuthenticationRejected" => "The authentication was rejected",
        "org.bluez.Error.AuthenticationCanceled" => "The authentication was canceled",
        "org.bluez.Error.ConnectionAttemptFailed" => "The connection attempt failed",
        "org.bluez.Error.NoSuchAdapter" => "There is no Bluetooth adapter",
        "org.bluez.Error.Blocked" => "The Bluetooth adapter is blocked",
        "org.freedesktop.DBus.Error.ServiceUnknown" => "The Bluetooth service is not running",
        "org.freedesktop.DBus.Error.NoReply" => "The Bluetooth service did not reply",
        "org.freedesktop.DBus.Error.TimedOut" => "The Bluetooth service did not reply in time",
        "org.freedesktop.DBus.Error.AccessDenied" => "Access to the Bluetooth service was denied",
        _ => "",
    };

    // BlueZ reports the reason for a failure only in the message string, so
    // prefer it.
    if error_name == "org.bluez.Error.Failed" {
        return if message.is_empty() {
            description.to_string()
        } else {
            message.to_string()
        };
    }

    if !description.is_empty() {
        return if message.is_empty() {
            description.to_string()
        } else {
            format!("{description}: {message}")
        };
    }

    if message.is_empty() {
        error_name.to_string()
    } else {
        message.to_string()
    }
}

#[cfg(test)]
mod tests;
