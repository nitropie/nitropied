use super::*;
use serde_json::json;

const ADAPTER_PATH: &str = "/org/bluez/hci0";
const DEVICE_PATH: &str = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF";
const SECOND_DEVICE_PATH: &str = "/org/bluez/hci0/dev_11_22_33_44_55_66";
const THIRD_DEVICE_PATH: &str = "/org/bluez/hci0/dev_77_88_99_AA_BB_CC";
const HANDS_FREE_UUID: &str = "0000111e-0000-1000-8000-00805f9b34fb";

fn text(value: &str) -> BluetoothPropertyValue {
    BluetoothPropertyValue::Text(value.to_string())
}

fn adapter_properties(discovering: bool) -> BluetoothProperties {
    [
        ("Address".to_string(), text("10:20:30:40:50:60")),
        ("Name".to_string(), text("fixture-device")),
        ("Alias".to_string(), text("fixture-device")),
        ("Powered".to_string(), BluetoothPropertyValue::Bool(true)),
        (
            "Discovering".to_string(),
            BluetoothPropertyValue::Bool(discovering),
        ),
    ]
    .into_iter()
    .collect()
}

fn device_properties(name: &str, icon: &str, rssi: i64, paired: bool) -> BluetoothProperties {
    let mut properties: BluetoothProperties = [
        ("Address".to_string(), text("AA:BB:CC:DD:EE:FF")),
        ("Connected".to_string(), BluetoothPropertyValue::Bool(false)),
        ("Paired".to_string(), BluetoothPropertyValue::Bool(paired)),
        ("Trusted".to_string(), BluetoothPropertyValue::Bool(false)),
    ]
    .into_iter()
    .collect();
    if !name.is_empty() {
        properties.insert("Alias".to_string(), text(name));
        properties.insert("Name".to_string(), text(name));
    }
    if !icon.is_empty() {
        properties.insert("Icon".to_string(), text(icon));
    }
    if rssi != 0 {
        properties.insert("RSSI".to_string(), BluetoothPropertyValue::Signed(rssi));
    }
    properties
}

fn single_adapter(discovering: bool) -> BluetoothObjectMap {
    let mut interfaces: BluetoothInterfaces = BluetoothInterfaces::new();
    interfaces.insert(
        ADAPTER_INTERFACE.to_string(),
        adapter_properties(discovering),
    );
    let mut objects = BluetoothObjectMap::new();
    objects.insert(ADAPTER_PATH.to_string(), interfaces);
    objects
}

fn device_interfaces(
    properties: &BluetoothProperties,
    battery: Option<&BluetoothProperties>,
) -> BluetoothInterfaces {
    let mut interfaces: BluetoothInterfaces = BluetoothInterfaces::new();
    interfaces.insert(DEVICE_INTERFACE.to_string(), properties.clone());
    if let Some(battery) = battery {
        interfaces.insert(BATTERY_INTERFACE.to_string(), battery.clone());
    }
    // Interfaces that are not reduced are dropped while parsing, and the
    // state has to ignore them as well.
    let mut media: BluetoothProperties = BluetoothProperties::new();
    media.insert("Connected".to_string(), BluetoothPropertyValue::Bool(true));
    interfaces.insert("org.bluez.MediaControl1".to_string(), media);
    interfaces
}

#[test]
fn adapter_state_comes_from_the_managed_objects() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));

    let snapshot = state.to_snapshot(7);
    assert!(snapshot.available);
    assert!(snapshot.powered);
    assert!(!snapshot.discovering);
    assert_eq!(snapshot.adapter_path, ADAPTER_PATH);
    assert_eq!(snapshot.adapter_name, "fixture-device");
    assert_eq!(snapshot.adapter_address, "10:20:30:40:50:60");
    assert_eq!(snapshot.sequence, 7);
    assert!(snapshot.devices.is_empty());
}

#[test]
fn no_adapter_means_unavailable() {
    let mut state = BluetoothState::new();
    let empty = state.to_snapshot(1);
    assert!(!empty.available);
    assert!(!empty.powered);

    // A device without its adapter is not enough to call the service
    // available.
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("Pad", "", 0, false), None),
    );
    assert!(!state.to_snapshot(2).available);
}

#[test]
fn devices_are_reduced_with_battery_and_address() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));
    let mut battery: BluetoothProperties = BluetoothProperties::new();
    battery.insert(
        "Percentage".to_string(),
        BluetoothPropertyValue::Unsigned(65),
    );
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(
            &device_properties("WH-1000XM4", "audio-headset", -42, true),
            Some(&battery),
        ),
    );

    let snapshot = state.to_snapshot(3);
    assert_eq!(snapshot.devices.len(), 1);
    let device = &snapshot.devices[0];
    assert_eq!(device.path, DEVICE_PATH);
    assert_eq!(device.name, "WH-1000XM4");
    assert_eq!(device.address, "AA:BB:CC:DD:EE:FF");
    assert_eq!(device.icon, "audio-headset");
    assert!(device.paired);
    assert!(!device.connected);
    assert_eq!(device.battery, 65);
    assert_eq!(device.rssi, -42);
    assert_eq!(device.kind, BluetoothDeviceKind::Headset);
}

#[test]
fn interfaces_added_and_removed_are_applied() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));
    assert!(state.to_snapshot(1).devices.is_empty());

    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("Pad", "", 0, false), None),
    );
    assert_eq!(state.to_snapshot(2).devices.len(), 1);

    state.apply_interfaces_added(
        SECOND_DEVICE_PATH,
        &device_interfaces(&device_properties("Mouse", "", 0, false), None),
    );
    assert_eq!(state.to_snapshot(3).devices.len(), 2);

    state.apply_interfaces_removed(SECOND_DEVICE_PATH, &[DEVICE_INTERFACE.to_string()]);
    assert_eq!(state.to_snapshot(4).devices.len(), 1);

    // Removing an interface the object does not have changes nothing.
    state.apply_interfaces_removed(SECOND_DEVICE_PATH, &[DEVICE_INTERFACE.to_string()]);
    assert_eq!(state.to_snapshot(5).devices.len(), 1);

    // Removing the adapter is how a power-off or an unplugged dongle shows
    // up.
    state.apply_interfaces_removed(ADAPTER_PATH, &[ADAPTER_INTERFACE.to_string()]);
    let snapshot = state.to_snapshot(6);
    assert!(!snapshot.available);
    assert!(snapshot.adapter_path.is_empty());
}

#[test]
fn properties_changed_updates_and_invalidates() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("Pad", "input-gaming", 0, false), None),
    );

    let mut changed: BluetoothProperties = BluetoothProperties::new();
    changed.insert("Connected".to_string(), BluetoothPropertyValue::Bool(true));
    changed.insert("RSSI".to_string(), BluetoothPropertyValue::Signed(-33));
    state.apply_properties_changed(DEVICE_PATH, DEVICE_INTERFACE, &changed, &[]);

    let mut snapshot = state.to_snapshot(1);
    assert_eq!(snapshot.devices.len(), 1);
    assert!(snapshot.devices[0].connected);
    assert_eq!(snapshot.devices[0].rssi, -33);

    // An invalidated property is removed, so the name falls back to the
    // address, which the snapshot does not use as a name.
    state.apply_properties_changed(
        DEVICE_PATH,
        DEVICE_INTERFACE,
        &BluetoothProperties::new(),
        &["Alias".to_string(), "Name".to_string()],
    );
    snapshot = state.to_snapshot(2);
    assert_eq!(snapshot.devices.len(), 1);
    assert!(snapshot.devices[0].name.is_empty());
}

#[test]
fn properties_changed_for_unknown_objects_is_ignored() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));

    let mut paired: BluetoothProperties = BluetoothProperties::new();
    paired.insert("Paired".to_string(), BluetoothPropertyValue::Bool(true));
    state.apply_properties_changed(
        "/org/bluez/hci0/dev_unknown",
        DEVICE_INTERFACE,
        &paired,
        &[],
    );
    state.apply_properties_changed(DEVICE_PATH, DEVICE_INTERFACE, &paired, &[]);
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("Pad", "", 0, false), None),
    );
    state.apply_properties_changed(DEVICE_PATH, "org.bluez.MediaControl1", &paired, &[]);

    assert_eq!(state.to_snapshot(1).devices.len(), 1);
}

#[test]
fn discovery_hides_unnamed_advertisers() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(true));

    // An unnamed device that is not paired and has no device class is a Low
    // Energy advertiser.
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("", "", 0, false), None),
    );

    // Paired devices are always shown, even without a name.
    let mut paired = device_properties("", "", 0, false);
    paired.insert("Paired".to_string(), BluetoothPropertyValue::Bool(true));
    state.apply_interfaces_added(SECOND_DEVICE_PATH, &device_interfaces(&paired, None));

    // Classic devices report a device class.
    let mut classic = device_properties("", "", 0, false);
    classic.insert(
        "Class".to_string(),
        BluetoothPropertyValue::Unsigned(0x002508),
    );
    state.apply_interfaces_added(THIRD_DEVICE_PATH, &device_interfaces(&classic, None));

    assert_eq!(state.to_snapshot(1).devices.len(), 2);

    // The filter only applies while scanning.
    let mut idle = BluetoothState::new();
    idle.set_managed_objects(&single_adapter(false));
    idle.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("", "", 0, false), None),
    );
    assert_eq!(idle.to_snapshot(2).devices.len(), 1);
}

#[test]
fn devices_are_ordered_by_signal_strength() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));

    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("weak", "", -80, false), None),
    );
    state.apply_interfaces_added(
        SECOND_DEVICE_PATH,
        &device_interfaces(&device_properties("unknown", "", 0, false), None),
    );
    state.apply_interfaces_added(
        THIRD_DEVICE_PATH,
        &device_interfaces(&device_properties("strong", "", -35, false), None),
    );

    let snapshot = state.to_snapshot(1);
    assert_eq!(snapshot.devices.len(), 3);
    assert_eq!(snapshot.devices[0].name, "strong");
    assert_eq!(snapshot.devices[1].name, "weak");
    // A device without an RSSI sorts after the ones that report one.
    assert_eq!(snapshot.devices[2].name, "unknown");
}

#[test]
fn devices_are_ordered_by_connection_state() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));

    // The stranger has the strongest signal, the paired device a weak one
    // and the connected device reports no signal at all, so an order by
    // signal strength alone would list them the other way around.
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("stranger", "", -20, false), None),
    );
    state.apply_interfaces_added(
        SECOND_DEVICE_PATH,
        &device_interfaces(&device_properties("paired", "", -60, true), None),
    );
    let mut connected = device_properties("connected", "", 0, true);
    connected.insert("Connected".to_string(), BluetoothPropertyValue::Bool(true));
    state.apply_interfaces_added(THIRD_DEVICE_PATH, &device_interfaces(&connected, None));

    let snapshot = state.to_snapshot(1);
    assert_eq!(snapshot.devices.len(), 3);
    assert_eq!(snapshot.devices[0].name, "connected");
    assert_eq!(snapshot.devices[1].name, "paired");
    assert_eq!(snapshot.devices[2].name, "stranger");
}

#[test]
fn devices_are_classified() {
    let mut device = BluetoothDevice {
        icon: "audio-card".to_string(),
        ..BluetoothDevice::default()
    };
    assert_eq!(classify(&device), BluetoothDeviceKind::Speaker);

    device.icon = "audio-headphones".to_string();
    assert_eq!(classify(&device), BluetoothDeviceKind::Headset);

    // Without an icon the service UUIDs decide, compared case
    // insensitively.
    device.icon = String::new();
    device.uuids = vec![HANDS_FREE_UUID.to_string()];
    assert_eq!(classify(&device), BluetoothDeviceKind::Headset);

    device.uuids = vec!["0000110B-0000-1000-8000-00805F9B34FB".to_string()];
    assert_eq!(classify(&device), BluetoothDeviceKind::Speaker);

    device.uuids = Vec::new();
    device.icon = "input-gaming".to_string();
    assert_eq!(classify(&device), BluetoothDeviceKind::Controller);

    device.icon = "input-keyboard".to_string();
    assert_eq!(classify(&device), BluetoothDeviceKind::Keyboard);

    device.icon = "input-mouse".to_string();
    assert_eq!(classify(&device), BluetoothDeviceKind::Mouse);

    // An LE gamepad has no icon, but reports its appearance.
    device.icon = String::new();
    device.appearance = 0x03c4;
    assert_eq!(classify(&device), BluetoothDeviceKind::Controller);

    device.appearance = 0x03c1;
    assert_eq!(classify(&device), BluetoothDeviceKind::Keyboard);

    device.appearance = 0;
    assert_eq!(classify(&device), BluetoothDeviceKind::Other);
}

#[test]
fn errors_are_mapped_to_user_messages() {
    // org.bluez.Error.Failed is the generic name, the reason is only in the
    // message.
    assert_eq!(
        describe_error(
            "org.bluez.Error.Failed",
            "br-connection-profile-unavailable"
        ),
        "br-connection-profile-unavailable"
    );
    assert_eq!(
        describe_error("org.bluez.Error.Failed", ""),
        "The Bluetooth operation failed"
    );

    assert_eq!(
        describe_error("org.bluez.Error.AlreadyExists", ""),
        "The device is already known"
    );
    assert_eq!(
        describe_error("org.bluez.Error.NotReady", ""),
        "The Bluetooth adapter is not ready"
    );

    // A known name keeps its explanation and adds the reason.
    assert_eq!(
        describe_error("org.bluez.Error.AuthenticationFailed", "Pin code rejected"),
        "The authentication failed: Pin code rejected"
    );

    // An unknown name falls back on the message, and then on the name
    // itself.
    assert_eq!(
        describe_error("org.example.Error.Custom", "Something specific"),
        "Something specific"
    );
    assert_eq!(
        describe_error("org.example.Error.Custom", ""),
        "org.example.Error.Custom"
    );
}

#[test]
fn every_known_error_name_has_its_description() {
    let mappings = [
        ("org.bluez.Error.Failed", "The Bluetooth operation failed"),
        (
            "org.bluez.Error.InProgress",
            "The Bluetooth operation is already in progress",
        ),
        (
            "org.bluez.Error.AlreadyExists",
            "The device is already known",
        ),
        (
            "org.bluez.Error.DoesNotExist",
            "The device is no longer known",
        ),
        (
            "org.bluez.Error.NotSupported",
            "The operation is not supported by the device",
        ),
        (
            "org.bluez.Error.NotReady",
            "The Bluetooth adapter is not ready",
        ),
        (
            "org.bluez.Error.NotAuthorized",
            "The operation is not authorized",
        ),
        (
            "org.bluez.Error.NotPermitted",
            "The operation is not permitted",
        ),
        (
            "org.bluez.Error.InvalidArguments",
            "The operation was not accepted",
        ),
        (
            "org.bluez.Error.AuthenticationFailed",
            "The authentication failed",
        ),
        (
            "org.bluez.Error.AuthenticationTimeout",
            "The authentication timed out",
        ),
        (
            "org.bluez.Error.AuthenticationRejected",
            "The authentication was rejected",
        ),
        (
            "org.bluez.Error.AuthenticationCanceled",
            "The authentication was canceled",
        ),
        (
            "org.bluez.Error.ConnectionAttemptFailed",
            "The connection attempt failed",
        ),
        (
            "org.bluez.Error.NoSuchAdapter",
            "There is no Bluetooth adapter",
        ),
        (
            "org.bluez.Error.Blocked",
            "The Bluetooth adapter is blocked",
        ),
        (
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "The Bluetooth service is not running",
        ),
        (
            "org.freedesktop.DBus.Error.NoReply",
            "The Bluetooth service did not reply",
        ),
        (
            "org.freedesktop.DBus.Error.TimedOut",
            "The Bluetooth service did not reply in time",
        ),
        (
            "org.freedesktop.DBus.Error.AccessDenied",
            "Access to the Bluetooth service was denied",
        ),
    ];
    assert_eq!(mappings.len(), 20);
    for (name, description) in mappings {
        assert_eq!(describe_error(name, ""), description, "{name}");
        // The generic BlueZ failure prefers the reason over the text.
        if name == "org.bluez.Error.Failed" {
            assert_eq!(describe_error(name, "reason"), "reason", "{name}");
        } else {
            assert_eq!(
                describe_error(name, "reason"),
                format!("{description}: reason"),
                "{name}"
            );
        }
    }
}

#[test]
fn pending_operations_and_errors_reach_the_snapshot() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("Pad", "", 0, false), None),
    );

    state.set_pending(DEVICE_PATH, BluetoothOp::Pairing);
    state.set_last_error("The authentication failed");

    let mut snapshot = state.to_snapshot(4);
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.devices[0].pending, BluetoothOp::Pairing);
    assert_eq!(snapshot.last_error, "The authentication failed");

    state.clear_pending(DEVICE_PATH);
    state.set_last_error("");
    snapshot = state.to_snapshot(5);
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.devices[0].pending, BluetoothOp::None);
    assert!(snapshot.last_error.is_empty());
}

#[test]
fn clear_forgets_every_object() {
    let mut state = BluetoothState::new();
    state.set_managed_objects(&single_adapter(false));
    state.apply_interfaces_added(
        DEVICE_PATH,
        &device_interfaces(&device_properties("Pad", "", 0, false), None),
    );
    state.set_pending(DEVICE_PATH, BluetoothOp::Connecting);

    state.clear();

    let snapshot = state.to_snapshot(1);
    assert!(!snapshot.available);
    assert!(snapshot.devices.is_empty());
}

#[test]
fn pending_operations_serialize_as_lowercase_names() {
    // Every op and every kind is part of the wire contract.
    let cases = [
        (BluetoothOp::None, "\"none\""),
        (BluetoothOp::Pairing, "\"pairing\""),
        (BluetoothOp::Connecting, "\"connecting\""),
        (BluetoothOp::Disconnecting, "\"disconnecting\""),
        (BluetoothOp::Removing, "\"removing\""),
    ];
    for (op, expected) in cases {
        assert_eq!(serde_json::to_string(&op).expect("serialize"), expected);
    }
    let kinds = [
        (BluetoothDeviceKind::Other, "\"other\""),
        (BluetoothDeviceKind::Controller, "\"controller\""),
        (BluetoothDeviceKind::Keyboard, "\"keyboard\""),
        (BluetoothDeviceKind::Mouse, "\"mouse\""),
        (BluetoothDeviceKind::Headset, "\"headset\""),
        (BluetoothDeviceKind::Speaker, "\"speaker\""),
    ];
    for (kind, expected) in kinds {
        assert_eq!(serde_json::to_string(&kind).expect("serialize"), expected);
    }
}

fn golden_snapshot() -> BluetoothSnapshot {
    let device = |path: &str,
                  name: &str,
                  icon: &str,
                  kind: BluetoothDeviceKind,
                  pending: BluetoothOp,
                  battery: i32,
                  rssi: i32| BluetoothDevice {
        path: path.to_string(),
        address: "AA:BB:CC:DD:EE:FF".to_string(),
        name: name.to_string(),
        icon: icon.to_string(),
        uuids: vec!["00001124-0000-1000-8000-00805f9b34fb".to_string()],
        appearance: 964,
        device_class: 1288,
        paired: true,
        connected: true,
        trusted: true,
        battery,
        rssi,
        kind,
        pending,
    };

    BluetoothSnapshot {
        available: true,
        powered: true,
        adapter_path: "/org/bluez/hci0".to_string(),
        adapter_name: "fixture-device".to_string(),
        adapter_address: "10:20:30:40:50:60".to_string(),
        discovering: false,
        last_error: String::new(),
        sequence: 7,
        devices: vec![
            device(
                "/org/bluez/hci0/dev_11_22_33_44_55_66",
                "DualSense Wireless Controller",
                "input-gaming",
                BluetoothDeviceKind::Controller,
                BluetoothOp::None,
                85,
                -52,
            ),
            device(
                "/org/bluez/hci0/dev_22_33_44_55_66_77",
                "Living Room Keyboard",
                "input-keyboard",
                BluetoothDeviceKind::Keyboard,
                BluetoothOp::Pairing,
                -1,
                -40,
            ),
            device(
                "/org/bluez/hci0/dev_33_44_55_66_77_88",
                "Travel Mouse",
                "input-mouse",
                BluetoothDeviceKind::Mouse,
                BluetoothOp::Connecting,
                -1,
                -61,
            ),
            device(
                "/org/bluez/hci0/dev_44_55_66_77_88_99",
                "WH-1000XM4",
                "audio-headset",
                BluetoothDeviceKind::Headset,
                BluetoothOp::Disconnecting,
                65,
                -35,
            ),
            device(
                "/org/bluez/hci0/dev_55_66_77_88_99_AA",
                "Kitchen Speaker",
                "audio-card",
                BluetoothDeviceKind::Speaker,
                BluetoothOp::Removing,
                -1,
                -70,
            ),
            device(
                "/org/bluez/hci0/dev_66_77_88_99_AA_BB",
                "Mystery Gadget",
                "",
                BluetoothDeviceKind::Other,
                BluetoothOp::None,
                -1,
                0,
            ),
        ],
    }
}

#[test]
fn the_snapshot_golden_fixture_round_trips() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/bluetooth-snapshot.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    let snapshot = golden_snapshot();

    // The canonical schema, field for field.
    assert_eq!(serde_json::to_value(&snapshot).expect("serialize"), golden);
    // And the fixture parses back into the same value.
    let parsed: BluetoothSnapshot = serde_json::from_value(golden).expect("deserialize");
    assert_eq!(parsed, snapshot);
}

#[test]
fn the_unavailable_golden_fixture_is_the_default_snapshot() {
    let golden: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/data/bluetooth-unavailable.golden.json"
    ))
    .expect("golden fixture is valid JSON");
    assert_eq!(
        serde_json::to_value(BluetoothSnapshot::default()).expect("serialize"),
        golden
    );
    assert_eq!(golden["available"], json!(false));
    assert_eq!(golden["devices"], json!([]));
    assert_eq!(golden["sequence"], json!(0));
}
