//! The Bluetooth worker against a real `org.bluez` D-Bus service.
//!
//! Each test starts its own private `dbus-daemon`, serves a fake BlueZ
//! (`ObjectManager`, `Adapter1`, `Device1`, `Battery1`, `AgentManager1` and the
//! `Properties`/agent callbacks) on it, and drives the production
//! `BluetoothWorker`, the production `RpcServer`/`nitropie.rpc-event` stream
//! and the production factory-reset wipe. Nothing here is a stub: the worker
//! makes real method calls and receives real broadcasts over the bus.
//!
//! The check phase exports `NITROPIE_DBUS_SESSION_CONFIG`; every test spawns
//! its own bus, so no process-wide bus address is ever mutated and the tests
//! may run in parallel.

use nitropied::bluetooth::{
    cleanup_child_hardware, clear_all_devices_at, BluetoothCommand, BluetoothControl,
    BluetoothHandle, BluetoothOp, BluetoothSnapshot, BluetoothWorker, SnapshotSink, MAX_COMMANDS,
};
use nitropied::device::{Device, NewUser};
use nitropied::rpc::{
    self, Dispatched, Handled, LiveAuthority, LiveContext, PeerCred, RpcPayload, RpcRequest,
    RpcResponse, RpcServer, Status, Topic,
};
use nitropied::system_ops::SystemRunner;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use zbus::message::Header;
use zbus::names::OwnedInterfaceName;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

const WAIT: Duration = Duration::from_secs(20);
const NOW: &str = "2026-12-09T00:00:00Z";
const NONCE: &str = "ffffffffffffffffffffffffffffffff";

const OBJECT_MANAGER_INTERFACE: &str = "org.freedesktop.DBus.ObjectManager";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const AGENT_INTERFACE: &str = "org.bluez.Agent1";
const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";
const DEVICE_INTERFACE: &str = "org.bluez.Device1";
const BATTERY_INTERFACE: &str = "org.bluez.Battery1";

use nitropied::bluetooth::worker::AGENT_PATH;

const ADAPTER_PATH: &str = "/org/bluez/hci0";
const DEVICE_AA: &str = "/org/bluez/hci0/dev_AA";
const DEVICE_BB: &str = "/org/bluez/hci0/dev_BB";
/// A child of the adapter that is not a device: a factory reset must skip it.
const MEDIA_CHILD: &str = "/org/bluez/hci0/media";

// ------------------------------------------------------------ private bus

struct PrivateBus {
    child: Child,
    address: String,
}

impl PrivateBus {
    fn start() -> Self {
        let config = std::env::var("NITROPIE_DBUS_SESSION_CONFIG").unwrap_or_else(|_| {
            panic!("NITROPIE_DBUS_SESSION_CONFIG is not set; the check phase exports it")
        });
        let mut child = Command::new("dbus-daemon")
            .args([
                "--nofork",
                "--nopidfile",
                "--print-address=1",
                "--config-file",
                &config,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the private bus");
        let stdout = child.stdout.take().expect("bus address pipe");
        let mut address = String::new();
        BufReader::new(stdout)
            .read_line(&mut address)
            .expect("read the bus address");
        let address = address.trim().to_string();
        assert!(
            address.starts_with("unix:"),
            "unexpected bus address {address:?}"
        );
        Self { child, address }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// --------------------------------------------------------- fake BlueZ model

type Props = BTreeMap<String, OwnedValue>;
type Interfaces = BTreeMap<String, Props>;
type Objects = BTreeMap<String, Interfaces>;
type ManagedObjects =
    HashMap<OwnedObjectPath, HashMap<OwnedInterfaceName, HashMap<String, OwnedValue>>>;

/// A call the fake served, in the order it happened. Tests assert against this
/// to prove what the worker actually sent over the bus.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    /// `org.freedesktop.DBus.Properties.Set` on an adapter or device.
    PropertySet {
        path: String,
        name: String,
        value: String,
    },
    /// A method call on an adapter or device object.
    Method {
        path: String,
        member: String,
        detail: String,
    },
    /// `AgentManager1.RegisterAgent` with the caller's unique name.
    AgentRegistered { owner: String, path: String },
    /// A callback the fake made into the worker's `org.bluez.Agent1`.
    AgentCall { member: String, device: String },
    /// The fake entered `Pair` and is holding the reply.
    PairEntered { device: String },
    /// The fake's `Pair` replied.
    PairCompleted { device: String },
    /// The fake entered `RemoveDevice`, before any hold or error.
    RemoveDeviceStarted { device: String },
}

struct Shared {
    model: Mutex<Model>,
    events: Mutex<mpsc::Sender<Event>>,
    remove_device_release: tokio::sync::Notify,
}

impl Shared {
    fn emit(&self, event: Event) {
        if let Ok(events) = self.events.lock() {
            let _ = events.send(event);
        }
    }

    fn object(&self, path: &str, interface: &str) -> Option<Props> {
        self.model
            .lock()
            .ok()?
            .objects
            .get(path)?
            .get(interface)
            .cloned()
    }

    fn update<F: FnOnce(&mut Props)>(&self, path: &str, interface: &str, update: F) {
        if let Ok(mut model) = self.model.lock() {
            if let Some(props) = model
                .objects
                .get_mut(path)
                .and_then(|object| object.get_mut(interface))
            {
                update(props);
            }
        }
    }
}

struct Model {
    objects: Objects,
    agent: Option<(String, String)>,
    /// When set, `GetManagedObjects` fails with this `org.bluez.Error.*`.
    objects_error: Option<(String, String)>,
    /// When set, `RemoveDevice` fails with this `org.bluez.Error.*`.
    remove_error: Option<(String, String)>,
    /// When set, `Pair` fails with this `org.bluez.Error.*` before the agent.
    pair_fail: Option<(String, String)>,
    /// When set, `Pair` holds the reply until the test releases it.
    pair_gate: Option<Arc<tokio::sync::Notify>>,
    /// When set, `RemoveDevice` for this device path holds its reply.
    hold_remove_device: Option<String>,
}

impl Model {
    fn new() -> Self {
        let mut objects = Objects::new();
        objects.insert(
            ADAPTER_PATH.to_string(),
            BTreeMap::from([(
                ADAPTER_INTERFACE.to_string(),
                props([
                    ("Address", v_string("00:11:22:33:44:55")),
                    ("Alias", v_string("nitropie")),
                    ("Powered", v_bool(false)),
                    ("Discovering", v_bool(false)),
                    ("Pairable", v_bool(false)),
                    ("PairableTimeout", v_u32(180)),
                ]),
            )]),
        );
        objects.insert(
            DEVICE_AA.to_string(),
            BTreeMap::from([(
                DEVICE_INTERFACE.to_string(),
                device_props("AA:BB:CC:DD:EE:01", "Pad", "input-gaming"),
            )]),
        );
        objects.insert(
            DEVICE_BB.to_string(),
            BTreeMap::from([
                (
                    DEVICE_INTERFACE.to_string(),
                    device_props("AA:BB:CC:DD:EE:02", "Speaker", "audio-card"),
                ),
                (
                    BATTERY_INTERFACE.to_string(),
                    props([("Percentage", v_u8(55))]),
                ),
            ]),
        );
        objects.insert(
            MEDIA_CHILD.to_string(),
            BTreeMap::from([("org.bluez.MediaControl1".to_string(), Props::new())]),
        );
        Self {
            objects,
            agent: None,
            objects_error: None,
            remove_error: None,
            pair_fail: None,
            pair_gate: None,
            hold_remove_device: None,
        }
    }
}

fn device_props(address: &str, alias: &str, icon: &str) -> Props {
    props([
        ("Address", v_string(address)),
        ("Alias", v_string(alias)),
        ("Icon", v_string(icon)),
        ("Paired", v_bool(false)),
        ("Trusted", v_bool(false)),
        ("Connected", v_bool(false)),
        ("Class", v_u32(0x0000_0508)),
        ("Appearance", v_u16(0x03c4)),
        ("RSSI", v_i16(-40)),
        (
            "UUIDs",
            v_strings(vec!["00001124-0000-1000-8000-00805f9b34fb".to_string()]),
        ),
    ])
}

fn props<const N: usize>(entries: [(&str, OwnedValue); N]) -> Props {
    entries
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect()
}

fn owned(value: Value<'static>) -> OwnedValue {
    value.try_into().expect("owned value")
}

fn v_bool(value: bool) -> OwnedValue {
    owned(Value::from(value))
}

fn v_u8(value: u8) -> OwnedValue {
    owned(Value::from(value))
}

fn v_u16(value: u16) -> OwnedValue {
    owned(Value::from(value))
}

fn v_u32(value: u32) -> OwnedValue {
    owned(Value::from(value))
}

fn v_i16(value: i16) -> OwnedValue {
    owned(Value::from(value))
}

fn v_string(value: &str) -> OwnedValue {
    owned(Value::from(value.to_string()))
}

fn v_strings(values: Vec<String>) -> OwnedValue {
    owned(Value::from(values))
}

fn prop_bool(props: &Props, name: &str) -> bool {
    matches!(
        props.get(name).map(|value| &**value),
        Some(Value::Bool(true))
    )
}

fn prop_u32(props: &Props, name: &str) -> u32 {
    match props.get(name).map(|value| &**value) {
        Some(Value::U32(value)) => *value,
        other => panic!("property {name} is not a u32: {other:?}"),
    }
}

fn format_value(value: &OwnedValue) -> String {
    format!("{:?}", **value)
}

// ----------------------------------------------------------- fake interfaces

/// The BlueZ method error shape. Variants are emitted as
/// `org.bluez.Error.<Variant>` so the worker's canonical mapping applies.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.bluez.Error")]
enum FakeError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    DoesNotExist(String),
    NotReady(String),
}

impl FakeError {
    fn named(name: &str, message: &str) -> Self {
        match name {
            "org.bluez.Error.DoesNotExist" => FakeError::DoesNotExist(message.to_string()),
            "org.bluez.Error.NotReady" => FakeError::NotReady(message.to_string()),
            _ => FakeError::Failed(message.to_string()),
        }
    }
}

struct FakeObjectManager {
    shared: Arc<Shared>,
}

#[zbus::interface(name = "org.freedesktop.DBus.ObjectManager")]
impl FakeObjectManager {
    fn get_managed_objects(&self) -> Result<ManagedObjects, FakeError> {
        let model = self.shared.model.lock().expect("fake model");
        if let Some((name, message)) = &model.objects_error {
            return Err(FakeError::named(name, message));
        }
        let mut objects = HashMap::new();
        for (path, interfaces) in &model.objects {
            let mut converted: HashMap<OwnedInterfaceName, HashMap<String, OwnedValue>> =
                HashMap::new();
            for (interface, properties) in interfaces {
                converted.insert(
                    OwnedInterfaceName::try_from(interface.as_str()).expect("interface name"),
                    properties
                        .iter()
                        .map(|(name, value)| (name.clone(), value.clone()))
                        .collect(),
                );
            }
            objects.insert(
                OwnedObjectPath::try_from(path.as_str()).expect("object path"),
                converted,
            );
        }
        Ok(objects)
    }
}

struct FakeAdapter {
    shared: Arc<Shared>,
}

#[zbus::interface(name = "org.bluez.Adapter1")]
impl FakeAdapter {
    #[zbus(property)]
    fn powered(&self) -> bool {
        prop_bool(
            &self
                .shared
                .object(ADAPTER_PATH, ADAPTER_INTERFACE)
                .unwrap_or_default(),
            "Powered",
        )
    }

    #[zbus(property)]
    fn set_powered(&self, powered: bool) {
        self.shared.emit(Event::PropertySet {
            path: ADAPTER_PATH.to_string(),
            name: "Powered".to_string(),
            value: powered.to_string(),
        });
        self.shared
            .update(ADAPTER_PATH, ADAPTER_INTERFACE, |props| {
                props.insert("Powered".to_string(), v_bool(powered));
            });
    }

    #[zbus(property)]
    fn pairable(&self) -> bool {
        prop_bool(
            &self
                .shared
                .object(ADAPTER_PATH, ADAPTER_INTERFACE)
                .unwrap_or_default(),
            "Pairable",
        )
    }

    #[zbus(property)]
    fn set_pairable(&self, pairable: bool) {
        self.shared.emit(Event::PropertySet {
            path: ADAPTER_PATH.to_string(),
            name: "Pairable".to_string(),
            value: pairable.to_string(),
        });
        self.shared
            .update(ADAPTER_PATH, ADAPTER_INTERFACE, |props| {
                props.insert("Pairable".to_string(), v_bool(pairable));
            });
    }

    #[zbus(property)]
    fn pairable_timeout(&self) -> u32 {
        prop_u32(
            &self
                .shared
                .object(ADAPTER_PATH, ADAPTER_INTERFACE)
                .unwrap_or_default(),
            "PairableTimeout",
        )
    }

    /// A `u32`, exactly like BlueZ's introspection data.
    #[zbus(property)]
    fn set_pairable_timeout(&self, timeout: u32) {
        self.shared.emit(Event::PropertySet {
            path: ADAPTER_PATH.to_string(),
            name: "PairableTimeout".to_string(),
            value: timeout.to_string(),
        });
        self.shared
            .update(ADAPTER_PATH, ADAPTER_INTERFACE, |props| {
                props.insert("PairableTimeout".to_string(), v_u32(timeout));
            });
    }

    #[zbus(property)]
    fn discovering(&self) -> bool {
        prop_bool(
            &self
                .shared
                .object(ADAPTER_PATH, ADAPTER_INTERFACE)
                .unwrap_or_default(),
            "Discovering",
        )
    }

    #[zbus(property)]
    fn address(&self) -> String {
        match self
            .shared
            .object(ADAPTER_PATH, ADAPTER_INTERFACE)
            .unwrap_or_default()
            .get("Address")
        {
            Some(value) => match &**value {
                Value::Str(text) => text.to_string(),
                _ => String::new(),
            },
            None => String::new(),
        }
    }

    #[zbus(property)]
    fn alias(&self) -> String {
        match self
            .shared
            .object(ADAPTER_PATH, ADAPTER_INTERFACE)
            .unwrap_or_default()
            .get("Alias")
        {
            Some(value) => match &**value {
                Value::Str(text) => text.to_string(),
                _ => String::new(),
            },
            None => String::new(),
        }
    }

    async fn set_discovery_filter(
        &self,
        filter: BTreeMap<String, OwnedValue>,
    ) -> Result<(), FakeError> {
        let detail = filter
            .iter()
            .map(|(name, value)| format!("{name}={}", format_value(value)))
            .collect::<Vec<_>>()
            .join(",");
        self.shared.emit(Event::Method {
            path: ADAPTER_PATH.to_string(),
            member: "SetDiscoveryFilter".to_string(),
            detail,
        });
        Ok(())
    }

    async fn start_discovery(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: ADAPTER_PATH.to_string(),
            member: "StartDiscovery".to_string(),
            detail: String::new(),
        });
        self.set_discovering(&emitter, true).await
    }

    async fn stop_discovery(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: ADAPTER_PATH.to_string(),
            member: "StopDiscovery".to_string(),
            detail: String::new(),
        });
        self.set_discovering(&emitter, false).await
    }

    async fn remove_device(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        device: ObjectPath<'_>,
    ) -> Result<(), FakeError> {
        let path = device.as_str().to_string();
        self.shared.emit(Event::RemoveDeviceStarted {
            device: path.clone(),
        });
        let hold = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .hold_remove_device
            .as_deref()
            == Some(path.as_str());
        if hold {
            let notified = self.shared.remove_device_release.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            notified.await;
        }
        if let Some((name, message)) = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .remove_error
            .clone()
        {
            return Err(FakeError::named(&name, &message));
        }
        let removed = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .objects
            .remove(&path);
        self.shared.emit(Event::Method {
            path: ADAPTER_PATH.to_string(),
            member: "RemoveDevice".to_string(),
            detail: path.clone(),
        });
        let Some(interfaces) = removed else {
            return Err(FakeError::DoesNotExist(format!(
                "{path} is not a known device"
            )));
        };
        let names: Vec<String> = interfaces.keys().cloned().collect();
        emitter
            .connection()
            .emit_signal(
                None::<()>,
                "/",
                OBJECT_MANAGER_INTERFACE,
                "InterfacesRemoved",
                &(device, names),
            )
            .await
            .map_err(FakeError::ZBus)?;
        Ok(())
    }
}

impl FakeAdapter {
    async fn set_discovering(
        &self,
        emitter: &SignalEmitter<'_>,
        discovering: bool,
    ) -> Result<(), FakeError> {
        self.shared
            .update(ADAPTER_PATH, ADAPTER_INTERFACE, |props| {
                props.insert("Discovering".to_string(), v_bool(discovering));
            });
        let changed = props([("Discovering", v_bool(discovering))]);
        emitter
            .connection()
            .emit_signal(
                None::<()>,
                ADAPTER_PATH,
                PROPERTIES_INTERFACE,
                "PropertiesChanged",
                &(ADAPTER_INTERFACE, changed, Vec::<String>::new()),
            )
            .await
            .map_err(FakeError::ZBus)?;
        Ok(())
    }
}

struct FakeDevice {
    shared: Arc<Shared>,
    path: String,
}

#[zbus::interface(name = "org.bluez.Device1")]
impl FakeDevice {
    #[zbus(property)]
    fn trusted(&self) -> bool {
        prop_bool(&self.device(), "Trusted")
    }

    #[zbus(property)]
    fn set_trusted(&self, trusted: bool) {
        self.shared.emit(Event::PropertySet {
            path: self.path.clone(),
            name: "Trusted".to_string(),
            value: trusted.to_string(),
        });
        self.update("Trusted", v_bool(trusted));
    }

    #[zbus(property)]
    fn paired(&self) -> bool {
        prop_bool(&self.device(), "Paired")
    }

    #[zbus(property)]
    fn connected(&self) -> bool {
        prop_bool(&self.device(), "Connected")
    }

    #[zbus(property)]
    fn address(&self) -> String {
        match self.device().get("Address") {
            Some(value) => match &**value {
                Value::Str(text) => text.to_string(),
                _ => String::new(),
            },
            None => String::new(),
        }
    }

    #[zbus(property)]
    fn alias(&self) -> String {
        match self.device().get("Alias") {
            Some(value) => match &**value {
                Value::Str(text) => text.to_string(),
                _ => String::new(),
            },
            None => String::new(),
        }
    }

    #[zbus(property)]
    fn icon(&self) -> String {
        match self.device().get("Icon") {
            Some(value) => match &**value {
                Value::Str(text) => text.to_string(),
                _ => String::new(),
            },
            None => String::new(),
        }
    }

    async fn pair(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: self.path.clone(),
            member: "Pair".to_string(),
            detail: String::new(),
        });
        let (fail, gate) = {
            let model = self.shared.model.lock().expect("fake model");
            (model.pair_fail.clone(), model.pair_gate.clone())
        };
        if let Some((name, message)) = fail {
            return Err(FakeError::named(&name, &message));
        }
        if let Some(gate) = gate {
            self.shared.emit(Event::PairEntered {
                device: self.path.clone(),
            });
            gate.notified().await;
        }
        let agent = self.shared.model.lock().expect("fake model").agent.clone();
        let Some((owner, agent_path)) = agent else {
            return Err(FakeError::Failed(
                "no pairing agent is registered".to_string(),
            ));
        };
        self.shared.emit(Event::AgentCall {
            member: "RequestConfirmation".to_string(),
            device: self.path.clone(),
        });
        let device = ObjectPath::try_from(self.path.as_str())
            .map_err(|error| FakeError::Failed(error.to_string()))?;
        let proxy = zbus::Proxy::new(
            emitter.connection(),
            owner.as_str(),
            agent_path.as_str(),
            AGENT_INTERFACE,
        )
        .await
        .map_err(FakeError::ZBus)?;
        proxy
            .call_method("RequestConfirmation", &(device, 123_456u32))
            .await
            .map_err(FakeError::ZBus)?;
        self.update("Paired", v_bool(true));
        let changed = props([("Paired", v_bool(true))]);
        emitter
            .connection()
            .emit_signal(
                None::<()>,
                self.path.as_str(),
                PROPERTIES_INTERFACE,
                "PropertiesChanged",
                &(DEVICE_INTERFACE, changed, Vec::<String>::new()),
            )
            .await
            .map_err(FakeError::ZBus)?;
        self.shared.emit(Event::PairCompleted {
            device: self.path.clone(),
        });
        Ok(())
    }

    async fn connect(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: self.path.clone(),
            member: "Connect".to_string(),
            detail: String::new(),
        });
        self.set_flag(&emitter, "Connected", true).await
    }

    async fn disconnect(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: self.path.clone(),
            member: "Disconnect".to_string(),
            detail: String::new(),
        });
        self.set_flag(&emitter, "Connected", false).await
    }
}

impl FakeDevice {
    fn device(&self) -> Props {
        self.shared
            .object(&self.path, DEVICE_INTERFACE)
            .unwrap_or_default()
    }

    fn update(&self, name: &str, value: OwnedValue) {
        self.shared.update(&self.path, DEVICE_INTERFACE, |props| {
            props.insert(name.to_string(), value);
        });
    }

    async fn set_flag(
        &self,
        emitter: &SignalEmitter<'_>,
        name: &str,
        value: bool,
    ) -> Result<(), FakeError> {
        self.update(name, v_bool(value));
        let changed = props([(name, v_bool(value))]);
        emitter
            .connection()
            .emit_signal(
                None::<()>,
                self.path.as_str(),
                PROPERTIES_INTERFACE,
                "PropertiesChanged",
                &(DEVICE_INTERFACE, changed, Vec::<String>::new()),
            )
            .await
            .map_err(FakeError::ZBus)?;
        Ok(())
    }
}

struct FakeBattery {
    shared: Arc<Shared>,
    path: String,
}

#[zbus::interface(name = "org.bluez.Battery1")]
impl FakeBattery {
    #[zbus(property)]
    fn percentage(&self) -> u8 {
        match self
            .shared
            .object(&self.path, BATTERY_INTERFACE)
            .unwrap_or_default()
            .get("Percentage")
            .map(|value| &**value)
        {
            Some(Value::U8(value)) => *value,
            _ => 0,
        }
    }
}

struct FakeAgentManager {
    shared: Arc<Shared>,
}

#[zbus::interface(name = "org.bluez.AgentManager1")]
impl FakeAgentManager {
    async fn register_agent(
        &self,
        #[zbus(header)] header: Header<'_>,
        agent: ObjectPath<'_>,
        capability: String,
    ) -> Result<(), FakeError> {
        let owner = header
            .sender()
            .map(|name| name.to_string())
            .unwrap_or_default();
        let path = agent.as_str().to_string();
        self.shared.model.lock().expect("fake model").agent = Some((owner.clone(), path.clone()));
        self.shared.emit(Event::Method {
            path: "/org/bluez".to_string(),
            member: "RegisterAgent".to_string(),
            detail: format!("{path} {capability}"),
        });
        self.shared.emit(Event::AgentRegistered { owner, path });
        Ok(())
    }

    async fn request_default_agent(&self, agent: ObjectPath<'_>) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: "/org/bluez".to_string(),
            member: "RequestDefaultAgent".to_string(),
            detail: agent.as_str().to_string(),
        });
        Ok(())
    }

    async fn unregister_agent(&self, agent: ObjectPath<'_>) -> Result<(), FakeError> {
        self.shared.model.lock().expect("fake model").agent = None;
        self.shared.emit(Event::Method {
            path: "/org/bluez".to_string(),
            member: "UnregisterAgent".to_string(),
            detail: agent.as_str().to_string(),
        });
        Ok(())
    }
}

// --------------------------------------------------------- fake BlueZ control

struct FakeBluez {
    connection: zbus::blocking::Connection,
    shared: Arc<Shared>,
    events: mpsc::Receiver<Event>,
}

impl FakeBluez {
    fn start(address: &str) -> Self {
        let (events, receiver) = mpsc::channel();
        let shared = Arc::new(Shared {
            model: Mutex::new(Model::new()),
            events: Mutex::new(events),
            remove_device_release: tokio::sync::Notify::new(),
        });
        let builder = zbus::blocking::connection::Builder::address(address)
            .expect("private bus address")
            .serve_at(
                "/",
                FakeObjectManager {
                    shared: Arc::clone(&shared),
                },
            )
            .expect("object manager")
            .serve_at(
                "/org/bluez",
                FakeAgentManager {
                    shared: Arc::clone(&shared),
                },
            )
            .expect("agent manager")
            .serve_at(
                ADAPTER_PATH,
                FakeAdapter {
                    shared: Arc::clone(&shared),
                },
            )
            .expect("adapter")
            .serve_at(
                DEVICE_AA,
                FakeDevice {
                    shared: Arc::clone(&shared),
                    path: DEVICE_AA.to_string(),
                },
            )
            .expect("device AA")
            .serve_at(
                DEVICE_BB,
                FakeDevice {
                    shared: Arc::clone(&shared),
                    path: DEVICE_BB.to_string(),
                },
            )
            .expect("device BB")
            .serve_at(
                DEVICE_BB,
                FakeBattery {
                    shared: Arc::clone(&shared),
                    path: DEVICE_BB.to_string(),
                },
            )
            .expect("battery BB")
            .name("org.bluez")
            .expect("org.bluez name");
        let connection = builder.build().expect("serve the fake org.bluez");
        Self {
            connection,
            shared,
            events: receiver,
        }
    }

    fn add_device(&self, path: &str, address: &str, alias: &str, icon: &str) {
        let properties = device_props(address, alias, icon);
        self.shared
            .model
            .lock()
            .expect("fake model")
            .objects
            .insert(
                path.to_string(),
                BTreeMap::from([(DEVICE_INTERFACE.to_string(), properties.clone())]),
            );
        self.connection
            .object_server()
            .at(
                path,
                FakeDevice {
                    shared: Arc::clone(&self.shared),
                    path: path.to_string(),
                },
            )
            .expect("serve the new device");
        let mut added = HashMap::new();
        added.insert(DEVICE_INTERFACE.to_string(), properties);
        self.connection
            .emit_signal(
                None::<()>,
                "/",
                OBJECT_MANAGER_INTERFACE,
                "InterfacesAdded",
                &(ObjectPath::try_from(path).expect("device path"), added),
            )
            .expect("interfaces added");
    }

    fn properties_changed(&self, path: &str, interface: &str, changed: Props) {
        for (name, value) in &changed {
            self.shared.update(path, interface, |props| {
                props.insert(name.clone(), value.clone());
            });
        }
        self.connection
            .emit_signal(
                None::<()>,
                path,
                PROPERTIES_INTERFACE,
                "PropertiesChanged",
                &(interface, changed, Vec::<String>::new()),
            )
            .expect("properties changed");
    }

    fn remove_object(&self, path: &str) {
        let removed = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .objects
            .remove(path);
        if let Some(interfaces) = removed {
            let names: Vec<String> = interfaces.keys().cloned().collect();
            self.connection
                .emit_signal(
                    None::<()>,
                    "/",
                    OBJECT_MANAGER_INTERFACE,
                    "InterfacesRemoved",
                    &(ObjectPath::try_from(path).expect("path"), names),
                )
                .expect("interfaces removed");
        }
    }

    fn set_objects_error(&self, error: Option<(String, String)>) {
        self.shared.model.lock().expect("fake model").objects_error = error;
    }

    fn set_pair_fail(&self, error: Option<(String, String)>) {
        self.shared.model.lock().expect("fake model").pair_fail = error;
    }

    fn set_pair_gate(&self, gate: Option<Arc<tokio::sync::Notify>>) {
        self.shared.model.lock().expect("fake model").pair_gate = gate;
    }

    fn set_hold_remove_device(&self, device: Option<&str>) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .hold_remove_device = device.map(|device| device.to_string());
    }

    fn release_remove_device(&self) {
        self.shared.remove_device_release.notify_waiters();
    }

    fn release_name(&self) {
        self.connection
            .release_name("org.bluez")
            .expect("release org.bluez");
    }

    fn request_name(&self) {
        self.connection
            .request_name("org.bluez")
            .expect("request org.bluez");
    }

    fn has_device(&self, path: &str) -> bool {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .objects
            .get(path)
            .map(|interfaces| interfaces.contains_key(DEVICE_INTERFACE))
            .unwrap_or(false)
    }

    fn has_object(&self, path: &str) -> bool {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .objects
            .contains_key(path)
    }

    fn pairable(&self) -> bool {
        prop_bool(
            &self
                .shared
                .object(ADAPTER_PATH, ADAPTER_INTERFACE)
                .unwrap_or_default(),
            "Pairable",
        )
    }

    fn agent(&self) -> Option<(String, String)> {
        self.shared.model.lock().expect("fake model").agent.clone()
    }
}

// ---------------------------------------------------------------- the session

struct SnapshotSinkImpl {
    latest: Arc<RwLock<serde_json::Value>>,
    wake: UnixStream,
    snapshots: mpsc::Sender<BluetoothSnapshot>,
}

impl SnapshotSink for SnapshotSinkImpl {
    fn publish(&self, snapshot: BluetoothSnapshot) {
        if let Ok(mut latest) = self.latest.write() {
            *latest = serde_json::to_value(&snapshot).unwrap_or(serde_json::Value::Null);
        }
        let _ = (&self.wake).write_all(&[1u8]);
        let _ = self.snapshots.send(snapshot);
    }
}

static SESSIONS: AtomicUsize = AtomicUsize::new(0);

fn scratch_root(label: &str) -> PathBuf {
    // A Unix socket path is limited to ~104 bytes; keep the fixture root short.
    let short: String = label.chars().filter(|c| *c != '-').take(8).collect();
    let counter = SESSIONS.fetch_add(1, Ordering::SeqCst);
    let root =
        PathBuf::from("/tmp").join(format!("npdbus-{}-{short}-{counter}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

struct Session {
    // Fields drop in declaration order. The handle must go before the worker
    // (the worker joins only once every sender is gone), and the fake and the
    // bus must outlive both.
    latest: Arc<RwLock<serde_json::Value>>,
    wake_rx: UnixStream,
    snapshot_rx: mpsc::Receiver<BluetoothSnapshot>,
    server: RpcServer,
    db: PathBuf,
    live: LiveAuthority,
    history: rpc::RequestHistory,
    root: PathBuf,
    last_snapshot: Option<BluetoothSnapshot>,
    events: Vec<Event>,
    served: usize,
    next_id: u64,
    handle: Arc<BluetoothHandle>,
    /// Held for its `Drop` (it joins the worker thread); never read directly.
    _worker: BluetoothWorker,
    fake: FakeBluez,
    bus: PrivateBus,
}

impl Session {
    fn start(label: &str) -> Self {
        let root = scratch_root(label);
        let session = root.join("session");
        let profiles = root.join("profiles");
        let backups = root.join("backups");
        for path in [&session, &profiles, &backups] {
            std::fs::create_dir_all(path).expect("session directory");
        }
        let db = Device::path_for(&session);
        let admin =
            NewUser::imported_admin("11111111-1111-4111-8111-111111111111", "Alpha", "dog", NOW);
        Device::create(&db, &[], &[admin], NOW).expect("device database");

        let bus = PrivateBus::start();
        let fake = FakeBluez::start(&bus.address);

        let (wake_tx, wake_rx) = UnixStream::pair().expect("wakeup pair");
        wake_rx.set_nonblocking(true).expect("wakeup read");
        wake_tx.set_nonblocking(true).expect("wakeup write");
        let latest = Arc::new(RwLock::new(rpc::unavailable_bluetooth_snapshot()));
        let (snapshot_tx, snapshot_rx) = mpsc::channel();
        let sink = SnapshotSinkImpl {
            latest: Arc::clone(&latest),
            wake: wake_tx,
            snapshots: snapshot_tx,
        };
        let worker = BluetoothWorker::spawn_at(sink, Some(bus.address.clone()));
        let handle = worker.handle().expect("the worker handle");
        let server = RpcServer::bind(
            &session,
            (nitropied::sys::geteuid(), nitropied::sys::getegid()),
        )
        .expect("bind nitropied.sock");
        let mut session = Self {
            latest,
            wake_rx,
            snapshot_rx,
            server,
            db,
            live: LiveAuthority {
                pid: Some(std::process::id() as i32),
                source: Some(nitropied::protocol::CHOOSER_SOURCE.to_string()),
                nonce: Some(NONCE.to_string()),
            },
            history: rpc::RequestHistory::new(),
            root,
            last_snapshot: None,
            events: Vec::new(),
            served: 0,
            next_id: 0,
            handle,
            _worker: worker,
            fake,
            bus,
        };
        session.wait_snapshot("the adapter enumeration", |snapshot| {
            snapshot.available && snapshot.adapter_path == ADAPTER_PATH
        });
        session
    }

    fn address(&self) -> &str {
        &self.bus.address
    }

    fn control(&self) -> &BluetoothHandle {
        self.handle.as_ref()
    }

    fn queue(&self, command: BluetoothCommand) -> Result<(), String> {
        self.control().try_command(command)
    }

    fn drain(&mut self) {
        while let Ok(event) = self.fake.events.try_recv() {
            self.events.push(event);
        }
        while let Ok(snapshot) = self.snapshot_rx.try_recv() {
            self.last_snapshot = Some(snapshot);
        }
    }

    /// One supervision-loop iteration: drain the worker's wakeup, service the
    /// RPC surface and broadcast the newest snapshot.
    fn pump_once(&mut self) {
        self.drain();
        let Self {
            server,
            handle,
            db,
            live,
            history,
            latest,
            wake_rx,
            snapshot_rx,
            fake,
            events,
            last_snapshot,
            served,
            ..
        } = self;
        while let Ok(event) = fake.events.try_recv() {
            events.push(event);
        }
        while let Ok(snapshot) = snapshot_rx.try_recv() {
            *last_snapshot = Some(snapshot);
        }
        let mut fds = Vec::new();
        let slots = server.append_poll(&mut fds);
        let wake_index = fds.len();
        fds.push(libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(wake_rx),
            events: libc::POLLIN,
            revents: 0,
        });
        let mut wait = fds.clone();
        let _ = nitropied::sys::poll(&mut wait, 20);
        let mut handler = |cred: &PeerCred, request: &RpcRequest| {
            *served += 1;
            handle_request(cred, request, handle, db, live, history, latest)
        };
        server.service(&wait, &slots, Instant::now(), &mut handler);
        if wait[wake_index].revents & libc::POLLIN != 0 {
            let mut buffer = [0u8; 64];
            while let Ok(count) = wake_rx.read(&mut buffer) {
                if count == 0 {
                    break;
                }
            }
            let snapshot = latest
                .read()
                .map(|value| value.clone())
                .unwrap_or(serde_json::Value::Null);
            server.broadcast(Topic::Bluetooth, &snapshot, Instant::now());
        }
        while let Ok(event) = fake.events.try_recv() {
            events.push(event);
        }
        while let Ok(snapshot) = snapshot_rx.try_recv() {
            *last_snapshot = Some(snapshot);
        }
    }

    fn wait_until(&mut self, what: &str, mut ready: impl FnMut(&Self) -> bool) {
        let deadline = Instant::now() + WAIT;
        loop {
            self.pump_once();
            if ready(self) {
                return;
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {what}; events: {:?}; last snapshot: {:?}",
                    self.events, self.last_snapshot
                );
            }
        }
    }

    fn wait_snapshot(
        &mut self,
        what: &str,
        mut ready: impl FnMut(&BluetoothSnapshot) -> bool,
    ) -> BluetoothSnapshot {
        let deadline = Instant::now() + WAIT;
        loop {
            self.drain();
            if let Some(snapshot) = &self.last_snapshot {
                if ready(snapshot) {
                    return snapshot.clone();
                }
            }
            let now = Instant::now();
            if now >= deadline {
                panic!(
                    "timed out waiting for {what}; last snapshot: {:?}",
                    self.last_snapshot
                );
            }
            match self.snapshot_rx.recv_timeout(deadline - now) {
                Ok(snapshot) => self.last_snapshot = Some(snapshot),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("the Bluetooth worker stopped before {what}")
                }
            }
        }
    }

    fn wait_event(&mut self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
        let deadline = Instant::now() + WAIT;
        loop {
            self.pump_once();
            if let Some(event) = self.events.iter().find(|event| pred(event)) {
                return event.clone();
            }
            if Instant::now() >= deadline {
                panic!("timed out waiting for {what}; events: {:?}", self.events);
            }
        }
    }

    fn event_count(&self, pred: impl Fn(&Event) -> bool) -> usize {
        self.events.iter().filter(|event| pred(event)).count()
    }

    fn next_request(&mut self, action: &str, payload: RpcPayload) -> RpcRequest {
        self.next_id += 1;
        RpcRequest::new(
            format!("{:032x}", self.next_id),
            action,
            Some(nitropied::protocol::CHOOSER_SOURCE.to_string()),
            Some(NONCE.to_string()),
            payload,
        )
    }

    fn rpc(&mut self, action: &str, payload: RpcPayload) -> RpcResponse {
        let request = self.next_request(action, payload);
        let path = self.server.path().to_path_buf();
        let outbound = request.clone();
        let client = std::thread::spawn(move || {
            rpc::call(&path, &outbound, Duration::from_secs(10)).expect("rpc call")
        });
        let before = self.served;
        self.wait_until("the RPC reply", |session| session.served > before);
        let response = client.join().expect("the client thread");
        assert_eq!(response.request_id, request.request_id);
        response
    }

    fn subscribe(&mut self, topics: &[&str]) -> Subscription {
        let mut stream = UnixStream::connect(self.server.path()).expect("connect the RPC socket");
        stream
            .set_read_timeout(Some(WAIT))
            .expect("subscriber read timeout");
        let request = self.next_request(
            "subscribe",
            RpcPayload {
                topics: Some(topics.iter().map(|topic| topic.to_string()).collect()),
                ..RpcPayload::default()
            },
        );
        stream
            .write_all(&rpc::encode_frame(
                &serde_json::to_vec(&request).expect("encode subscribe"),
            ))
            .expect("write the subscribe request");
        let reader_stream = stream.try_clone().expect("clone the subscriber");
        let request_id = request.request_id.clone();
        let (reply_tx, reply_rx) = mpsc::channel();
        let (event_tx, events) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut stream = reader_stream;
            match read_frame(&mut stream) {
                Ok(value) => {
                    let response: RpcResponse =
                        serde_json::from_value(value).expect("subscribe response");
                    let _ = reply_tx.send(response);
                    while let Ok(value) = read_frame(&mut stream) {
                        if event_tx.send(value).is_err() {
                            break;
                        }
                    }
                }
                Err(error) => {
                    let _ = reply_tx.send(RpcResponse::fatal(
                        &request_id,
                        format!("the subscribe reply did not arrive: {error}"),
                    ));
                }
            }
        });
        let before = self.served;
        self.wait_until("the subscribe reply", |session| session.served > before);
        let response = reply_rx
            .recv_timeout(WAIT)
            .expect("the subscribe response frame");
        assert_eq!(response.status, Status::Ok, "{:?}", response.error);
        Subscription {
            control: stream,
            response,
            events,
            reader: Some(reader),
        }
    }

    fn next_event(
        &mut self,
        subscription: &Subscription,
        what: &str,
        pred: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let deadline = Instant::now() + WAIT;
        loop {
            while let Ok(event) = subscription.events.try_recv() {
                if pred(&event) {
                    return event;
                }
            }
            self.pump_once();
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {what}; last snapshot: {:?}",
                    self.last_snapshot
                );
            }
        }
    }

    /// One direct call into the worker's real `org.bluez.Agent1`.
    fn agent_proxy(&self) -> (zbus::blocking::Connection, String, String) {
        let registered = self
            .events
            .iter()
            .rev()
            .find_map(|event| match event {
                Event::AgentRegistered { owner, path } => Some((owner.clone(), path.clone())),
                _ => None,
            })
            .expect("the fake has not seen RegisterAgent yet");
        let connection = zbus::blocking::connection::Builder::address(self.address())
            .expect("agent client address")
            .build()
            .expect("agent client connection");
        (connection, registered.0, registered.1)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Bounded polite shutdown first: the server unlinks its socket, the
        // worker's senders are released by the field drop order, then the
        // fixture directory goes away.
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn handle_request(
    cred: &PeerCred,
    request: &RpcRequest,
    handle: &Arc<BluetoothHandle>,
    device_db: &Path,
    live: &LiveAuthority,
    history: &mut rpc::RequestHistory,
    latest: &Arc<RwLock<serde_json::Value>>,
) -> Handled {
    let trust = rpc::SessionTrust::legacy(nitropied::sys::geteuid());
    if request
        .op()
        .map(|op| op == rpc::Op::Subscribe)
        .unwrap_or(false)
    {
        return match rpc::authorize_subscribe(cred, &trust, live, request, device_db) {
            Ok(topics) => {
                let snapshots: serde_json::Map<String, serde_json::Value> = topics
                    .iter()
                    .map(|topic| {
                        (
                            topic.name().to_string(),
                            latest
                                .read()
                                .map(|value| value.clone())
                                .unwrap_or(serde_json::Value::Null),
                        )
                    })
                    .collect();
                let names: Vec<&str> = topics.iter().map(|topic| topic.name()).collect();
                Handled::Subscribed {
                    response: RpcResponse::ok(
                        &request.request_id,
                        serde_json::json!({"subscribed": names, "snapshots": snapshots}),
                    ),
                    topics,
                }
            }
            Err(error) => Handled::Reply(RpcResponse::refused(&request.request_id, error.0)),
        };
    }
    // The socket tests stand in for an operator (root) peer; the kernel
    // credential path is covered by the rpc tests.
    let effective = PeerCred { uid: 0, ..*cred };
    let context = LiveContext {
        device_db,
        session_root: device_db.parent().unwrap_or(Path::new("/")),
        runtime_root: device_db.parent().unwrap_or(Path::new("/")),
        profiles_root: Path::new("/tmp"),
        backup_root: Path::new("/tmp"),
        seed_defaults: &[],
        settings_policy: &[],
        runner: &SystemRunner::new(),
        now: NOW,
        bluetooth: handle.as_ref(),
        wifi: &nitropied::wifi::NoWifi,
    };
    match rpc::dispatch(&effective, request, &trust, live, history, &context) {
        Ok(Dispatched::Reply { response, .. }) | Ok(Dispatched::Applied { response, .. }) => {
            Handled::Reply(response)
        }
        Err(error) => Handled::Reply(RpcResponse::fatal(&request.request_id, error.0)),
    }
}

struct Subscription {
    control: UnixStream,
    response: RpcResponse,
    events: mpsc::Receiver<serde_json::Value>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let _ = self.control.shutdown(std::net::Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn read_frame(stream: &mut UnixStream) -> std::io::Result<serde_json::Value> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let length = rpc::frame_length(header);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

fn bluetooth_payload() -> RpcPayload {
    RpcPayload::default()
}

// ------------------------------------------------------------------ the tests

#[test]
fn managed_objects_and_signals_stream_as_rpc_events() {
    let mut session = Session::start("stream");
    let subscription = session.subscribe(&["bluetooth"]);

    // The subscribe reply itself carries the current snapshot.
    let result = subscription
        .response
        .result
        .clone()
        .expect("subscribe result");
    assert_eq!(result["subscribed"], serde_json::json!(["bluetooth"]));
    let initial = &result["snapshots"]["bluetooth"];
    assert_eq!(initial["adapterPath"], serde_json::json!(ADAPTER_PATH));
    let devices = initial["devices"].as_array().expect("devices");
    assert_eq!(devices.len(), 2);
    let speaker = devices
        .iter()
        .find(|device| device["path"] == serde_json::json!(DEVICE_BB))
        .expect("the speaker");
    assert_eq!(
        speaker["battery"],
        serde_json::json!(55),
        "a Battery1 byte percentage must reach the snapshot"
    );

    // A device appears: InterfacesAdded reaches the worker and the stream.
    session.fake.add_device(
        "/org/bluez/hci0/dev_CC",
        "AA:BB:CC:DD:EE:03",
        "Keys",
        "input-keyboard",
    );
    let added = session.next_event(&subscription, "the InterfacesAdded frame", |event| {
        event["snapshot"]["devices"]
            .as_array()
            .map(|devices| {
                devices
                    .iter()
                    .any(|device| device["path"] == serde_json::json!("/org/bluez/hci0/dev_CC"))
            })
            .unwrap_or(false)
    });
    assert_eq!(
        added["snapshot"]["devices"]
            .as_array()
            .expect("devices")
            .iter()
            .find(|device| device["path"] == serde_json::json!("/org/bluez/hci0/dev_CC"))
            .expect("the added device")["name"],
        serde_json::json!("Keys")
    );

    // A property change on an existing device: PropertiesChanged.
    session.fake.properties_changed(
        DEVICE_AA,
        DEVICE_INTERFACE,
        props([("Connected", v_bool(true))]),
    );
    let changed = session.next_event(&subscription, "the PropertiesChanged frame", |event| {
        event["snapshot"]["devices"]
            .as_array()
            .map(|devices| {
                devices.iter().any(|device| {
                    device["path"] == serde_json::json!(DEVICE_AA)
                        && device["connected"] == serde_json::json!(true)
                })
            })
            .unwrap_or(false)
    });
    assert_eq!(changed["topic"], serde_json::json!("bluetooth"));

    // The device goes away: InterfacesRemoved.
    session.fake.remove_object("/org/bluez/hci0/dev_CC");
    let removed = session.next_event(&subscription, "the InterfacesRemoved frame", |event| {
        event["snapshot"]["devices"]
            .as_array()
            .map(|devices| {
                devices
                    .iter()
                    .all(|device| device["path"] != serde_json::json!("/org/bluez/hci0/dev_CC"))
            })
            .unwrap_or(false)
    });
    assert_eq!(removed["schema"], serde_json::json!("nitropie.rpc-event"));
}

#[test]
fn set_powered_writes_the_adapter_property() {
    let mut session = Session::start("power");
    let response = session.rpc(
        "bluetooth-set-powered",
        RpcPayload {
            powered: Some(true),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    assert_eq!(
        response.result.expect("result")["accepted"],
        serde_json::json!(true)
    );
    session.wait_snapshot("the powered adapter", |snapshot| snapshot.powered);
    session.wait_event("the Powered property set", |event| {
        matches!(
            event,
            Event::PropertySet { name, value, .. } if name == "Powered" && value == "true"
        )
    });

    let response = session.rpc(
        "bluetooth-set-powered",
        RpcPayload {
            powered: Some(false),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_snapshot("the unpowered adapter", |snapshot| !snapshot.powered);
}

#[test]
fn discovery_sets_the_filter_then_starts_and_stops_the_scan() {
    let mut session = Session::start("discovery");
    let response = session.rpc("bluetooth-start-discovery", bluetooth_payload());
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("SetDiscoveryFilter", |event| {
        matches!(
            event,
            Event::Method { member, detail, .. } if member == "SetDiscoveryFilter"
                && detail == "DuplicateData=Bool(false),Transport=Str(\"auto\")"
        )
    });
    session.wait_event(
        "StartDiscovery",
        |event| matches!(event, Event::Method { member, .. } if member == "StartDiscovery"),
    );
    session.wait_snapshot("the scanning adapter", |snapshot| snapshot.discovering);

    let response = session.rpc("bluetooth-stop-discovery", bluetooth_payload());
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event(
        "StopDiscovery",
        |event| matches!(event, Event::Method { member, .. } if member == "StopDiscovery"),
    );
    session.wait_snapshot("the idle adapter", |snapshot| !snapshot.discovering);
}

#[test]
fn pairing_trusts_the_device_and_exercises_the_agent() {
    let mut session = Session::start("pair");
    let response = session.rpc(
        "bluetooth-set-pairing-enabled",
        RpcPayload {
            enabled: Some(true),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    let registered = session.wait_event(
        "the agent registration",
        |event| matches!(event, Event::AgentRegistered { path, .. } if path == AGENT_PATH),
    );
    let owner = match registered {
        Event::AgentRegistered { owner, .. } => owner,
        _ => unreachable!(),
    };
    session.wait_event("the PairableTimeout set", |event| {
        matches!(
            event,
            Event::PropertySet { name, value, .. }
                if name == "PairableTimeout" && value == "180"
        )
    });
    session.wait_event("the pairable adapter", |event| {
        matches!(
            event,
            Event::PropertySet { name, value, .. } if name == "Pairable" && value == "true"
        )
    });
    assert!(
        session.fake.pairable(),
        "the fake adapter must be pairable before a device pairs"
    );

    // A request for a device that is not pairing is refused with the canonical
    // BlueZ error, and the two typed-input callbacks always refuse.
    let (client, agent_owner, agent_path) = session.agent_proxy();
    assert_eq!(agent_owner, owner);
    let proxy = zbus::blocking::Proxy::new(
        &client,
        agent_owner.as_str(),
        agent_path.as_str(),
        AGENT_INTERFACE,
    )
    .expect("the agent proxy");
    let idle_device = ObjectPath::try_from(DEVICE_BB).expect("device path");
    match proxy.call::<_, _, ()>("RequestConfirmation", &(idle_device, 123_456u32)) {
        Err(zbus::Error::MethodError(name, detail, _)) => {
            assert_eq!(name.as_str(), "org.bluez.Error.Rejected");
            assert!(
                detail.unwrap_or_default().contains("is not pairing"),
                "the rejection must name the reason"
            );
        }
        Ok(()) => panic!("the agent accepted {DEVICE_BB} although it is not pairing"),
        Err(other) => panic!("unexpected agent error: {other}"),
    }
    let idle_device = ObjectPath::try_from(DEVICE_BB).expect("device path");
    match proxy.call::<_, _, u32>("RequestPasskey", &(idle_device,)) {
        Err(zbus::Error::MethodError(name, _, _)) => {
            assert_eq!(name.as_str(), "org.bluez.Error.Rejected")
        }
        Ok(_) => panic!("the agent answered a passkey request"),
        Err(other) => panic!("unexpected agent error: {other}"),
    }
    let idle_device = ObjectPath::try_from(DEVICE_BB).expect("device path");
    match proxy.call::<_, _, ()>("RequestAuthorization", &(idle_device,)) {
        Err(zbus::Error::MethodError(name, _, _)) => {
            assert_eq!(name.as_str(), "org.bluez.Error.Rejected")
        }
        Ok(()) => panic!("the agent authorized a device"),
        Err(other) => panic!("unexpected agent error: {other}"),
    }

    // The real pair path: Trusted, then Pair, then the agent callback.
    let response = session.rpc(
        "bluetooth-pair",
        RpcPayload {
            device_path: Some(DEVICE_AA.to_string()),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the agent confirmation", |event| {
        matches!(
            event,
            Event::AgentCall { member, device } if member == "RequestConfirmation" && device == DEVICE_AA
        )
    });
    session.wait_snapshot("the paired device", |snapshot| {
        snapshot
            .devices
            .iter()
            .any(|device| device.path == DEVICE_AA && device.paired && device.trusted)
    });

    let trusted = session
        .events
        .iter()
        .position(|event| {
            matches!(
                event,
                Event::PropertySet { path, name, value }
                    if path == DEVICE_AA && name == "Trusted" && value == "true"
            )
        })
        .expect("Trusted was set");
    let paired = session
        .events
        .iter()
        .position(|event| matches!(event, Event::Method { path, member, .. } if path == DEVICE_AA && member == "Pair"))
        .expect("Pair was called");
    assert!(
        trusted < paired,
        "Trusted must be set before Pair: {:?}",
        session.events
    );
}

#[test]
fn a_failed_pair_reports_the_error_then_removes_the_device_quietly() {
    let mut session = Session::start("pairfail");
    let response = session.rpc(
        "bluetooth-set-pairing-enabled",
        RpcPayload {
            enabled: Some(true),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the agent registration", |event| {
        matches!(event, Event::AgentRegistered { .. })
    });
    session.fake.set_pair_fail(Some((
        "org.bluez.Error.Failed".to_string(),
        "br-connection-key-missing".to_string(),
    )));
    let response = session.rpc(
        "bluetooth-pair",
        RpcPayload {
            device_path: Some(DEVICE_BB.to_string()),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_snapshot("the failed pair", |snapshot| {
        snapshot.last_error == "br-connection-key-missing"
            && !snapshot
                .devices
                .iter()
                .any(|device| device.path == DEVICE_BB)
    });
    let removal = session.wait_event("the quiet RemoveDevice", |event| {
        matches!(
            event,
            Event::Method { path, member, detail }
                if path == ADAPTER_PATH && member == "RemoveDevice" && detail == DEVICE_BB
        )
    });
    assert_eq!(
        removal,
        Event::Method {
            path: ADAPTER_PATH.to_string(),
            member: "RemoveDevice".to_string(),
            detail: DEVICE_BB.to_string()
        }
    );
    let last = session
        .last_snapshot
        .clone()
        .expect("the failed pair published a snapshot");
    assert_eq!(
        last.last_error, "br-connection-key-missing",
        "the quiet removal must not replace the pair error"
    );
    assert!(
        last.devices
            .iter()
            .all(|device| device.pending == BluetoothOp::None),
        "the failed pair must clear the pending operation"
    );
}

#[test]
fn connect_stops_discovery_and_disconnect_clears_the_flag() {
    let mut session = Session::start("connect");
    let response = session.rpc("bluetooth-start-discovery", bluetooth_payload());
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_snapshot("the scanning adapter", |snapshot| snapshot.discovering);

    let response = session.rpc(
        "bluetooth-connect",
        RpcPayload {
            device_path: Some(DEVICE_AA.to_string()),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event(
        "StopDiscovery before Connect",
        |event| matches!(event, Event::Method { member, .. } if member == "StopDiscovery"),
    );
    session.wait_event("the Connect call", |event| {
        matches!(event, Event::Method { path, member, .. } if path == DEVICE_AA && member == "Connect")
    });
    session.wait_snapshot("the connected device", |snapshot| {
        snapshot
            .devices
            .iter()
            .any(|device| device.path == DEVICE_AA && device.connected)
    });
    let stop = session
        .events
        .iter()
        .position(
            |event| matches!(event, Event::Method { member, .. } if member == "StopDiscovery"),
        )
        .expect("StopDiscovery");
    let connect = session
        .events
        .iter()
        .position(|event| matches!(event, Event::Method { member, .. } if member == "Connect"))
        .expect("Connect");
    assert!(stop < connect, "Connect must follow StopDiscovery");

    let response = session.rpc(
        "bluetooth-disconnect",
        RpcPayload {
            device_path: Some(DEVICE_AA.to_string()),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the Disconnect call", |event| {
        matches!(event, Event::Method { path, member, .. } if path == DEVICE_AA && member == "Disconnect")
    });
    session.wait_snapshot("the disconnected device", |snapshot| {
        snapshot
            .devices
            .iter()
            .any(|device| device.path == DEVICE_AA && !device.connected)
    });
}

#[test]
fn forget_removes_the_device_object() {
    let mut session = Session::start("forget");
    let response = session.rpc(
        "bluetooth-forget",
        RpcPayload {
            device_path: Some(DEVICE_AA.to_string()),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the RemoveDevice call", |event| {
        matches!(
            event,
            Event::Method { path, member, detail }
                if path == ADAPTER_PATH && member == "RemoveDevice" && detail == DEVICE_AA
        )
    });
    session.wait_snapshot("the forgotten device", |snapshot| {
        !snapshot
            .devices
            .iter()
            .any(|device| device.path == DEVICE_AA)
    });
    assert!(
        !session.fake.has_device(DEVICE_AA),
        "the fake must have removed the device object"
    );
}

#[test]
fn a_bluetoothd_restart_re_enumerates_and_re_registers_the_agent() {
    let mut session = Session::start("owner");
    let response = session.rpc(
        "bluetooth-set-pairing-enabled",
        RpcPayload {
            enabled: Some(true),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the first agent registration", |event| {
        matches!(event, Event::AgentRegistered { .. })
    });
    assert_eq!(
        session.event_count(|event| matches!(event, Event::AgentRegistered { .. })),
        1
    );

    // bluetoothd leaves the bus: the worker clears the adapter and devices.
    session.fake.release_name();
    session.wait_snapshot("the cleared state", |snapshot| {
        !snapshot.available && snapshot.devices.is_empty()
    });

    // bluetoothd comes back: the worker re-enumerates and re-registers.
    session.fake.request_name();
    session.wait_snapshot("the recovered adapter", |snapshot| {
        snapshot.available && snapshot.adapter_path == ADAPTER_PATH
    });
    session.wait_until("the second agent registration", |session| {
        session.event_count(|event| matches!(event, Event::AgentRegistered { .. })) == 2
    });
    let snapshot = session
        .last_snapshot
        .clone()
        .expect("the recovered snapshot");
    assert!(
        snapshot
            .devices
            .iter()
            .any(|device| device.path == DEVICE_AA),
        "the re-enumeration must restore the devices: {snapshot:?}"
    );
}

#[test]
fn child_exit_stops_discovery_and_closes_pairing() {
    let mut session = Session::start("cleanup");
    let response = session.rpc(
        "bluetooth-set-pairing-enabled",
        RpcPayload {
            enabled: Some(true),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the agent registration", |event| {
        matches!(event, Event::AgentRegistered { .. })
    });
    let response = session.rpc("bluetooth-start-discovery", bluetooth_payload());
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_snapshot("the scanning adapter", |snapshot| snapshot.discovering);

    // The exact function the supervisor calls when the child exits.
    cleanup_child_hardware(session.control());

    session.wait_event(
        "the cleanup StopDiscovery",
        |event| matches!(event, Event::Method { member, .. } if member == "StopDiscovery"),
    );
    session.wait_event(
        "the cleanup UnregisterAgent",
        |event| matches!(event, Event::Method { member, .. } if member == "UnregisterAgent"),
    );
    session.wait_event("the cleanup Pairable=false", |event| {
        matches!(
            event,
            Event::PropertySet { name, value, .. } if name == "Pairable" && value == "false"
        )
    });
    session.wait_snapshot("the cleaned up adapter", |snapshot| !snapshot.discovering);
    assert!(
        !session.fake.pairable(),
        "child exit must leave the adapter unpairable"
    );
    assert!(
        session.fake.agent().is_none(),
        "child exit must unregister the pairing agent"
    );
}

fn wipe_serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(target_os = "linux")]
fn cleanup_threads(name: &str) -> usize {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            std::fs::read_to_string(entry.path().join("comm"))
                .map(|text| text.trim() == name)
                .unwrap_or(false)
        })
        .count()
}

#[test]
fn factory_reset_removes_devices_and_skips_non_device_children() {
    let _serial = wipe_serial();
    let mut session = Session::start("wipe");
    let result = clear_all_devices_at(Some(session.address()), Duration::from_secs(10));
    assert!(result.is_ok(), "the wipe failed: {result:?}");
    session.wait_until("both RemoveDevice calls", |session| {
        session.event_count(
            |event| matches!(event, Event::Method { member, .. } if member == "RemoveDevice"),
        ) == 2
    });
    let removed: Vec<String> = session
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Method { member, detail, .. } if member == "RemoveDevice" => {
                Some(detail.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        removed,
        vec![DEVICE_AA.to_string(), DEVICE_BB.to_string()],
        "the wipe removes the Device1 children in path order"
    );
    assert!(
        !session.fake.has_device(DEVICE_AA) && !session.fake.has_device(DEVICE_BB),
        "both devices must be gone"
    );
    assert!(
        session.fake.has_object(MEDIA_CHILD),
        "a non-Device1 child must never be removed"
    );
}

#[test]
fn factory_reset_treats_a_missing_service_as_an_empty_set() {
    let _serial = wipe_serial();
    let bus = PrivateBus::start();
    let result = clear_all_devices_at(Some(&bus.address), Duration::from_secs(10));
    assert_eq!(result, Ok(()), "a missing org.bluez is an empty device set");
}

#[test]
fn factory_reset_fails_closed_on_a_bluez_error() {
    let _serial = wipe_serial();
    let session = Session::start("wipefail");
    session.fake.set_objects_error(Some((
        "org.bluez.Error.Failed".to_string(),
        "adapter is blocked".to_string(),
    )));
    let result = clear_all_devices_at(Some(session.address()), Duration::from_secs(10));
    assert_eq!(
        result,
        Err("adapter is blocked".to_string()),
        "a non-ServiceUnknown BlueZ error must fail the wipe closed"
    );
    session.fake.set_objects_error(None);
    let result = clear_all_devices_at(Some(session.address()), Duration::from_secs(10));
    assert!(result.is_ok(), "the restored wipe failed: {result:?}");
}

#[test]
fn a_stalled_bluez_never_blocks_supervision_or_profile_rpcs() {
    let mut session = Session::start("stall");
    let response = session.rpc(
        "bluetooth-set-pairing-enabled",
        RpcPayload {
            enabled: Some(true),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event("the agent registration", |event| {
        matches!(event, Event::AgentRegistered { .. })
    });

    // The fake holds the Pair reply: the worker thread is stuck inside the
    // command it is executing.
    let gate = Arc::new(tokio::sync::Notify::new());
    session.fake.set_pair_gate(Some(Arc::clone(&gate)));
    let response = session.rpc(
        "bluetooth-pair",
        RpcPayload {
            device_path: Some(DEVICE_AA.to_string()),
            ..bluetooth_payload()
        },
    );
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    session.wait_event(
        "the held Pair",
        |event| matches!(event, Event::PairEntered { device } if device == DEVICE_AA),
    );

    // The command channel is bounded; a full queue is refused immediately and
    // never blocks the supervision loop.
    for _ in 0..MAX_COMMANDS {
        session
            .queue(BluetoothCommand::StopDiscovery)
            .expect("a free command slot");
    }
    let full = session.queue(BluetoothCommand::StopDiscovery);
    assert_eq!(
        full,
        Err("the Bluetooth worker queue is full".to_string()),
        "a full queue must be refused instead of blocking"
    );

    // The child-exit cleanup is the same non-blocking path: it reads the
    // published snapshot and only enqueues, so a held bus cannot delay it.
    let started = Instant::now();
    cleanup_child_hardware(session.control());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "child-exit cleanup must not wait for the stalled bus"
    );

    // The RPC surface and the poll loop keep working while the worker is held.
    let started = Instant::now();
    let response = session.rpc("profile-list", bluetooth_payload());
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a profile RPC must not wait for the stalled bus"
    );
    assert!(
        session
            .events
            .iter()
            .all(|event| !matches!(event, Event::PairCompleted { .. })),
        "the fake must still be holding the pair"
    );

    gate.notify_one();
    session.wait_event(
        "the released Pair",
        |event| matches!(event, Event::PairCompleted { device } if device == DEVICE_AA),
    );
    session.wait_snapshot("the recovered worker", |snapshot| {
        snapshot
            .devices
            .iter()
            .any(|device| device.path == DEVICE_AA && device.paired)
            && snapshot
                .devices
                .iter()
                .all(|device| device.pending == BluetoothOp::None)
    });
}

#[test]
fn wipe_stops_starting_removals_at_the_deadline_and_joins_its_worker() {
    let _serial = wipe_serial();
    let mut session = Session::start("wipe-deadline");
    session.fake.set_hold_remove_device(Some(DEVICE_AA));
    let started = Instant::now();
    let error = clear_all_devices_at(Some(session.address()), Duration::from_millis(250))
        .expect_err("a stalled first removal must time out");
    let elapsed = started.elapsed();
    assert!(
        error.contains("cleanup deadline") && error.contains("removed 0 of 2 devices"),
        "the partial completion must be reported: {error}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the wipe was not bounded: {elapsed:?}"
    );
    session.drain();
    assert_eq!(
        session.event_count(
            |event| matches!(event, Event::RemoveDeviceStarted { device } if device == DEVICE_AA)
        ),
        1,
        "the first removal started once"
    );
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveDeviceStarted { .. })),
        1,
        "no second removal call started before the deadline"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        cleanup_threads("bluetooth-clear"),
        0,
        "the timed-out cleanup worker must be joined before returning"
    );
    session.fake.release_remove_device();
    session.wait_until("the released first removal", |session| {
        session.event_count(|event| {
            matches!(
                event,
                Event::Method { member, detail, .. }
                    if member == "RemoveDevice" && detail == DEVICE_AA
            )
        }) == 1
    });
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveDeviceStarted { .. })),
        1,
        "no removal call may start after the timeout"
    );
    assert!(!session.fake.has_device(DEVICE_AA));
    assert!(session.fake.has_device(DEVICE_BB));
}

#[test]
fn wipe_reports_partial_device_completion_and_starts_no_more_calls() {
    let _serial = wipe_serial();
    let mut session = Session::start("wipe-partial");
    session.fake.set_hold_remove_device(Some(DEVICE_BB));
    let started = Instant::now();
    let error = clear_all_devices_at(Some(session.address()), Duration::from_millis(250))
        .expect_err("a stalled second removal must time out");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(
        error.contains("cleanup deadline") && error.contains("removed 1 of 2 devices"),
        "the partial completion must be reported: {error}"
    );
    session.drain();
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveDeviceStarted { .. })),
        2,
        "the first removal completed and the second started once"
    );
    assert_eq!(
        session.event_count(|event| matches!(
            event,
            Event::Method { member, detail, .. }
                if member == "RemoveDevice" && detail == DEVICE_AA
        )),
        1
    );
    assert!(!session.fake.has_device(DEVICE_AA));
    assert!(session.fake.has_device(DEVICE_BB));
    #[cfg(target_os = "linux")]
    assert_eq!(cleanup_threads("bluetooth-clear"), 0);
    session.fake.release_remove_device();
    session.wait_until("the released second removal", |session| {
        session.event_count(|event| {
            matches!(
                event,
                Event::Method { member, detail, .. }
                    if member == "RemoveDevice" && detail == DEVICE_BB
            )
        }) == 1
    });
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveDeviceStarted { .. })),
        2,
        "the stalled removal must not be retried after the deadline"
    );
    assert!(!session.fake.has_device(DEVICE_BB));
}
