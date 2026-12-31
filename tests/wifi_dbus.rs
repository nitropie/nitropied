use nitropied::bluetooth::{BluetoothCommand, BluetoothControl, BluetoothSnapshot};
use nitropied::device::{Device, NewUser};
use nitropied::rpc::{
    self, Dispatched, Handled, LiveAuthority, LiveContext, PeerCred, RpcPayload, RpcRequest,
    RpcResponse, RpcServer, Status, Topic,
};
use nitropied::system_ops::SystemRunner;
use nitropied::wifi::{
    clear_all_networks_at, Ipv4Resolver, SnapshotSink, WifiCommand, WifiControl, WifiHandle,
    WifiSnapshot, WifiWorker, MAX_COMMANDS,
};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};

const WAIT: Duration = Duration::from_secs(20);
const NOW: &str = "2026-12-09T00:00:00Z";
const NONCE: &str = "ffffffffffffffffffffffffffffffff";

const SERVICE: &str = "fi.w1.wpa_supplicant1";
const SERVICE_PATH: &str = "/fi/w1/wpa_supplicant1";
const INTERFACE_INTERFACE: &str = "fi.w1.wpa_supplicant1.Interface";
const NETWORK_INTERFACE: &str = "fi.w1.wpa_supplicant1.Network";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

const P2P_PATH: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";
const INTERFACE_PATH: &str = "/fi/w1/wpa_supplicant1/Interfaces/1";
const HOME_BSS: &str = "/fi/w1/wpa_supplicant1/Interfaces/1/BSSs/1";
const BSS_SLOTS: usize = 4;
const NETWORK_SLOTS: usize = 8;
const NONE_PATH: &str = "/";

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

type Props = BTreeMap<String, OwnedValue>;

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

fn v_i16(value: i16) -> OwnedValue {
    owned(Value::from(value))
}

fn v_i32(value: i32) -> OwnedValue {
    owned(Value::from(value))
}

fn v_u16(value: u16) -> OwnedValue {
    owned(Value::from(value))
}

fn v_string(value: &str) -> OwnedValue {
    owned(Value::from(value.to_string()))
}

fn v_strings(values: Vec<String>) -> OwnedValue {
    owned(Value::from(values))
}

fn v_bytes(value: &[u8]) -> OwnedValue {
    owned(Value::from(value.to_vec()))
}

fn object_path(value: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(value).expect("object path")
}

#[derive(Clone, PartialEq, Eq)]
enum PskArg {
    None,
    Ascii(String),
    Raw(Vec<u8>),
}

impl std::fmt::Debug for PskArg {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PskArg::None => formatter.write_str("None"),
            PskArg::Ascii(_) => formatter.write_str("Ascii([redacted])"),
            PskArg::Raw(_) => formatter.write_str("Raw([redacted])"),
        }
    }
}

impl PskArg {
    fn hex(&self) -> Option<String> {
        match self {
            PskArg::Raw(bytes) => Some(
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            ),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Method {
        path: String,
        member: String,
    },
    AddNetwork {
        ssid: Vec<u8>,
        key_mgmt: String,
        psk: PskArg,
        ieee80211w: Option<u32>,
        path: String,
    },
    AddNetworkEntered {
        path: String,
    },
    SaveConfig,
    SaveConfigEntered,
    RemoveNetwork {
        path: String,
    },
    RemoveAllNetworks,
    RemoveAllNetworksEntered {
        path: String,
    },
    Disconnect,
    Scan,
    NetworkSelected {
        path: String,
    },
    NetworkEnabled {
        path: String,
        enabled: bool,
    },
    NetworkAdded {
        path: String,
        suppressed: bool,
    },
}

#[derive(Clone)]
struct Bss {
    ssid: Vec<u8>,
    bssid: Vec<u8>,
    signal: i16,
    frequency: u16,
    key_mgmt: Vec<String>,
}

#[derive(Clone)]
struct Network {
    ssid: Vec<u8>,
    key_mgmt: String,
    psk: PskArg,
    enabled: bool,
}

struct Shared {
    model: Mutex<Model>,
    events: Mutex<Vec<Event>>,
    add_release: tokio::sync::Notify,
    save_release: tokio::sync::Notify,
    remove_all_release: tokio::sync::Notify,
    interface_gate: Mutex<Option<InterfaceGate>>,
}

#[derive(Clone)]
struct InterfaceGate {
    state: Arc<(Mutex<InterfaceGateState>, Condvar)>,
    timeout: Duration,
}

#[derive(Default)]
struct InterfaceGateState {
    entered: bool,
    released: bool,
}

impl Default for InterfaceGate {
    fn default() -> Self {
        Self::new(WAIT)
    }
}

impl InterfaceGate {
    fn new(timeout: Duration) -> Self {
        Self {
            state: Arc::new((Mutex::new(InterfaceGateState::default()), Condvar::new())),
            timeout,
        }
    }

    fn enter(&self) {
        let deadline = Instant::now() + self.timeout;
        let (lock, condvar) = &*self.state;
        let mut state = lock.lock().expect("interface gate");
        state.entered = true;
        condvar.notify_all();
        while !state.released {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next, _) = condvar
                .wait_timeout(state, remaining)
                .expect("interface gate");
            state = next;
        }
    }

    fn wait_entered(&self) {
        let deadline = Instant::now() + self.timeout;
        let (lock, condvar) = &*self.state;
        let mut state = lock.lock().expect("interface gate");
        while !state.entered {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "the interface gate was never entered");
            let (next, timeout) = condvar
                .wait_timeout(state, remaining)
                .expect("interface gate");
            state = next;
            assert!(
                !timeout.timed_out() || state.entered,
                "the interface gate was never entered"
            );
        }
    }

    fn release(&self) {
        let (lock, condvar) = &*self.state;
        let mut state = lock.lock().expect("interface gate");
        state.released = true;
        condvar.notify_all();
    }
}

struct InterfaceGateReleaseOnDrop(InterfaceGate);

impl Drop for InterfaceGateReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct Model {
    interfaces: Vec<(String, String)>,
    bss: BTreeMap<String, Bss>,
    networks: BTreeMap<String, Network>,
    next_network: usize,
    state: String,
    scanning: bool,
    current_bss: String,
    current_network: String,
    disconnect_reason: i32,
    current_auth_mode: String,
    expected: BTreeMap<Vec<u8>, Vec<u8>>,
    config_path: PathBuf,
    suppress_network_added: bool,
    suppress_network_selected: bool,
    hold_add_network: bool,
    hold_save_config: bool,
    hold_remove_all_path: Option<String>,
    scan_failure: Option<String>,
    select_failure: Option<String>,
    remove_all_failure: Option<String>,
    stale_completed_on_disconnect: bool,
    drop_after_associate: bool,
    legacy_properties: bool,
}

impl Model {
    fn new(config_path: PathBuf) -> Self {
        Self {
            interfaces: vec![
                (P2P_PATH.to_string(), "p2p-dev-wlan0".to_string()),
                (INTERFACE_PATH.to_string(), "wlan0".to_string()),
            ],
            bss: BTreeMap::new(),
            networks: BTreeMap::new(),
            next_network: 0,
            state: "disconnected".to_string(),
            scanning: false,
            current_bss: String::new(),
            current_network: String::new(),
            disconnect_reason: 0,
            current_auth_mode: "INACTIVE".to_string(),
            expected: BTreeMap::new(),
            config_path,
            suppress_network_added: false,
            suppress_network_selected: false,
            hold_add_network: false,
            hold_save_config: false,
            hold_remove_all_path: None,
            scan_failure: None,
            select_failure: None,
            remove_all_failure: None,
            stale_completed_on_disconnect: false,
            drop_after_associate: false,
            legacy_properties: false,
        }
    }

    fn network_path(&mut self) -> String {
        loop {
            let path = format!("{INTERFACE_PATH}/Networks/{}", self.next_network);
            self.next_network += 1;
            if !self.networks.contains_key(&path) && self.next_network <= NETWORK_SLOTS {
                return path;
            }
            assert!(
                self.next_network <= NETWORK_SLOTS,
                "the network slot pool is full"
            );
        }
    }

    fn bss_path(&self, slot: usize) -> String {
        format!("{INTERFACE_PATH}/BSSs/{slot}")
    }

    fn network_by_ssid(&self, ssid: &[u8]) -> Vec<(&String, &Network)> {
        self.networks
            .iter()
            .filter(|(_, network)| network.ssid == ssid)
            .collect()
    }
}

impl Shared {
    fn emit(&self, event: Event) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
        }
    }

    fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .map(|events| events.clone())
            .unwrap_or_default()
    }
}

fn network_properties(network: &Network) -> HashMap<String, OwnedValue> {
    let encoded = if network.ssid.is_empty() {
        String::new()
    } else {
        let printable = network
            .ssid
            .iter()
            .all(|byte| (0x20..=0x7e).contains(byte) && *byte != b'"' && *byte != b'\\');
        if printable {
            format!("\"{}\"", String::from_utf8_lossy(&network.ssid))
        } else {
            network
                .ssid
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        }
    };
    let mut properties = HashMap::new();
    properties.insert("ssid".to_string(), v_string(&encoded));
    properties.insert("key_mgmt".to_string(), v_string(&network.key_mgmt));
    properties.insert(
        "disabled".to_string(),
        v_string(if network.enabled { "0" } else { "1" }),
    );
    properties
}

fn key_mgmt_map(key_mgmt: &[String]) -> HashMap<String, OwnedValue> {
    let mut map = HashMap::new();
    map.insert("KeyMgmt".to_string(), v_strings(key_mgmt.to_vec()));
    map
}

fn bss_properties(bss: &Bss) -> Props {
    props([
        ("SSID", v_bytes(&bss.ssid)),
        ("BSSID", v_bytes(&bss.bssid)),
        ("Signal", v_i16(bss.signal)),
        ("Frequency", v_u16(bss.frequency)),
        ("WPA", owned(Value::from(key_mgmt_map(&bss.key_mgmt)))),
        ("RSN", owned(Value::from(key_mgmt_map(&bss.key_mgmt)))),
    ])
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "fi.w1.wpa_supplicant1.Error")]
enum FakeError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Failed(String),
    InvalidArgs(String),
    InterfaceDisabled(String),
    NotConnected(String),
}

impl FakeError {
    fn named(name: &str, message: &str) -> Self {
        match name {
            "fi.w1.wpa_supplicant1.InterfaceDisabled" => {
                FakeError::InterfaceDisabled(message.to_string())
            }
            "fi.w1.wpa_supplicant1.InvalidArgs" => FakeError::InvalidArgs(message.to_string()),
            _ => FakeError::Failed(message.to_string()),
        }
    }
}

struct FakeService {
    shared: Arc<Shared>,
}

#[zbus::interface(name = "fi.w1.wpa_supplicant1")]
impl FakeService {
    #[zbus(property)]
    fn interfaces(&self) -> Vec<OwnedObjectPath> {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .interfaces
            .iter()
            .map(|(path, _)| object_path(path))
            .collect()
    }
}

struct FakeInterface {
    shared: Arc<Shared>,
    path: String,
    ifname: String,
}

#[zbus::interface(name = "fi.w1.wpa_supplicant1.Interface")]
impl FakeInterface {
    #[zbus(property)]
    fn ifname(&self) -> String {
        self.ifname.clone()
    }

    #[zbus(property)]
    fn state(&self) -> String {
        if self.path == INTERFACE_PATH {
            let gate = self
                .shared
                .interface_gate
                .lock()
                .expect("interface gate")
                .clone();
            if let Some(gate) = gate {
                gate.enter();
            }
        }
        let model = self.shared.model.lock().expect("fake model");
        if self.path == INTERFACE_PATH {
            model.state.clone()
        } else {
            "interface_disabled".to_string()
        }
    }

    #[zbus(property)]
    fn scanning(&self) -> bool {
        self.shared.model.lock().expect("fake model").scanning
    }

    #[zbus(property, name = "CurrentBSS")]
    fn current_bss(&self) -> OwnedObjectPath {
        let model = self.shared.model.lock().expect("fake model");
        object_path(if model.current_bss.is_empty() {
            NONE_PATH
        } else {
            &model.current_bss
        })
    }

    #[zbus(property)]
    fn current_network(&self) -> OwnedObjectPath {
        let model = self.shared.model.lock().expect("fake model");
        object_path(if model.current_network.is_empty() {
            NONE_PATH
        } else {
            &model.current_network
        })
    }

    #[zbus(property)]
    fn current_auth_mode(&self) -> String {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .current_auth_mode
            .clone()
    }

    #[zbus(property)]
    fn disconnect_reason(&self) -> i32 {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .disconnect_reason
    }

    #[zbus(property)]
    fn networks(&self) -> Vec<OwnedObjectPath> {
        if self.path != INTERFACE_PATH {
            return Vec::new();
        }
        self.shared
            .model
            .lock()
            .expect("fake model")
            .networks
            .keys()
            .map(|path| object_path(path))
            .collect()
    }

    #[zbus(property, name = "BSSs")]
    fn bsss(&self) -> Vec<OwnedObjectPath> {
        if self.path != INTERFACE_PATH {
            return Vec::new();
        }
        self.shared
            .model
            .lock()
            .expect("fake model")
            .bss
            .keys()
            .map(|path| object_path(path))
            .collect()
    }

    async fn scan(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        _properties: HashMap<String, OwnedValue>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Method {
            path: self.path.clone(),
            member: "Scan".to_string(),
        });
        self.shared.emit(Event::Scan);

        let failure = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .scan_failure
            .clone();
        if let Some(name) = failure {
            return Err(FakeError::named(&name, "the scan was rejected"));
        }

        {
            let mut model = self.shared.model.lock().expect("fake model");
            model.scanning = false;
        }
        let bss: Vec<(String, Bss)> = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .bss
            .iter()
            .map(|(path, bss)| (path.clone(), bss.clone()))
            .collect();
        for (path, bss) in bss {
            emit_bss_added(emitter.connection(), &path, &bss)
                .await
                .map_err(FakeError::ZBus)?;
        }
        emitter
            .connection()
            .emit_signal(
                None::<()>,
                self.path.as_str(),
                INTERFACE_INTERFACE,
                "ScanDone",
                &(true,),
            )
            .await
            .map_err(FakeError::ZBus)?;
        Ok(())
    }

    async fn add_network(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        properties: HashMap<String, OwnedValue>,
    ) -> Result<OwnedObjectPath, FakeError> {
        let ssid = arg_bytes(&properties, "ssid")
            .ok_or_else(|| FakeError::InvalidArgs("Missing or invalid SSID".to_string()))?;
        if ssid.is_empty() || ssid.len() > 32 {
            return Err(FakeError::InvalidArgs(
                "Missing or invalid SSID".to_string(),
            ));
        }
        let key_mgmt = arg_string(&properties, "key_mgmt").unwrap_or_default();
        let psk = match properties.get("psk").map(|value| &**value) {
            Some(Value::Str(text)) => PskArg::Ascii(text.to_string()),
            Some(Value::Array(array)) if array.signature().to_string() == "ay" => {
                PskArg::Raw(value_bytes(array))
            }
            Some(_) => {
                return Err(FakeError::InvalidArgs(
                    "Invalid passphrase type".to_string(),
                ))
            }
            None => PskArg::None,
        };
        let ieee80211w = arg_u32(&properties, "ieee80211w");

        let path = {
            let mut model = self.shared.model.lock().expect("fake model");
            let path = model.network_path();
            model.networks.insert(
                path.clone(),
                Network {
                    ssid: ssid.clone(),
                    key_mgmt: key_mgmt.clone(),
                    psk: psk.clone(),
                    enabled: true,
                },
            );
            path
        };

        self.shared.emit(Event::AddNetwork {
            ssid,
            key_mgmt,
            psk,
            ieee80211w,
            path: path.clone(),
        });

        let hold = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .hold_add_network;
        if hold {
            let notified = self.shared.add_release.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            self.shared
                .emit(Event::AddNetworkEntered { path: path.clone() });
            notified.await;
        }

        let suppressed = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .suppress_network_added;
        self.shared.emit(Event::NetworkAdded {
            path: path.clone(),
            suppressed,
        });
        if !suppressed {
            let network = self
                .shared
                .model
                .lock()
                .expect("fake model")
                .networks
                .get(&path)
                .cloned()
                .expect("the new network");
            emit_network_added(emitter.connection(), &path, &network)
                .await
                .map_err(FakeError::ZBus)?;
        }

        Ok(object_path(&path))
    }

    async fn select_network(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        path: ObjectPath<'_>,
    ) -> Result<(), FakeError> {
        let path = path.as_str().to_string();
        self.shared.emit(Event::Method {
            path: self.path.clone(),
            member: "SelectNetwork".to_string(),
        });

        if let Some(name) = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .select_failure
            .clone()
        {
            return Err(FakeError::named(&name, "the network could not be selected"));
        }

        let (network, suppress_selected, reason_negative, drop_after, legacy) = {
            let model = self.shared.model.lock().expect("fake model");
            let Some(network) = model.networks.get(&path).cloned() else {
                return Err(FakeError::Failed(format!("{path} is not known")));
            };
            (
                network,
                model.suppress_network_selected,
                model.disconnect_reason < 0,
                model.drop_after_associate,
                model.legacy_properties,
            )
        };

        if !suppress_selected {
            self.shared
                .emit(Event::NetworkSelected { path: path.clone() });
            emitter
                .connection()
                .emit_signal(
                    None::<()>,
                    self.path.as_str(),
                    INTERFACE_INTERFACE,
                    "NetworkSelected",
                    &(object_path(&path),),
                )
                .await
                .map_err(FakeError::ZBus)?;
        }

        {
            let mut model = self.shared.model.lock().expect("fake model");
            if let Some(network) = model.networks.get_mut(&path) {
                network.enabled = true;
            }
            model.current_network = path.clone();
            model.current_auth_mode = if network.key_mgmt == "NONE" {
                "NONE".to_string()
            } else {
                "WPA2-PSK".to_string()
            };
        }
        emit_network_enabled(emitter.connection(), &path)
            .await
            .map_err(FakeError::ZBus)?;

        set_state(&self.shared, emitter.connection(), "scanning", true, legacy)
            .await
            .map_err(FakeError::ZBus)?;
        emitter
            .connection()
            .emit_signal(
                None::<()>,
                self.path.as_str(),
                INTERFACE_INTERFACE,
                "ScanDone",
                &(true,),
            )
            .await
            .map_err(FakeError::ZBus)?;
        set_state(
            &self.shared,
            emitter.connection(),
            "associating",
            false,
            legacy,
        )
        .await
        .map_err(FakeError::ZBus)?;

        let accepted = {
            let model = self.shared.model.lock().expect("fake model");
            match model.expected.get(&network.ssid) {
                None => true,
                Some(expected) => match &network.psk {
                    PskArg::Ascii(text) => text.as_bytes() == expected.as_slice(),
                    PskArg::Raw(_) => network
                        .psk
                        .hex()
                        .map(|hex| hex.as_bytes() == expected)
                        .unwrap_or(false),
                    PskArg::None => false,
                },
            }
        };

        if !accepted {
            let code = if reason_negative { -15 } else { 15 };
            {
                let mut model = self.shared.model.lock().expect("fake model");
                model.state = "disconnected".to_string();
                model.current_network.clear();
                model.current_bss.clear();
                model.current_auth_mode = "INACTIVE".to_string();
                model.disconnect_reason = code;
            }
            let changed = props([
                ("State", v_string("disconnected")),
                ("DisconnectReason", v_i32(code)),
                ("CurrentBSS", owned(Value::from(object_path(NONE_PATH)))),
                ("CurrentAuthMode", v_string("INACTIVE")),
            ]);
            emit_interface_properties(emitter.connection(), changed, legacy)
                .await
                .map_err(FakeError::ZBus)?;
            return Ok(());
        }

        if drop_after {
            {
                let mut model = self.shared.model.lock().expect("fake model");
                model.state = "disconnected".to_string();
                model.disconnect_reason = 0;
                model.current_network.clear();
                model.current_bss.clear();
                model.current_auth_mode = "INACTIVE".to_string();
            }
            let changed = props([
                ("State", v_string("disconnected")),
                ("DisconnectReason", v_i32(0)),
                ("CurrentBSS", owned(Value::from(object_path(NONE_PATH)))),
                ("CurrentAuthMode", v_string("INACTIVE")),
            ]);
            emit_interface_properties(emitter.connection(), changed, legacy)
                .await
                .map_err(FakeError::ZBus)?;
            return Ok(());
        }

        let bss_path = {
            let model = self.shared.model.lock().expect("fake model");
            model
                .bss
                .iter()
                .find(|(_, bss)| bss.ssid == network.ssid)
                .map(|(path, _)| path.clone())
                .unwrap_or_else(|| NONE_PATH.to_string())
        };
        {
            let mut model = self.shared.model.lock().expect("fake model");
            model.state = "associated".to_string();
            model.current_bss = bss_path.clone();
        }
        let associated = props([
            ("State", v_string("associated")),
            ("CurrentBSS", owned(Value::from(object_path(&bss_path)))),
            ("CurrentAuthMode", v_string("WPA2-PSK")),
        ]);
        emit_interface_properties(emitter.connection(), associated, legacy)
            .await
            .map_err(FakeError::ZBus)?;

        {
            let mut model = self.shared.model.lock().expect("fake model");
            model.state = "completed".to_string();
            model.current_network = path;
            model.current_bss = bss_path;
        }
        let completed = props([
            ("State", v_string("completed")),
            ("CurrentAuthMode", v_string("WPA2-PSK")),
        ]);
        emit_interface_properties(emitter.connection(), completed, legacy)
            .await
            .map_err(FakeError::ZBus)?;
        Ok(())
    }

    async fn remove_network(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        path: ObjectPath<'_>,
    ) -> Result<(), FakeError> {
        let path = path.as_str().to_string();
        self.shared
            .emit(Event::RemoveNetwork { path: path.clone() });

        let was_current = {
            let mut model = self.shared.model.lock().expect("fake model");
            let was_current = model.current_network == path;
            model.networks.remove(&path);
            if was_current {
                model.state = "disconnected".to_string();
                model.current_network.clear();
                model.current_bss.clear();
            }
            was_current
        };

        emitter
            .connection()
            .emit_signal(
                None::<()>,
                self.path.as_str(),
                INTERFACE_INTERFACE,
                "NetworkRemoved",
                &(object_path(&path),),
            )
            .await
            .map_err(FakeError::ZBus)?;

        if was_current {
            let legacy = self
                .shared
                .model
                .lock()
                .expect("fake model")
                .legacy_properties;
            let changed = props([("State", v_string("disconnected"))]);
            emit_interface_properties(emitter.connection(), changed, legacy)
                .await
                .map_err(FakeError::ZBus)?;
        }
        Ok(())
    }

    async fn remove_all_networks(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::RemoveAllNetworks);
        let hold = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .hold_remove_all_path
            .as_deref()
            == Some(self.path.as_str());
        if hold {
            let notified = self.shared.remove_all_release.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            self.shared.emit(Event::RemoveAllNetworksEntered {
                path: self.path.clone(),
            });
            notified.await;
        }
        if let Some(name) = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .remove_all_failure
            .clone()
        {
            return Err(FakeError::named(
                &name,
                "the network list could not be cleared",
            ));
        }

        let paths: Vec<String> = {
            let mut model = self.shared.model.lock().expect("fake model");
            let paths = model.networks.keys().cloned().collect();
            model.networks.clear();
            model.current_network.clear();
            model.current_bss.clear();
            model.state = "disconnected".to_string();
            paths
        };
        for path in paths {
            emitter
                .connection()
                .emit_signal(
                    None::<()>,
                    self.path.as_str(),
                    INTERFACE_INTERFACE,
                    "NetworkRemoved",
                    &(object_path(&path),),
                )
                .await
                .map_err(FakeError::ZBus)?;
        }
        Ok(())
    }

    async fn disconnect(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        self.shared.emit(Event::Disconnect);

        let (stale, legacy) = {
            let model = self.shared.model.lock().expect("fake model");
            (model.stale_completed_on_disconnect, model.legacy_properties)
        };
        if stale {
            let changed = props([("State", v_string("completed"))]);
            emit_interface_properties(emitter.connection(), changed, legacy)
                .await
                .map_err(FakeError::ZBus)?;
        }

        {
            let mut model = self.shared.model.lock().expect("fake model");
            model.state = "disconnected".to_string();
            model.current_network.clear();
            model.current_bss.clear();
            model.current_auth_mode = "INACTIVE".to_string();
            model.disconnect_reason = 0;
        }
        let changed = props([
            ("State", v_string("disconnected")),
            ("CurrentBSS", owned(Value::from(object_path(NONE_PATH)))),
            ("CurrentAuthMode", v_string("INACTIVE")),
        ]);
        emit_interface_properties(emitter.connection(), changed, legacy)
            .await
            .map_err(FakeError::ZBus)?;
        Ok(())
    }

    async fn save_config(
        &self,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), FakeError> {
        let hold = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .hold_save_config;
        if hold {
            let notified = self.shared.save_release.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            self.shared.emit(Event::SaveConfigEntered);
            notified.await;
        }

        let (path, networks) = {
            let model = self.shared.model.lock().expect("fake model");
            (model.config_path.clone(), model.networks.clone())
        };
        let mut text = String::from("# fake wpa_supplicant imperative configuration\n");
        for network in networks.values() {
            text.push_str("network={\n");
            text.push_str(&format!(
                "\tssid=\"{}\"\n",
                String::from_utf8_lossy(&network.ssid)
            ));
            match &network.psk {
                PskArg::Ascii(psk) => {
                    text.push_str(&format!("\tpsk=\"{psk}\"\n"));
                }
                PskArg::Raw(bytes) => {
                    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                    text.push_str(&format!("\tpsk={hex}\n"));
                }
                PskArg::None => {}
            }
            text.push_str("}\n");
        }
        static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);
        let temp = path.with_file_name(format!(
            ".{}.{}.{}.tmp",
            path.file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default(),
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&temp, text).map_err(|error| FakeError::Failed(error.to_string()))?;
        if let Err(error) = std::fs::rename(&temp, &path) {
            let _ = std::fs::remove_file(&temp);
            return Err(FakeError::Failed(error.to_string()));
        }
        self.shared.emit(Event::SaveConfig);
        let _ = emitter;
        Ok(())
    }
}

struct FakeBss {
    shared: Arc<Shared>,
    path: String,
}

#[zbus::interface(name = "fi.w1.wpa_supplicant1.BSS")]
impl FakeBss {
    #[zbus(property, name = "SSID")]
    fn ssid(&self) -> Vec<u8> {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .bss
            .get(&self.path)
            .map(|bss| bss.ssid.clone())
            .unwrap_or_default()
    }

    #[zbus(property, name = "BSSID")]
    fn bssid(&self) -> Vec<u8> {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .bss
            .get(&self.path)
            .map(|bss| bss.bssid.clone())
            .unwrap_or_default()
    }

    #[zbus(property)]
    fn signal(&self) -> i16 {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .bss
            .get(&self.path)
            .map(|bss| bss.signal)
            .unwrap_or(-100)
    }

    #[zbus(property)]
    fn frequency(&self) -> u16 {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .bss
            .get(&self.path)
            .map(|bss| bss.frequency)
            .unwrap_or(0)
    }

    #[zbus(property, name = "WPA")]
    fn wpa(&self) -> HashMap<String, OwnedValue> {
        let model = self.shared.model.lock().expect("fake model");
        let Some(bss) = model.bss.get(&self.path) else {
            return HashMap::new();
        };
        if bss.key_mgmt.iter().any(|suite| suite == "WPA-PSK") {
            key_mgmt_map(&bss.key_mgmt)
        } else {
            HashMap::new()
        }
    }

    #[zbus(property, name = "RSN")]
    fn rsn(&self) -> HashMap<String, OwnedValue> {
        let model = self.shared.model.lock().expect("fake model");
        let Some(bss) = model.bss.get(&self.path) else {
            return HashMap::new();
        };
        if bss.key_mgmt.iter().any(|suite| suite != "WPA-PSK") {
            key_mgmt_map(&bss.key_mgmt)
        } else {
            HashMap::new()
        }
    }
}

struct FakeNetwork {
    shared: Arc<Shared>,
    path: String,
}

#[zbus::interface(name = "fi.w1.wpa_supplicant1.Network")]
impl FakeNetwork {
    #[zbus(property)]
    fn properties(&self) -> HashMap<String, OwnedValue> {
        let model = self.shared.model.lock().expect("fake model");
        model
            .networks
            .get(&self.path)
            .map(network_properties)
            .unwrap_or_default()
    }

    #[zbus(property)]
    fn enabled(&self) -> bool {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .networks
            .get(&self.path)
            .map(|network| network.enabled)
            .unwrap_or(false)
    }

    #[zbus(property)]
    fn set_enabled(&self, enabled: bool) {
        {
            let mut model = self.shared.model.lock().expect("fake model");
            if let Some(network) = model.networks.get_mut(&self.path) {
                network.enabled = enabled;
            }
        }
        self.shared.emit(Event::NetworkEnabled {
            path: self.path.clone(),
            enabled,
        });
    }
}

async fn emit_interface_properties(
    connection: &zbus::Connection,
    changed: Props,
    legacy: bool,
) -> Result<(), zbus::Error> {
    if legacy {
        connection
            .emit_signal(
                None::<()>,
                INTERFACE_PATH,
                INTERFACE_INTERFACE,
                "PropertiesChanged",
                &(changed,),
            )
            .await?;
    } else {
        connection
            .emit_signal(
                None::<()>,
                INTERFACE_PATH,
                PROPERTIES_INTERFACE,
                "PropertiesChanged",
                &(INTERFACE_INTERFACE, changed, Vec::<String>::new()),
            )
            .await?;
    }
    Ok(())
}

async fn set_state(
    shared: &Shared,
    connection: &zbus::Connection,
    state: &str,
    scanning: bool,
    legacy: bool,
) -> Result<(), zbus::Error> {
    {
        let mut model = shared.model.lock().expect("fake model");
        model.state = state.to_string();
        model.scanning = scanning;
    }
    let changed = props([("State", v_string(state)), ("Scanning", v_bool(scanning))]);
    emit_interface_properties(connection, changed, legacy).await
}

async fn emit_network_enabled(
    connection: &zbus::Connection,
    path: &str,
) -> Result<(), zbus::Error> {
    let changed = props([("Enabled", v_bool(true))]);
    connection
        .emit_signal(
            None::<()>,
            path,
            NETWORK_INTERFACE,
            "PropertiesChanged",
            &(changed,),
        )
        .await
}

async fn emit_bss_added(
    connection: &zbus::Connection,
    path: &str,
    bss: &Bss,
) -> Result<(), zbus::Error> {
    connection
        .emit_signal(
            None::<()>,
            INTERFACE_PATH,
            INTERFACE_INTERFACE,
            "BSSAdded",
            &(object_path(path), bss_properties(bss)),
        )
        .await
}

async fn emit_network_added(
    connection: &zbus::Connection,
    path: &str,
    network: &Network,
) -> Result<(), zbus::Error> {
    let mut configuration: HashMap<String, OwnedValue> = HashMap::new();
    for (name, value) in network_properties(network) {
        configuration.insert(name, value);
    }
    let mut body: HashMap<String, OwnedValue> = HashMap::new();
    body.insert("Properties".to_string(), owned(Value::from(configuration)));
    body.insert("Enabled".to_string(), v_bool(network.enabled));
    connection
        .emit_signal(
            None::<()>,
            INTERFACE_PATH,
            INTERFACE_INTERFACE,
            "NetworkAdded",
            &(object_path(path), body),
        )
        .await
}

fn arg_string(properties: &HashMap<String, OwnedValue>, name: &str) -> Option<String> {
    match properties.get(name).map(|value| &**value) {
        Some(Value::Str(text)) => Some(text.to_string()),
        _ => None,
    }
}

fn arg_u32(properties: &HashMap<String, OwnedValue>, name: &str) -> Option<u32> {
    match properties.get(name).map(|value| &**value) {
        Some(Value::U32(value)) => Some(*value),
        _ => None,
    }
}

fn value_bytes(array: &zbus::zvariant::Array<'_>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(array.len());
    for element in array.inner() {
        if let Value::U8(byte) = element {
            bytes.push(*byte);
        }
    }
    bytes
}

fn arg_bytes(properties: &HashMap<String, OwnedValue>, name: &str) -> Option<Vec<u8>> {
    match properties.get(name).map(|value| &**value) {
        Some(Value::Array(array)) if array.signature().to_string() == "ay" => {
            Some(value_bytes(array))
        }
        _ => None,
    }
}

struct FakeWpaSupplicant {
    connection: zbus::blocking::Connection,
    shared: Arc<Shared>,
}

impl FakeWpaSupplicant {
    fn start(address: &str, config_path: PathBuf) -> Self {
        let shared = Arc::new(Shared {
            model: Mutex::new(Model::new(config_path)),
            events: Mutex::new(Vec::new()),
            add_release: tokio::sync::Notify::new(),
            save_release: tokio::sync::Notify::new(),
            remove_all_release: tokio::sync::Notify::new(),
            interface_gate: Mutex::new(None),
        });

        let mut builder = zbus::blocking::connection::Builder::address(address)
            .expect("private bus address")
            .serve_at(
                SERVICE_PATH,
                FakeService {
                    shared: Arc::clone(&shared),
                },
            )
            .expect("service object")
            .serve_at(
                P2P_PATH,
                FakeInterface {
                    shared: Arc::clone(&shared),
                    path: P2P_PATH.to_string(),
                    ifname: "p2p-dev-wlan0".to_string(),
                },
            )
            .expect("p2p interface")
            .serve_at(
                INTERFACE_PATH,
                FakeInterface {
                    shared: Arc::clone(&shared),
                    path: INTERFACE_PATH.to_string(),
                    ifname: "wlan0".to_string(),
                },
            )
            .expect("station interface");

        for slot in 0..BSS_SLOTS {
            let path = format!("{INTERFACE_PATH}/BSSs/{slot}");
            builder = builder
                .serve_at(
                    path.clone(),
                    FakeBss {
                        shared: Arc::clone(&shared),
                        path,
                    },
                )
                .expect("bss slot");
        }
        for slot in 0..NETWORK_SLOTS {
            let path = format!("{INTERFACE_PATH}/Networks/{slot}");
            builder = builder
                .serve_at(
                    path.clone(),
                    FakeNetwork {
                        shared: Arc::clone(&shared),
                        path,
                    },
                )
                .expect("network slot");
        }

        let connection = builder
            .name(SERVICE)
            .expect("fi.w1.wpa_supplicant1 name")
            .build()
            .expect("serve the fake wpa_supplicant");
        Self { connection, shared }
    }

    fn events(&self) -> Vec<Event> {
        self.shared.events()
    }

    fn has_event(&self, pred: impl Fn(&Event) -> bool) -> bool {
        self.events().iter().any(pred)
    }

    fn hold_interface_properties(&self, gate: InterfaceGate) {
        *self.shared.interface_gate.lock().expect("interface gate") = Some(gate);
    }

    fn add_bss(&self, slot: usize, ssid: &[u8], key_mgmt: &[&str], signal: i16) {
        let path = self.shared.model.lock().expect("fake model").bss_path(slot);
        self.shared.model.lock().expect("fake model").bss.insert(
            path,
            Bss {
                ssid: ssid.to_vec(),
                bssid: vec![0x02, 0x00, 0x00, 0x00, 0x00, slot as u8],
                signal,
                frequency: 2412,
                key_mgmt: key_mgmt.iter().map(|suite| suite.to_string()).collect(),
            },
        );
    }

    fn add_saved_network(&self, ssid: &[u8], key_mgmt: &str, enabled: bool) -> String {
        let mut model = self.shared.model.lock().expect("fake model");
        let path = model.network_path();
        model.networks.insert(
            path.clone(),
            Network {
                ssid: ssid.to_vec(),
                key_mgmt: key_mgmt.to_string(),
                psk: PskArg::None,
                enabled,
            },
        );
        path
    }

    fn add_unannounced_network(&self, ssid: &[u8], key_mgmt: &str, enabled: bool) -> String {
        self.add_saved_network(ssid, key_mgmt, enabled)
    }

    fn set_expected_passphrase(&self, ssid: &[u8], passphrase: &str) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .expected
            .insert(ssid.to_vec(), passphrase.as_bytes().to_vec());
    }

    fn set_connected_state(&self, network_path: &str, bss_path: &str) {
        let mut model = self.shared.model.lock().expect("fake model");
        model.state = "completed".to_string();
        model.current_network = network_path.to_string();
        model.current_bss = bss_path.to_string();
    }

    fn set_interface_state(&self, state: &str) {
        {
            let mut model = self.shared.model.lock().expect("fake model");
            model.state = state.to_string();
            model.scanning = false;
        }
        let changed = props([("State", v_string(state)), ("Scanning", v_bool(false))]);
        self.connection
            .emit_signal(
                None::<()>,
                INTERFACE_PATH,
                PROPERTIES_INTERFACE,
                "PropertiesChanged",
                &(INTERFACE_INTERFACE, changed, Vec::<String>::new()),
            )
            .expect("interface state");
    }

    fn emit_legacy_state(&self, state: &str) {
        let changed = props([("State", v_string(state))]);
        self.connection
            .emit_signal(
                None::<()>,
                INTERFACE_PATH,
                INTERFACE_INTERFACE,
                "PropertiesChanged",
                &(changed,),
            )
            .expect("legacy properties changed");
    }

    fn set_suppress_network_added(&self, value: bool) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .suppress_network_added = value;
    }

    fn set_suppress_network_selected(&self, value: bool) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .suppress_network_selected = value;
    }

    fn set_hold_add_network(&self, value: bool) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .hold_add_network = value;
    }

    fn reset_network_slots(&self) {
        self.shared.model.lock().expect("fake model").next_network = 0;
    }

    fn release_add_network(&self) {
        self.shared.add_release.notify_waiters();
    }

    fn set_hold_save_config(&self, value: bool) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .hold_save_config = value;
    }

    fn release_save_config(&self) {
        self.shared.save_release.notify_waiters();
    }

    fn set_hold_remove_all(&self, path: Option<&str>) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .hold_remove_all_path = path.map(|path| path.to_string());
    }

    fn release_remove_all(&self) {
        self.shared.remove_all_release.notify_waiters();
    }

    fn set_remove_all_failure(&self, name: Option<&str>) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .remove_all_failure = name.map(|name| name.to_string());
    }

    fn set_stale_completed_on_disconnect(&self, value: bool) {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .stale_completed_on_disconnect = value;
    }

    fn network_count(&self) -> usize {
        self.shared.model.lock().expect("fake model").networks.len()
    }

    fn blocks_for(&self, ssid: &[u8]) -> usize {
        self.shared
            .model
            .lock()
            .expect("fake model")
            .network_by_ssid(ssid)
            .len()
    }

    fn config(&self) -> String {
        let path = self
            .shared
            .model
            .lock()
            .expect("fake model")
            .config_path
            .clone();
        std::fs::read_to_string(path).unwrap_or_default()
    }

    fn release_name(&self) {
        self.connection
            .release_name(SERVICE)
            .expect("release fi.w1.wpa_supplicant1");
    }

    fn request_name(&self) {
        self.connection
            .request_name(SERVICE)
            .expect("request fi.w1.wpa_supplicant1");
    }
}

struct NoBluetoothControl;

impl BluetoothControl for NoBluetoothControl {
    fn snapshot(&self) -> BluetoothSnapshot {
        BluetoothSnapshot::default()
    }

    fn try_command(&self, _command: BluetoothCommand) -> Result<(), String> {
        Ok(())
    }

    fn clear_all_devices(&self, _deadline: std::time::Instant) -> Result<(), String> {
        Ok(())
    }
}

struct ScriptedIpv4 {
    address: Mutex<Option<String>>,
}

impl ScriptedIpv4 {
    fn new(address: Option<&str>) -> Self {
        Self {
            address: Mutex::new(address.map(|address| address.to_string())),
        }
    }
}

impl Ipv4Resolver for ScriptedIpv4 {
    fn resolve(&self, _interface: &str) -> Option<String> {
        self.address.lock().expect("ipv4 address").clone()
    }
}

struct SnapshotSinkImpl {
    latest: Arc<RwLock<serde_json::Value>>,
    wake: UnixStream,
    snapshots: std::sync::mpsc::Sender<WifiSnapshot>,
}

impl SnapshotSink for SnapshotSinkImpl {
    fn publish(&self, snapshot: WifiSnapshot) {
        if let Ok(mut latest) = self.latest.write() {
            *latest = serde_json::to_value(&snapshot).unwrap_or(serde_json::Value::Null);
        }
        let _ = (&self.wake).write_all(&[1u8]);
        let _ = self.snapshots.send(snapshot);
    }
}

static SESSIONS: AtomicUsize = AtomicUsize::new(0);

fn scratch_root(label: &str) -> PathBuf {
    let short: String = label.chars().filter(|c| *c != '-').take(8).collect();
    let counter = SESSIONS.fetch_add(1, Ordering::SeqCst);
    let root =
        PathBuf::from("/tmp").join(format!("npwifi-{}-{short}-{counter}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

enum RfkillFixture {
    Regular(PathBuf),
    Fifo {
        path: PathBuf,
        writer: std::fs::File,
    },
}

impl RfkillFixture {
    fn path(&self) -> &Path {
        match self {
            RfkillFixture::Regular(path) => path,
            RfkillFixture::Fifo { path, .. } => path,
        }
    }

    fn write_event(&self, powered: bool, hard_blocked: bool) {
        let RfkillFixture::Fifo { writer, .. } = self else {
            panic!("only the FIFO fixture accepts written events");
        };
        let mut event = [0u8; 8];
        event[4] = 1;
        event[5] = 2;
        event[6] = if powered { 0 } else { 1 };
        event[7] = if hard_blocked { 1 } else { 0 };
        let mut handle = writer;
        handle
            .write_all(&event)
            .expect("the rfkill event must be written");
    }
}

fn make_fifo(path: &Path) -> std::fs::File {
    let status = Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "create the rfkill fifo");
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .expect("open the rfkill fifo")
}

struct Session {
    latest: Arc<RwLock<serde_json::Value>>,
    bluetooth_latest: Arc<RwLock<serde_json::Value>>,
    wake_rx: UnixStream,
    snapshot_rx: std::sync::mpsc::Receiver<WifiSnapshot>,
    server: RpcServer,
    db: PathBuf,
    live: LiveAuthority,
    history: rpc::RequestHistory,
    root: PathBuf,
    last_snapshot: Option<WifiSnapshot>,
    served: usize,
    next_id: u64,
    handle: Arc<WifiHandle>,
    _worker: WifiWorker,
    fake: FakeWpaSupplicant,
    bus: PrivateBus,
    rfkill: RfkillFixture,
}

impl Session {
    fn start(label: &str) -> Self {
        Self::start_with(label, RfkillKind::Regular, None, |_| {})
    }

    fn start_with(
        label: &str,
        rfkill_kind: RfkillKind,
        ipv4: Option<&str>,
        setup: impl FnOnce(&FakeWpaSupplicant),
    ) -> Self {
        Self::start_full(label, rfkill_kind, Arc::new(ScriptedIpv4::new(ipv4)), setup)
    }

    fn start_full(
        label: &str,
        rfkill_kind: RfkillKind,
        resolver: Arc<dyn Ipv4Resolver>,
        setup: impl FnOnce(&FakeWpaSupplicant),
    ) -> Self {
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
        let fake = FakeWpaSupplicant::start(&bus.address, root.join("imperative.conf"));
        setup(&fake);

        let rfkill = match rfkill_kind {
            RfkillKind::Regular => {
                let path = root.join("rfkill");
                std::fs::write(&path, b"").expect("rfkill file");
                RfkillFixture::Regular(path)
            }
            RfkillKind::Fifo => {
                let path = root.join("rfkill.fifo");
                let writer = make_fifo(&path);
                RfkillFixture::Fifo { path, writer }
            }
        };

        let (wake_tx, wake_rx) = UnixStream::pair().expect("wakeup pair");
        wake_rx.set_nonblocking(true).expect("wakeup read");
        wake_tx.set_nonblocking(true).expect("wakeup write");
        let latest = Arc::new(RwLock::new(rpc::unavailable_wifi_snapshot()));
        let bluetooth_latest = Arc::new(RwLock::new(rpc::unavailable_bluetooth_snapshot()));
        let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
        let sink = SnapshotSinkImpl {
            latest: Arc::clone(&latest),
            wake: wake_tx,
            snapshots: snapshot_tx,
        };
        let worker = WifiWorker::spawn_at(
            sink,
            Some(bus.address.clone()),
            Some(rfkill.path().to_string_lossy().into_owned()),
            Some(resolver.clone()),
        );
        let handle = worker.handle().expect("the Wi-Fi worker handle");
        let server = RpcServer::bind(
            &session,
            (nitropied::sys::geteuid(), nitropied::sys::getegid()),
        )
        .expect("bind nitropied.sock");

        let mut session = Self {
            latest,
            bluetooth_latest,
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
            served: 0,
            next_id: 0,
            handle,
            _worker: worker,
            fake,
            bus,
            rfkill,
        };
        session.wait_snapshot("the interface enumeration", |snapshot| {
            snapshot.available && snapshot.interface_name == "wlan0" && snapshot.powered
        });
        session
    }

    fn address(&self) -> &str {
        &self.bus.address
    }

    fn control(&self) -> &Arc<WifiHandle> {
        &self.handle
    }

    fn drain(&mut self) {
        while let Ok(snapshot) = self.snapshot_rx.try_recv() {
            self.last_snapshot = Some(snapshot);
        }
    }

    fn pump_once(&mut self) {
        self.drain();
        let Self {
            server,
            handle,
            db,
            live,
            history,
            latest,
            bluetooth_latest,
            wake_rx,
            snapshot_rx,
            last_snapshot,
            served,
            ..
        } = self;

        let mut fds = Vec::new();
        let slots = server.append_poll(&mut fds);
        let wake_index = fds.len();
        fds.push(libc::pollfd {
            fd: wake_rx.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        let mut wait = fds.clone();
        let _ = nitropied::sys::poll(&mut wait, 20);
        let mut handler = |cred: &PeerCred, request: &RpcRequest| {
            *served += 1;
            handle_request(
                cred,
                request,
                handle,
                db,
                live,
                history,
                latest,
                bluetooth_latest,
            )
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
            server.broadcast(Topic::Wifi, &snapshot, Instant::now());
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
                    self.fake.events(),
                    self.last_snapshot
                );
            }
        }
    }

    fn wait_network(&mut self, ssid: &str) {
        self.wait_snapshot(&format!("the {ssid} access point"), |snapshot| {
            snapshot.networks.iter().any(|network| network.ssid == ssid)
        });
    }

    fn wait_saved_network(&mut self, ssid: &str) {
        self.wait_snapshot(&format!("the saved {ssid} network"), |snapshot| {
            snapshot
                .networks
                .iter()
                .any(|network| network.ssid == ssid && network.saved)
        });
    }

    fn wait_snapshot(
        &mut self,
        what: &str,
        mut ready: impl FnMut(&WifiSnapshot) -> bool,
    ) -> WifiSnapshot {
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
                    "timed out waiting for {what}; last snapshot: {:?}; events: {:?}",
                    self.last_snapshot,
                    self.fake.events()
                );
            }
            match self.snapshot_rx.recv_timeout(deadline - now) {
                Ok(snapshot) => self.last_snapshot = Some(snapshot),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("the Wi-Fi worker stopped before {what}")
                }
            }
        }
    }

    fn wait_event(&mut self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
        let deadline = Instant::now() + WAIT;
        loop {
            self.pump_once();
            if let Some(event) = self.fake.events().into_iter().find(|event| pred(event)) {
                return event;
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {what}; events: {:?}; last snapshot: {:?}",
                    self.fake.events(),
                    self.last_snapshot
                );
            }
        }
    }

    fn wait_save_config_count(&mut self, target: usize) {
        let deadline = Instant::now() + WAIT;
        loop {
            self.pump_once();
            if self.event_count(|event| matches!(event, Event::SaveConfig)) >= target {
                return;
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for SaveConfig #{target}; events: {:?}",
                    self.fake.events()
                );
            }
        }
    }

    fn event_count(&self, pred: impl Fn(&Event) -> bool) -> usize {
        self.fake
            .events()
            .iter()
            .filter(|event| pred(event))
            .count()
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
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let (event_tx, events) = std::sync::mpsc::channel();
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
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[derive(Clone, Copy)]
enum RfkillKind {
    Regular,
    Fifo,
}

#[allow(clippy::too_many_arguments)]
fn handle_request(
    cred: &PeerCred,
    request: &RpcRequest,
    handle: &Arc<WifiHandle>,
    device_db: &Path,
    live: &LiveAuthority,
    history: &mut rpc::RequestHistory,
    latest: &Arc<RwLock<serde_json::Value>>,
    bluetooth_latest: &Arc<RwLock<serde_json::Value>>,
) -> Handled {
    let trust = rpc::SessionTrust::legacy(nitropied::sys::geteuid());
    if request
        .op()
        .map(|op| op == rpc::Op::Subscribe)
        .unwrap_or(false)
    {
        return match rpc::authorize_subscribe(cred, &trust, live, request, device_db) {
            Ok(topics) => {
                let display_latest = RwLock::new(rpc::unavailable_display_snapshot());
                let snapshots: serde_json::Map<String, serde_json::Value> = topics
                    .iter()
                    .map(|topic| {
                        let value = match topic {
                            Topic::Wifi => &**latest,
                            Topic::Bluetooth => &**bluetooth_latest,
                            Topic::Display => &display_latest,
                        };
                        (
                            topic.name().to_string(),
                            value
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
        bluetooth: &NoBluetoothControl,
        wifi: handle.as_ref(),
        display: &nitropied::display::NoDisplay,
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
    events: std::sync::mpsc::Receiver<serde_json::Value>,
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

fn wifi_payload() -> RpcPayload {
    RpcPayload::default()
}

fn connect_payload(ssid: &str) -> RpcPayload {
    RpcPayload {
        ssid: Some(ssid.to_string()),
        ..RpcPayload::default()
    }
}

fn password_payload(ssid: &str, passphrase: &str) -> RpcPayload {
    RpcPayload {
        ssid: Some(ssid.to_string()),
        passphrase: Some(nitropied::wifi::Secret::new(passphrase)),
        ..RpcPayload::default()
    }
}

fn powered_payload(powered: bool) -> RpcPayload {
    RpcPayload {
        powered: Some(powered),
        ..RpcPayload::default()
    }
}

fn forget_payload(ssid: &str) -> RpcPayload {
    connect_payload(ssid)
}

fn ok(response: &RpcResponse) {
    assert_eq!(response.status, Status::Ok, "{:?}", response.error);
}

fn network<'a>(snapshot: &'a WifiSnapshot, ssid: &str) -> &'a nitropied::wifi::WifiNetwork {
    snapshot
        .networks
        .iter()
        .find(|network| network.ssid == ssid)
        .unwrap_or_else(|| panic!("no {ssid:?} in {:?}", snapshot.networks))
}

fn count_blocks(config: &str, ssid: &str) -> usize {
    let marker = "network={";
    let needle = format!("ssid=\"{ssid}\"");
    let mut count = 0;
    let mut rest = config;
    while let Some(position) = rest.find(marker) {
        let block = &rest[position..];
        let end = block.find('}').unwrap_or(block.len());
        if block[..end].contains(&needle) {
            count += 1;
        }
        rest = &block[end.min(block.len())..];
        if rest.is_empty() {
            break;
        }
        rest = &rest[1..];
    }
    count
}

fn add_network_event(events: &[Event], ssid: &[u8]) -> Option<(String, PskArg, Option<u32>)> {
    events.iter().find_map(|event| match event {
        Event::AddNetwork {
            ssid: added,
            key_mgmt,
            psk,
            ieee80211w,
            ..
        } if added == ssid => Some((key_mgmt.clone(), psk.clone(), *ieee80211w)),
        _ => None,
    })
}

#[test]
fn interface_discovery_skips_p2p_devices() {
    let mut session = Session::start("discovery");
    let snapshot = session.wait_snapshot("the station interface", |snapshot| {
        snapshot.available && snapshot.state == "disconnected"
    });
    assert_eq!(
        snapshot.interface_name, "wlan0",
        "the p2p device must be skipped"
    );
    assert_eq!(snapshot.interface_path, INTERFACE_PATH);
    assert_eq!(snapshot.state, "disconnected");
    assert!(!snapshot.connected);
}

#[test]
fn scan_publishes_access_points() {
    let mut session = Session::start_with("scan", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
    });
    let snapshot = session.wait_snapshot("the enumerated access point", |snapshot| {
        snapshot
            .networks
            .iter()
            .any(|network| network.ssid == "Cafe")
    });
    let cafe = network(&snapshot, "Cafe");
    assert!(cafe.visible);
    assert!(!cafe.saved);
    assert_eq!(cafe.rssi, -40);
    assert_eq!(cafe.signal, 100);

    ok(&session.rpc("wifi-start-scan", wifi_payload()));
    session.wait_event("the Scan call", |event| matches!(event, Event::Scan));
    session.wait_snapshot("the finished scan", |snapshot| !snapshot.scanning);
}

#[test]
fn an_unsaved_open_network_connects_without_a_password() {
    let mut session = Session::start_with("open", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Open", &[], -50);
    });
    session.wait_network("Open");
    ok(&session.rpc("wifi-connect", connect_payload("Open")));

    let snapshot = session.wait_snapshot("the open connection", |snapshot| snapshot.connected);
    assert_eq!(snapshot.active_ssid, "Open");
    assert!(network(&snapshot, "Open").saved);

    let events = session.fake.events();
    let (key_mgmt, psk, ieee80211w) =
        add_network_event(&events, b"Open").expect("an AddNetwork call");
    assert_eq!(key_mgmt, "NONE");
    assert_eq!(psk, PskArg::None);
    assert_eq!(ieee80211w, None);
}

#[test]
fn connect_with_password_adds_the_block_and_saves_the_config() {
    let mut session = Session::start_with("personal", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_network("Cafe");
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));

    let snapshot = session.wait_snapshot("the personal connection", |snapshot| snapshot.connected);
    assert_eq!(snapshot.active_ssid, "Cafe");
    assert!(network(&snapshot, "Cafe").saved);

    session.wait_save_config_count(1);
    let config = session.fake.config();
    assert_eq!(count_blocks(&config, "Cafe"), 1, "{config}");
    assert!(
        config.contains("psk=\"correct horse battery\""),
        "the passphrase is persisted: {config}"
    );
    let events = session.fake.events();
    let (key_mgmt, psk, _) = add_network_event(&events, b"Cafe").expect("an AddNetwork call");
    assert_eq!(key_mgmt, "WPA-PSK");
    assert_eq!(psk, PskArg::Ascii("correct horse battery".to_string()));
}

#[test]
fn a_saved_network_is_selected_without_adding_a_block() {
    let mut session = Session::start_with("saved", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.add_saved_network(b"Cafe", "WPA-PSK", true);
    });
    session.wait_saved_network("Cafe");
    ok(&session.rpc("wifi-connect", connect_payload("Cafe")));

    let snapshot = session.wait_snapshot("the saved connection", |snapshot| snapshot.connected);
    assert_eq!(snapshot.active_ssid, "Cafe");
    assert!(network(&snapshot, "Cafe").saved);
    assert!(
        add_network_event(&session.fake.events(), b"Cafe").is_none(),
        "selecting a saved network must not add a duplicate block"
    );
    session.wait_event("the SelectNetwork call", |event| {
        matches!(event, Event::NetworkSelected { .. })
    });
}

#[test]
fn sae_networks_set_the_management_frame_protection() {
    let mut session = Session::start_with("sae", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Modern", &["SAE"], -40);
        fake.set_expected_passphrase(b"Modern", "correct horse battery");
    });
    session.wait_network("Modern");
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Modern", "correct horse battery"),
    ));
    session.wait_snapshot("the SAE connection", |snapshot| snapshot.connected);

    let events = session.fake.events();
    let (key_mgmt, psk, ieee80211w) =
        add_network_event(&events, b"Modern").expect("an AddNetwork call");
    assert_eq!(key_mgmt, "SAE");
    assert_eq!(ieee80211w, Some(2), "SAE needs ieee80211w=2");
    assert_eq!(psk, PskArg::Ascii("correct horse battery".to_string()));
}

#[test]
fn a_raw_hex_psk_is_sent_as_the_32_byte_key() {
    let key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let mut session = Session::start_with("raw", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Raw", &["WPA-PSK"], -40);
        fake.set_expected_passphrase(b"Raw", key);
    });
    session.wait_network("Raw");
    ok(&session.rpc("wifi-connect-with-password", password_payload("Raw", key)));
    session.wait_snapshot("the raw-key connection", |snapshot| snapshot.connected);

    let events = session.fake.events();
    let (_, psk, _) = add_network_event(&events, b"Raw").expect("an AddNetwork call");
    match psk {
        PskArg::Raw(bytes) => {
            assert_eq!(bytes.len(), 32, "the raw key is 32 bytes");
            assert_eq!(bytes[0], 0x00);
            assert_eq!(bytes[1], 0x11);
            assert_eq!(bytes[31], 0xff);
        }
        other => panic!("a 64-hex key must be sent raw: {other:?}"),
    }
    session.wait_save_config_count(1);
    let config = session.fake.config();
    assert!(
        config.contains(&format!("psk={key}")),
        "a raw key is persisted unquoted: {config}"
    );
}

#[test]
fn enterprise_networks_are_refused_before_any_call() {
    let mut session = Session::start_with("enterprise", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Corp", &["wpa-eap"], -50);
    });
    session.wait_network("Corp");
    ok(&session.rpc("wifi-connect", connect_payload("Corp")));

    let snapshot = session.wait_snapshot("the enterprise refusal", |snapshot| {
        snapshot.last_error == "Enterprise networks cannot be configured here"
    });
    assert!(!snapshot.connected);
    assert!(
        add_network_event(&session.fake.events(), b"Corp").is_none(),
        "an enterprise network must never reach AddNetwork"
    );
}

#[test]
fn an_invalid_passphrase_is_refused_before_the_bus() {
    let mut session = Session::start_with("short", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Modern", &["WPA-PSK"], -40);
    });
    session.wait_network("Modern");
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Modern", "short"),
    ));

    let snapshot = session.wait_snapshot("the passphrase refusal", |snapshot| {
        snapshot.last_error == "Password must be between 8 and 63 characters"
    });
    assert_eq!(snapshot.failed_ssid, "Modern");
    assert!(snapshot.last_error_needs_password_retry);
    assert!(!snapshot.connected);
    assert!(add_network_event(&session.fake.events(), b"Modern").is_none());
}

#[test]
fn a_wrong_password_publishes_the_retry_error_and_removes_the_block() {
    let mut session = Session::start_with("wrong", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_network("Cafe");
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "wrong horse battery"),
    ));

    let snapshot = session.wait_snapshot("the password failure", |snapshot| {
        snapshot.last_error == "The Wi-Fi password was not accepted"
    });
    assert_eq!(snapshot.failed_ssid, "Cafe");
    assert!(snapshot.last_error_needs_password_retry);
    assert!(!snapshot.connected);

    session.wait_event("the failed block cleanup", |event| {
        matches!(event, Event::RemoveNetwork { .. })
    });
    assert_eq!(
        session.fake.blocks_for(b"Cafe"),
        0,
        "the failed attempt's block is removed"
    );
}

#[test]
fn a_failed_saved_network_keeps_its_block_and_does_not_offer_a_retry() {
    let mut session = Session::start_with("saved-failure", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Home", &["WPA-PSK"], -40);
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.set_expected_passphrase(b"Home", "expected password");
    });
    session.wait_saved_network("Home");
    ok(&session.rpc("wifi-connect", connect_payload("Home")));

    let snapshot = session.wait_snapshot("the saved failure", |snapshot| {
        snapshot.last_error == "The Wi-Fi password was not accepted"
    });
    assert_eq!(snapshot.failed_ssid, "");
    assert!(
        !snapshot.last_error_needs_password_retry,
        "a saved block cannot be retried with a typed password"
    );
    assert_eq!(
        session.fake.blocks_for(b"Home"),
        1,
        "the existing saved block must survive the failure"
    );
    assert!(
        !session
            .fake
            .events()
            .iter()
            .any(|event| matches!(event, Event::RemoveNetwork { .. })),
        "no block may be removed for a saved-network failure"
    );
}

fn network_slot(slot: usize) -> String {
    format!("{INTERFACE_PATH}/Networks/{slot}")
}

#[test]
fn repeated_password_change_keeps_one_block_per_ssid() {
    let mut session = Session::start_with("repeat", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.add_saved_network(b"Cafe", "WPA-PSK", true);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_saved_network("Cafe");

    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));
    session.wait_snapshot("the first connection", |snapshot| snapshot.connected);
    session.wait_save_config_count(1);
    assert_eq!(
        session.fake.blocks_for(b"Cafe"),
        1,
        "the first attempt keeps one block per SSID"
    );
    session.wait_snapshot("the first attempt settled", |snapshot| {
        snapshot.connected
            && snapshot
                .networks
                .iter()
                .all(|network| network.pending == nitropied::wifi::WifiOp::None)
    });

    session.fake.set_hold_save_config(true);
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));
    session.wait_event("the held SaveConfig", |event| {
        matches!(event, Event::SaveConfigEntered)
    });
    assert_eq!(
        session.fake.blocks_for(b"Cafe"),
        1,
        "the duplicate must be removed before SaveConfig"
    );
    session.fake.set_hold_save_config(false);
    session.fake.release_save_config();
    session.wait_snapshot("the second connection", |snapshot| snapshot.connected);
    session.wait_save_config_count(2);

    assert_eq!(session.fake.blocks_for(b"Cafe"), 1);
    assert_eq!(
        count_blocks(&session.fake.config(), "Cafe"),
        1,
        "the persisted config carries one block: {}",
        session.fake.config()
    );
}

#[test]
fn a_missed_network_added_is_reconciled_before_saving() {
    let mut session = Session::start_with("missed", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
        fake.set_suppress_network_added(true);
    });
    session.wait_network("Cafe");
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));

    let snapshot = session.wait_snapshot("the reconciled connection", |snapshot| {
        snapshot.connected
            && snapshot
                .networks
                .iter()
                .any(|n| n.ssid == "Cafe" && n.saved)
    });
    assert_eq!(snapshot.active_ssid, "Cafe");
    session.wait_save_config_count(1);
    assert_eq!(session.fake.blocks_for(b"Cafe"), 1);
    assert_eq!(count_blocks(&session.fake.config(), "Cafe"), 1);
}

#[test]
fn an_unannounced_duplicate_is_removed_before_saving() {
    let mut session = Session::start_with("unannounced", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.add_saved_network(b"Cafe", "WPA-PSK", true);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_saved_network("Cafe");
    let duplicate = session
        .fake
        .add_unannounced_network(b"Cafe", "WPA-PSK", true);
    assert_eq!(session.fake.blocks_for(b"Cafe"), 2);

    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));
    session.wait_snapshot("the reconciled connection", |snapshot| snapshot.connected);
    session.wait_event(
        "the duplicate removal",
        |event| matches!(event, Event::RemoveNetwork { path } if path == &duplicate),
    );
    session.wait_event("SaveConfig", |event| matches!(event, Event::SaveConfig));
    assert_eq!(session.fake.blocks_for(b"Cafe"), 1);
}

#[test]
fn an_orphan_add_network_reply_is_removed() {
    let mut session = Session::start_with("orphan", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_network("Cafe");
    session.fake.set_hold_add_network(true);
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));
    let held = session.wait_event("the held AddNetwork", |event| {
        matches!(event, Event::AddNetworkEntered { .. })
    });
    let path = match held {
        Event::AddNetworkEntered { path } => path,
        _ => unreachable!(),
    };

    ok(&session.rpc("wifi-disconnect", wifi_payload()));
    session.fake.set_hold_add_network(false);
    session.fake.release_add_network();

    session.wait_event(
        "the orphan removal",
        |event| matches!(event, Event::RemoveNetwork { path: removed } if removed == &path),
    );
    assert_eq!(session.fake.blocks_for(b"Cafe"), 0);
}

#[test]
fn switching_while_connected_ignores_a_stale_completed() {
    let mut session = Session::start_with("switch", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Home", &["WPA-PSK"], -40);
        fake.add_bss(1, b"Cafe", &["WPA-PSK"], -45);
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
        fake.set_connected_state(&network_slot(0), HOME_BSS);
    });
    session.wait_snapshot("the pre-connected network", |snapshot| {
        snapshot.connected && snapshot.active_ssid == "Home"
    });
    session.wait_network("Cafe");
    session.fake.set_stale_completed_on_disconnect(true);
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));

    let mut stale_home_connected = false;
    session.wait_until("the switch", |session| {
        if let Some(snapshot) = &session.last_snapshot {
            if snapshot.connected
                && snapshot.active_ssid == "Home"
                && session.event_count(|event| matches!(event, Event::Disconnect)) > 0
            {
                stale_home_connected = true;
            }
            return snapshot.connected && snapshot.active_ssid == "Cafe";
        }
        false
    });
    assert!(
        !stale_home_connected,
        "the stale completed state must not keep the old network connected"
    );
}

#[test]
fn a_suppressed_network_selected_falls_back_to_current_network() {
    let mut session = Session::start_with("nosel", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
        fake.set_suppress_network_selected(true);
    });
    session.wait_network("Cafe");
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));

    let snapshot = session.wait_snapshot("the CurrentNetwork fallback", |snapshot| {
        snapshot.connected && snapshot.active_ssid == "Cafe"
    });
    assert_eq!(snapshot.active_ssid, "Cafe");
    assert!(
        !session
            .fake
            .has_event(|event| matches!(event, Event::NetworkSelected { .. })),
        "the fake withheld NetworkSelected"
    );
}

#[test]
fn session_start_waits_for_the_powered_interface_snapshot() {
    let gate = InterfaceGate::default();
    let _release = InterfaceGateReleaseOnDrop(gate.clone());
    let setup_gate = gate.clone();
    let wait_gate = gate.clone();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let builder = std::thread::spawn(move || {
        let session = Session::start_with("startup", RfkillKind::Regular, None, |fake| {
            fake.hold_interface_properties(setup_gate);
        });
        let settled = session.last_snapshot.as_ref().map(|snapshot| {
            (
                snapshot.available,
                snapshot.interface_name.clone(),
                snapshot.powered,
            )
        });
        wait_gate.wait_entered();
        let _ = result_tx.send(settled);
    });

    gate.wait_entered();
    gate.release();
    let settled = result_rx
        .recv_timeout(WAIT / 2)
        .expect("the constructor result");
    builder.join().expect("the constructor thread");
    assert_eq!(
        settled,
        Some((true, "wlan0".to_string(), true)),
        "Session::start must not return on the pre-property available snapshot"
    );
}

#[test]
#[should_panic(expected = "the interface gate was never entered")]
fn an_interface_gate_that_is_never_entered_fails_the_wait_within_its_deadline() {
    let gate = InterfaceGate::new(Duration::from_millis(100));
    gate.wait_entered();
}

#[test]
fn dropping_the_guard_releases_a_waiting_interface_gate() {
    let gate = InterfaceGate::new(Duration::from_secs(1));
    let thread_gate = gate.clone();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        thread_gate.enter();
        let _ = entered_tx.send(());
    });
    gate.wait_entered();
    let guard = InterfaceGateReleaseOnDrop(gate.clone());
    drop(guard);
    let released = entered_rx.recv_timeout(Duration::from_millis(500));
    if released.is_err() {
        gate.release();
    }
    thread.join().expect("the gate waiter");
    assert!(
        released.is_ok(),
        "the drop guard must release the gate waiter"
    );
}

#[test]
fn a_release_right_after_the_held_add_network_event_is_never_lost() {
    let session = Session::start("add-release");
    let address = session.address().to_string();
    let (request_tx, request_rx) = std::sync::mpsc::channel::<String>();
    let (reply_tx, reply_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let caller = std::thread::spawn(move || {
        let connection = zbus::blocking::connection::Builder::address(address.as_str())
            .expect("fake bus address")
            .build()
            .expect("fake bus connection");
        let proxy =
            zbus::blocking::Proxy::new(&connection, SERVICE, INTERFACE_PATH, INTERFACE_INTERFACE)
                .expect("fake interface proxy");
        while let Ok(ssid) = request_rx.recv() {
            let result = (|| -> Result<(), String> {
                let properties = props([("ssid", v_bytes(ssid.as_bytes()))]);
                let path: OwnedObjectPath = proxy
                    .call("AddNetwork", &(properties,))
                    .map_err(|error| error.to_string())?;
                let path = ObjectPath::try_from(path.as_str()).expect("network path");
                let _: () = proxy
                    .call("RemoveNetwork", &(path,))
                    .map_err(|error| error.to_string())?;
                Ok(())
            })();
            let _ = reply_tx.send(result);
        }
    });

    for iteration in 0..50 {
        let entered = session.event_count(|event| matches!(event, Event::AddNetworkEntered { .. }));
        session.fake.set_hold_add_network(true);
        request_tx
            .send(format!("Gate{iteration}"))
            .expect("the fake caller");
        let deadline = Instant::now() + WAIT;
        while session.event_count(|event| matches!(event, Event::AddNetworkEntered { .. }))
            <= entered
        {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the held AddNetwork; events: {:?}",
                session.fake.events()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        session.fake.set_hold_add_network(false);
        session.fake.release_add_network();
        let result = reply_rx.recv_timeout(Duration::from_secs(1));
        if result.is_err() {
            session.fake.release_add_network();
        }
        assert!(
            matches!(result, Ok(Ok(()))),
            "the held AddNetwork must return after the immediate release: {result:?}"
        );
        session.fake.reset_network_slots();
    }
    drop(request_tx);
    caller.join().expect("the fake caller");
}

#[test]
fn a_release_right_after_the_held_save_config_event_is_never_lost() {
    let session = Session::start("save-release");
    let address = session.address().to_string();
    let (request_tx, request_rx) = std::sync::mpsc::channel::<()>();
    let (reply_tx, reply_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let caller = std::thread::spawn(move || {
        let connection = zbus::blocking::connection::Builder::address(address.as_str())
            .expect("fake bus address")
            .build()
            .expect("fake bus connection");
        let proxy =
            zbus::blocking::Proxy::new(&connection, SERVICE, INTERFACE_PATH, INTERFACE_INTERFACE)
                .expect("fake interface proxy");
        while request_rx.recv().is_ok() {
            let result: Result<(), String> = proxy
                .call("SaveConfig", &())
                .map_err(|error| error.to_string());
            let _ = reply_tx.send(result);
        }
    });

    for _ in 0..50 {
        let entered = session.event_count(|event| matches!(event, Event::SaveConfigEntered));
        session.fake.set_hold_save_config(true);
        request_tx.send(()).expect("the fake caller");
        let deadline = Instant::now() + WAIT;
        while session.event_count(|event| matches!(event, Event::SaveConfigEntered)) <= entered {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the held SaveConfig; events: {:?}",
                session.fake.events()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        session.fake.set_hold_save_config(false);
        session.fake.release_save_config();
        let result = reply_rx.recv_timeout(Duration::from_secs(1));
        if result.is_err() {
            session.fake.release_save_config();
        }
        assert!(
            matches!(result, Ok(Ok(()))),
            "the held SaveConfig must return after the immediate release: {result:?}"
        );
    }
    drop(request_tx);
    caller.join().expect("the fake caller");
}

#[test]
fn power_off_and_on_writes_rfkill_and_scans_after_the_interface_returns() {
    let mut session = Session::start("power");
    ok(&session.rpc("wifi-set-powered", powered_payload(false)));
    session.wait_snapshot("the soft block", |snapshot| !snapshot.powered);
    let bytes = std::fs::read(session.rfkill.path()).expect("the rfkill write");
    assert_eq!(bytes.len(), 8, "one rfkill event was written");
    assert_eq!(bytes[4], 1, "RFKILL_TYPE_WLAN");
    assert_eq!(bytes[5], 3, "RFKILL_OP_CHANGE_ALL");
    assert_eq!(bytes[6], 1, "a soft block");

    ok(&session.rpc("wifi-set-powered", powered_payload(true)));
    session.wait_snapshot("the unblock", |snapshot| snapshot.powered);
    let bytes = std::fs::read(session.rfkill.path()).expect("the rfkill write");
    let last = &bytes[bytes.len() - 8..];
    assert_eq!(last[4], 1);
    assert_eq!(last[5], 3);
    assert_eq!(last[6], 0, "an unblock");

    session.fake.set_interface_state("interface_disabled");
    session.wait_snapshot("the disabled interface", |snapshot| {
        snapshot.state == "interface_disabled"
    });
    assert_eq!(
        session.event_count(|event| matches!(event, Event::Scan)),
        0,
        "no scan runs while the interface is disabled"
    );
    session.fake.set_interface_state("disconnected");
    session.wait_event("the automatic scan", |event| matches!(event, Event::Scan));
}

#[test]
fn rfkill_events_update_the_snapshot_and_trigger_the_scan() {
    let mut session = Session::start_with("rfkill", RfkillKind::Fifo, None, |_| {});
    session.rfkill.write_event(false, true);
    session.wait_snapshot("the blocked radio", |snapshot| {
        !snapshot.powered && snapshot.hard_blocked
    });

    session.rfkill.write_event(true, false);
    session.wait_snapshot("the unblocked radio", |snapshot| {
        snapshot.powered && !snapshot.hard_blocked
    });

    session.fake.set_interface_state("interface_disabled");
    session.wait_snapshot("the disabled interface", |snapshot| {
        snapshot.state == "interface_disabled"
    });
    session.fake.set_interface_state("disconnected");
    session.wait_event("the automatic scan", |event| matches!(event, Event::Scan));
}

#[test]
fn the_ipv4_address_is_published_after_a_connection() {
    let mut session = Session::start_with("ipv4", RfkillKind::Regular, Some("192.0.2.7"), |fake| {
        fake.add_bss(0, b"Open", &[], -50);
    });
    session.wait_network("Open");
    ok(&session.rpc("wifi-connect", connect_payload("Open")));

    let snapshot = session.wait_snapshot("the lease", |snapshot| {
        snapshot.connected && snapshot.ip_address == "192.0.2.7"
    });
    assert_eq!(snapshot.active_ssid, "Open");
}

#[test]
fn a_daemon_restart_recovers() {
    let mut session = Session::start_with("restart", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
    });
    session.wait_network("Cafe");

    session.fake.release_name();
    let snapshot = session.wait_snapshot("the daemon loss", |snapshot| !snapshot.available);
    assert!(snapshot.networks.is_empty());

    session.fake.request_name();
    let snapshot = session.wait_snapshot("the daemon recovery", |snapshot| {
        snapshot.available && snapshot.interface_name == "wlan0"
    });
    assert_eq!(snapshot.interface_path, INTERFACE_PATH);
    session.wait_network("Cafe");
}

#[test]
fn a_legacy_properties_changed_updates_the_snapshot() {
    let mut session = Session::start("legacy");
    session.fake.emit_legacy_state("interface_disabled");
    session.wait_snapshot("the legacy disabled state", |snapshot| {
        snapshot.state == "interface_disabled"
    });
    session.fake.emit_legacy_state("disconnected");
    session.wait_event("the scan from the legacy transition", |event| {
        matches!(event, Event::Scan)
    });
}

#[test]
fn connect_during_an_active_attempt_is_ignored() {
    let mut session = Session::start_with("33v", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.add_bss(1, b"Other", &[], -50);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_network("Cafe");
    session.wait_network("Other");

    session.fake.set_hold_add_network(true);
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));
    session.wait_event("the held AddNetwork", |event| {
        matches!(event, Event::AddNetworkEntered { .. })
    });

    ok(&session.rpc("wifi-connect", connect_payload("Other")));
    ok(&session.rpc("wifi-start-scan", wifi_payload()));
    session.wait_event("the barrier scan", |event| matches!(event, Event::Scan));

    assert_eq!(
        session.event_count(|event| matches!(event, Event::AddNetwork { .. })),
        1,
        "only the first attempt adds a block"
    );
    assert_eq!(
        session.event_count(|event| matches!(
            event,
            Event::Method { member, .. } if member == "SelectNetwork"
        )),
        0,
        "the second connect must not select a network"
    );

    session.fake.set_hold_add_network(false);
    session.fake.release_add_network();
    session.wait_snapshot("the first connection", |snapshot| {
        snapshot.connected && snapshot.active_ssid == "Cafe"
    });
}

#[test]
fn forget_during_an_active_attempt_is_ignored() {
    let mut session = Session::start_with("zf9", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Cafe", &["WPA-PSK"], -40);
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.set_expected_passphrase(b"Cafe", "correct horse battery");
    });
    session.wait_network("Cafe");
    session.wait_saved_network("Home");

    session.fake.set_hold_add_network(true);
    ok(&session.rpc(
        "wifi-connect-with-password",
        password_payload("Cafe", "correct horse battery"),
    ));
    session.wait_event("the held AddNetwork", |event| {
        matches!(event, Event::AddNetworkEntered { .. })
    });

    ok(&session.rpc("wifi-forget", forget_payload("Home")));
    ok(&session.rpc("wifi-start-scan", wifi_payload()));
    session.wait_event("the barrier scan", |event| matches!(event, Event::Scan));

    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveNetwork { .. })),
        0,
        "a forget during an active attempt must not touch the network blocks"
    );
    assert_eq!(session.fake.blocks_for(b"Home"), 1);

    session.fake.set_hold_add_network(false);
    session.fake.release_add_network();
    session.wait_snapshot("the finished attempt", |snapshot| {
        snapshot.connected && snapshot.active_ssid == "Cafe"
    });
    assert_eq!(
        session.fake.blocks_for(b"Home"),
        1,
        "the saved block survives the ignored forget"
    );
}

#[test]
fn a_second_forget_and_a_connect_are_ignored_while_a_forget_is_in_flight() {
    let mut session = Session::start_with("forget2", RfkillKind::Regular, None, |fake| {
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.add_saved_network(b"Office", "WPA-PSK", true);
    });
    session.wait_saved_network("Home");
    session.wait_saved_network("Office");

    session.fake.set_hold_save_config(true);
    ok(&session.rpc("wifi-forget", forget_payload("Home")));
    session.wait_event("the held SaveConfig", |event| {
        matches!(event, Event::SaveConfigEntered)
    });

    ok(&session.rpc("wifi-forget", forget_payload("Office")));
    ok(&session.rpc("wifi-connect", connect_payload("Office")));
    ok(&session.rpc("wifi-start-scan", wifi_payload()));
    session.wait_event("the barrier scan", |event| matches!(event, Event::Scan));

    assert_eq!(
        session.fake.blocks_for(b"Office"),
        1,
        "the second forget must not remove the office block"
    );
    assert_eq!(
        session.event_count(|event| matches!(
            event,
            Event::Method { member, .. } if member == "SelectNetwork"
        )),
        0,
        "the connect must not select a network while the forget is in flight"
    );

    session.fake.set_hold_save_config(false);
    session.fake.release_save_config();
    session.wait_snapshot("the finished forget", |snapshot| {
        snapshot
            .networks
            .iter()
            .all(|network| network.pending == nitropied::wifi::WifiOp::None)
    });
    assert_eq!(session.fake.blocks_for(b"Home"), 0);
    assert_eq!(session.fake.blocks_for(b"Office"), 1);
}

#[test]
fn multi_topic_subscribe_streams_wifi_events() {
    let mut session = Session::start_with("multi", RfkillKind::Regular, None, |fake| {
        fake.add_bss(0, b"Open", &[], -50);
    });
    session.wait_network("Open");
    let subscription = session.subscribe(&["bluetooth", "wifi"]);

    let result = subscription
        .response
        .result
        .clone()
        .expect("subscribe result");
    assert_eq!(
        result["subscribed"],
        serde_json::json!(["bluetooth", "wifi"])
    );
    assert_eq!(
        result["snapshots"]["wifi"]["available"],
        serde_json::json!(true)
    );
    assert_eq!(
        result["snapshots"]["bluetooth"]["available"],
        serde_json::json!(false)
    );

    ok(&session.rpc("wifi-connect", connect_payload("Open")));
    let event = session.next_event(&subscription, "the connected wifi frame", |event| {
        event["topic"] == serde_json::json!("wifi")
            && event["snapshot"]["connected"] == serde_json::json!(true)
    });
    assert_eq!(event["schema"], serde_json::json!("nitropie.rpc-event"));
    assert_eq!(event["snapshot"]["activeSsid"], serde_json::json!("Open"));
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

/// On Linux, `pthread_join` returns once `exit_mm` wakes `clear_child_tid`,
/// before `do_exit` removes `/proc/self/task/<tid>`. Polls briefly for kernel
/// task reaping while the fake D-Bus call is still held so a leaked worker
/// still fails this check.
#[cfg(target_os = "linux")]
fn assert_no_cleanup_threads(name: &str, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let count = cleanup_threads(name);
        if count == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{context}: {count} {name} thread(s) still present"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_factory_reset_wipes_every_network() {
    let _serial = wipe_serial();
    let mut session = Session::start_with("wipe", RfkillKind::Regular, None, |fake| {
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.add_saved_network(b"Cafe", "WPA-PSK", true);
    });
    session.wait_saved_network("Home");
    session.wait_saved_network("Cafe");
    assert_eq!(session.fake.network_count(), 2);

    let result = clear_all_networks_at(Some(session.address()), Duration::from_secs(5));
    result.expect("the factory-reset wipe");

    assert_eq!(session.fake.network_count(), 0);
    assert!(session
        .fake
        .has_event(|event| matches!(event, Event::RemoveAllNetworks)));
    session.wait_save_config_count(1);
    assert_eq!(count_blocks(&session.fake.config(), "Home"), 0);
    assert_eq!(count_blocks(&session.fake.config(), "Cafe"), 0);
}

#[test]
fn the_factory_reset_treats_a_missing_service_as_an_empty_set() {
    let _serial = wipe_serial();
    let bus = PrivateBus::start();
    let result = clear_all_networks_at(Some(&bus.address), Duration::from_secs(5));
    assert!(
        result.is_ok(),
        "a missing service is an empty set: {result:?}"
    );
}

#[test]
fn the_factory_reset_fails_closed_on_a_bus_error() {
    let _serial = wipe_serial();
    let mut session = Session::start_with("wipe-fail", RfkillKind::Regular, None, |fake| {
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.set_remove_all_failure(Some("fi.w1.wpa_supplicant1.Error.Failed"));
    });
    session.wait_saved_network("Home");

    let result = clear_all_networks_at(Some(session.address()), Duration::from_secs(5));
    assert!(
        result.is_err(),
        "a non-ServiceUnknown bus error must fail the reset closed, got {result:?}"
    );
    assert_eq!(
        session.fake.network_count(),
        1,
        "nothing may be wiped after a failed Removal"
    );
}

#[derive(Default)]
struct BlockState {
    entered: bool,
    released: bool,
}

#[derive(Default)]
struct BlockingIpv4 {
    state: Mutex<BlockState>,
    cond: std::sync::Condvar,
}

impl BlockingIpv4 {
    fn wait_entered(&self) {
        let deadline = Instant::now() + WAIT;
        let mut state = self.state.lock().expect("block state");
        while !state.entered {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "the worker never resolved the address"
            );
            let (next, timeout) = self
                .cond
                .wait_timeout(state, remaining)
                .expect("block state");
            state = next;
            assert!(
                !timeout.timed_out() || state.entered,
                "the worker never resolved the address"
            );
        }
    }

    fn release(&self) {
        let mut state = self.state.lock().expect("block state");
        state.released = true;
        self.cond.notify_all();
    }
}

struct ReleaseOnDrop(Arc<BlockingIpv4>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl Ipv4Resolver for BlockingIpv4 {
    fn resolve(&self, _interface: &str) -> Option<String> {
        let mut state = self.state.lock().expect("block state");
        state.entered = true;
        self.cond.notify_all();
        while !state.released {
            state = self.cond.wait(state).expect("block state");
        }
        None
    }
}

#[test]
fn a_stalled_daemon_never_blocks_supervision_or_profile_rpcs() {
    let resolver = Arc::new(BlockingIpv4::default());
    let mut session =
        Session::start_full("stalled", RfkillKind::Regular, resolver.clone(), |fake| {
            fake.add_bss(0, b"Open", &[], -50);
        });
    let _release = ReleaseOnDrop(Arc::clone(&resolver));
    session.wait_network("Open");
    ok(&session.rpc("wifi-connect", connect_payload("Open")));

    session.wait_snapshot("the completed connection", |snapshot| snapshot.connected);
    resolver.wait_entered();

    let mut sent = 0;
    loop {
        match session.control().try_command(WifiCommand::StartScan) {
            Ok(()) => {
                sent += 1;
                assert!(
                    sent <= MAX_COMMANDS,
                    "the command queue must stay bounded: sent {sent}"
                );
            }
            Err(error) => {
                assert_eq!(error, "the Wi-Fi worker queue is full");
                break;
            }
        }
    }
    assert_eq!(sent, MAX_COMMANDS, "the queue holds exactly the bound");

    let response = session.rpc("profile-list", RpcPayload::default());
    ok(&response);
    let result = response.result.expect("result");
    assert!(
        result["profiles"]
            .as_array()
            .map(|profiles| !profiles.is_empty())
            .unwrap_or(false),
        "the profile list is served while the worker is stalled: {result:?}"
    );

    resolver.release();
    session.wait_event("a queued scan", |event| matches!(event, Event::Scan));
}

#[test]
fn the_wipe_stops_starting_removals_at_the_deadline_and_joins_its_worker() {
    let _serial = wipe_serial();
    let mut session = Session::start_with("wipe-deadline", RfkillKind::Regular, None, |fake| {
        fake.add_saved_network(b"Home", "WPA-PSK", true);
        fake.add_saved_network(b"Cafe", "WPA-PSK", true);
    });
    session.wait_saved_network("Home");
    session.wait_saved_network("Cafe");
    session.fake.set_hold_remove_all(Some(P2P_PATH));
    let started = Instant::now();
    let error = clear_all_networks_at(Some(session.address()), Duration::from_millis(250))
        .expect_err("a stalled first interface must time out");
    let elapsed = started.elapsed();
    assert!(
        error.contains("cleanup deadline") && error.contains("cleared 0 of 2 interfaces"),
        "the partial completion must be reported: {error}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the wipe was not bounded: {elapsed:?}"
    );
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveAllNetworks)),
        1,
        "only the in-flight removal started before the deadline"
    );
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveAllNetworksEntered { .. })),
        1
    );
    #[cfg(target_os = "linux")]
    assert_no_cleanup_threads(
        "wifi-clear",
        "the timed-out cleanup worker must be joined before returning",
    );
    assert_eq!(session.fake.network_count(), 2, "nothing was removed yet");
    session.fake.release_remove_all();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveAllNetworks)),
        1,
        "no removal call may start after the timeout"
    );
    assert_eq!(
        session.event_count(|event| matches!(event, Event::SaveConfig)),
        0,
        "the cancelled worker must not issue the follow-up SaveConfig"
    );
}

#[test]
fn the_wipe_reports_partial_interface_completion_and_starts_no_more_calls() {
    let _serial = wipe_serial();
    let mut session = Session::start_with("wipe-partial", RfkillKind::Regular, None, |fake| {
        fake.add_saved_network(b"Home", "WPA-PSK", true);
    });
    session.wait_saved_network("Home");
    session.fake.set_hold_remove_all(Some(INTERFACE_PATH));
    let started = Instant::now();
    let error = clear_all_networks_at(Some(session.address()), Duration::from_millis(250))
        .expect_err("a stalled second interface must time out");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(
        error.contains("cleanup deadline") && error.contains("cleared 1 of 2 interfaces"),
        "the partial completion must be reported: {error}"
    );
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveAllNetworks)),
        2,
        "the first interface cleared and the second started once"
    );
    assert_eq!(
        session.event_count(|event| matches!(event, Event::SaveConfig)),
        1,
        "only the completed interface saved its config"
    );
    #[cfg(target_os = "linux")]
    assert_no_cleanup_threads(
        "wifi-clear",
        "the timed-out cleanup worker must be joined before returning",
    );
    session.fake.release_remove_all();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        session.event_count(|event| matches!(event, Event::RemoveAllNetworks)),
        2,
        "the stalled removal must not be retried after the deadline"
    );
}
