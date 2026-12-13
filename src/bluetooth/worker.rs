//! The BlueZ worker: one dedicated OS thread hosting a current-thread Tokio
//! runtime that owns the system bus connection.
//!
//! The supervision loop never blocks on the bus: it qualifies a command with
//! [`BluetoothControl::try_command`], which only enqueues into a bounded
//! channel, and reads the published snapshot. Every D-Bus call is bounded by an
//! explicit timeout, so an unresponsive `bluetoothd` or bus daemon cannot hang
//! the worker, the supervision loop or a factory reset.
//!
//! The signal handling, the agent and the operation sequencing mirror
//! `deps/es-de/es-core/src/bluetooth/BluetoothManagerBlueZ.cpp`.

use crate::bluetooth::state::{
    describe_error, BluetoothDevice, BluetoothOp, BluetoothProperties, BluetoothPropertyValue,
    BluetoothSnapshot, BluetoothState,
};
use crate::sys::log_event;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::mpsc;
use zbus::zvariant;

/// Commands a full channel refuses instead of blocking the caller.
pub const MAX_COMMANDS: usize = 32;
/// Every bus call is bounded; a stalled daemon surfaces as an error.
pub const DBUS_TIMEOUT: Duration = Duration::from_secs(10);
/// The synchronous factory-reset wipe.
pub const FACTORY_RESET_TIMEOUT: Duration = Duration::from_secs(15);

pub const AGENT_PATH: &str = "/org/nitropie/BluetoothAgent";
pub const PAIRABLE_TIMEOUT: u32 = 180;

const BLUEZ_SERVICE: &str = "org.bluez";
const OBJECT_MANAGER_PATH: &str = "/";
const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";
const DEVICE_INTERFACE: &str = "org.bluez.Device1";
const AGENT_MANAGER_PATH: &str = "/org/bluez";
const AGENT_MANAGER_INTERFACE: &str = "org.bluez.AgentManager1";
const AGENT_CAPABILITY: &str = "NoInputNoOutput";

/// One command for the worker. The supervisor only enqueues these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BluetoothCommand {
    SetPowered(bool),
    StartDiscovery,
    StopDiscovery,
    Pair(String),
    Connect(String),
    Disconnect(String),
    Forget(String),
    SetPairingEnabled(bool),
}

impl BluetoothCommand {
    pub fn name(&self) -> &'static str {
        match self {
            BluetoothCommand::SetPowered(_) => "set-powered",
            BluetoothCommand::StartDiscovery => "start-discovery",
            BluetoothCommand::StopDiscovery => "stop-discovery",
            BluetoothCommand::Pair(_) => "pair",
            BluetoothCommand::Connect(_) => "connect",
            BluetoothCommand::Disconnect(_) => "disconnect",
            BluetoothCommand::Forget(_) => "forget",
            BluetoothCommand::SetPairingEnabled(_) => "set-pairing-enabled",
        }
    }

    pub fn device_path(&self) -> Option<&str> {
        match self {
            BluetoothCommand::Pair(path)
            | BluetoothCommand::Connect(path)
            | BluetoothCommand::Disconnect(path)
            | BluetoothCommand::Forget(path) => Some(path),
            _ => None,
        }
    }
}

/// Where the worker publishes a new snapshot. The supervisor implements this
/// with the shared snapshot store and the wakeup descriptor; tests record it.
pub trait SnapshotSink: Send + Sync {
    fn publish(&self, snapshot: BluetoothSnapshot);
}

/// The synchronous face of Bluetooth for the daemon: the RPC dispatcher and the
/// factory reset use it, and tests provide their own implementation.
pub trait BluetoothControl: Send + Sync {
    fn snapshot(&self) -> BluetoothSnapshot;
    /// Enqueues a command. A full queue or a stopped worker is an error, never a
    /// block.
    fn try_command(&self, command: BluetoothCommand) -> Result<(), String>;
    /// Removes every known BlueZ device. A missing service is an empty set.
    fn clear_all_devices(&self, timeout: Duration) -> Result<(), String>;
}

/// The handle the supervision loop and the RPC dispatcher share.
pub struct BluetoothHandle {
    commands: mpsc::Sender<BluetoothCommand>,
    snapshots: Arc<RwLock<Arc<BluetoothSnapshot>>>,
}

impl BluetoothHandle {
    pub fn published_snapshot(&self) -> Arc<BluetoothSnapshot> {
        match self.snapshots.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }
}

impl BluetoothControl for BluetoothHandle {
    fn snapshot(&self) -> BluetoothSnapshot {
        (*self.published_snapshot()).clone()
    }

    fn try_command(&self, command: BluetoothCommand) -> Result<(), String> {
        match self.commands.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err("the Bluetooth worker queue is full".to_string())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err("the Bluetooth worker is not running".to_string())
            }
        }
    }

    fn clear_all_devices(&self, timeout: Duration) -> Result<(), String> {
        clear_all_devices_at(None, timeout)
    }
}

/// Owns the worker thread. Dropping the sender ends the loop and the thread.
pub struct BluetoothWorker {
    handle: Option<Arc<BluetoothHandle>>,
    thread: Option<JoinHandle<()>>,
}

impl BluetoothWorker {
    /// Starts the worker thread. The sink receives every published snapshot.
    pub fn spawn<S: SnapshotSink + 'static>(sink: S) -> Self {
        Self::spawn_at(sink, None)
    }

    /// Starts the worker against a specific bus address. `None` keeps the
    /// system bus, which is what the daemon uses.
    pub fn spawn_at<S: SnapshotSink + 'static>(sink: S, bus_address: Option<String>) -> Self {
        let (commands, receiver) = mpsc::channel(MAX_COMMANDS);
        let snapshots = Arc::new(RwLock::new(Arc::new(BluetoothSnapshot::default())));
        let handle = Arc::new(BluetoothHandle {
            commands,
            snapshots: Arc::clone(&snapshots),
        });
        let thread = std::thread::Builder::new()
            .name("bluetooth-worker".to_string())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(run_worker(sink, snapshots, receiver, bus_address));
            })
            .ok();
        Self {
            handle: Some(handle),
            thread,
        }
    }

    pub fn handle(&self) -> Option<Arc<BluetoothHandle>> {
        self.handle.as_ref().map(Arc::clone)
    }
}

impl Drop for BluetoothWorker {
    fn drop(&mut self) {
        // Every sender has to be gone before the loop can end: this one first,
        // then the supervisor's clone, which the field order guarantees.
        self.handle.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The per-device busy guard, mirrored into the snapshot's `pending`.
pub fn begin_operation(
    state: &mut BluetoothState,
    active: &mut BTreeMap<String, BluetoothOp>,
    device_path: &str,
    op: BluetoothOp,
) -> bool {
    if active.contains_key(device_path) {
        return false;
    }
    active.insert(device_path.to_string(), op);
    state.set_pending(device_path, op);
    true
}

pub fn finish_operation(
    state: &mut BluetoothState,
    active: &mut BTreeMap<String, BluetoothOp>,
    device_path: &str,
) {
    active.remove(device_path);
    state.clear_pending(device_path);
}

/// The agent serves exactly the device that is currently pairing. Everything
/// else is refused with `org.bluez.Error.Rejected` instead of hanging.
pub fn agent_device_allowed(active: &Option<String>, device_path: &str) -> bool {
    matches!(active, Some(active) if active == device_path)
}

/// The rejected error every non-pairing agent request carries.
pub fn agent_rejected() -> &'static str {
    "org.bluez.Error.Rejected"
}

async fn connect_bus(bus_address: Option<&str>) -> Result<zbus::Connection, String> {
    match bus_address {
        Some(address) => zbus::connection::Builder::address(address)
            .map_err(|error| bus_error_text(&error))?
            .build()
            .await
            .map_err(|error| bus_error_text(&error)),
        None => zbus::Connection::system()
            .await
            .map_err(|error| bus_error_text(&error)),
    }
}

async fn run_worker<S: SnapshotSink>(
    sink: S,
    snapshots: Arc<RwLock<Arc<BluetoothSnapshot>>>,
    mut commands: mpsc::Receiver<BluetoothCommand>,
    bus_address: Option<String>,
) {
    let connection =
        match tokio::time::timeout(DBUS_TIMEOUT, connect_bus(bus_address.as_deref())).await {
            Ok(Ok(connection)) => connection,
            _ => {
                // Without a bus there is nothing to serve: keep draining so the
                // senders see a running worker, and publish nothing.
                while commands.recv().await.is_some() {}
                return;
            }
        };

    let mut worker = Worker {
        state: BluetoothState::new(),
        connection,
        sink,
        snapshots,
        sequence: 0,
        active: BTreeMap::new(),
        pairing_enabled: false,
        agent_registered: Arc::new(Mutex::new(false)),
        startup_state_cleared: false,
        discovering: false,
        adapter: None,
        active_pairing: Arc::new(Mutex::new(None)),
        canceled_pairing: Arc::new(Mutex::new(None)),
    };
    // The stream is created before the match rules: a signal emitted between
    // `AddMatch` and the first poll (bluetoothd announcing a device right after
    // the enumeration) must not be dropped on the floor.
    let mut signals = Signals::new(&worker.connection);

    worker.publish();
    if let Err(error) = Signals::add_matches(&worker.connection).await {
        worker.set_error(&error);
    }
    if let Err(error) = worker.attach_agent().await {
        worker.set_error(&error);
    }
    worker.enumerate().await;

    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else { break };
                worker.handle_command(command).await;
            }
            message = signals.next() => {
                if let Some(message) = message {
                    worker.handle_signal(message).await;
                }
            }
        }
    }

    worker.shutdown().await;
}

/// A tiny stream adapter so the worker does not depend on `futures-util`.
struct Signals {
    stream: zbus::MessageStream,
}

impl Signals {
    /// The four broadcast signals the worker consumes. Without these the daemon
    /// never delivers them to this connection.
    const MATCHES: [&'static str; 4] = [
        "type='signal',sender='org.bluez',path='/',interface='org.freedesktop.DBus.ObjectManager',member='InterfacesAdded'",
        "type='signal',sender='org.bluez',path='/',interface='org.freedesktop.DBus.ObjectManager',member='InterfacesRemoved'",
        "type='signal',sender='org.bluez',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'",
        "type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.bluez'",
    ];

    async fn add_matches(connection: &zbus::Connection) -> Result<(), String> {
        let proxy = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::Proxy::new(
                connection,
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
            ),
        )
        .await
        .map_err(|_| "the bus did not answer".to_string())?
        .map_err(|error| describe_bus_error(&error))?;
        for rule in Self::MATCHES {
            tokio::time::timeout(DBUS_TIMEOUT, proxy.call_method("AddMatch", &(rule,)))
                .await
                .map_err(|_| "the bus did not answer".to_string())?
                .map_err(|error| describe_bus_error(&error))?;
        }
        Ok(())
    }

    fn new(connection: &zbus::Connection) -> Self {
        Self {
            stream: zbus::MessageStream::from(connection),
        }
    }

    async fn next(&mut self) -> Option<zbus::Message> {
        let item =
            std::future::poll_fn(|context| Pin::new(&mut self.stream).poll_next(context)).await;
        match item {
            Some(Ok(message)) => Some(message),
            _ => None,
        }
    }
}

use zbus::export::futures_core::Stream;

struct Worker<S: SnapshotSink> {
    state: BluetoothState,
    connection: zbus::Connection,
    sink: S,
    snapshots: Arc<RwLock<Arc<BluetoothSnapshot>>>,
    sequence: u64,
    active: BTreeMap<String, BluetoothOp>,
    pairing_enabled: bool,
    agent_registered: Arc<Mutex<bool>>,
    startup_state_cleared: bool,
    discovering: bool,
    adapter: Option<String>,
    active_pairing: Arc<Mutex<Option<String>>>,
    canceled_pairing: Arc<Mutex<Option<String>>>,
}

impl<S: SnapshotSink> Worker<S> {
    fn publish(&mut self) {
        self.sequence += 1;
        let snapshot = Arc::new(self.state.to_snapshot(self.sequence));
        // The actions read these back from the published snapshot, exactly as
        // the frontend's manager does.
        self.adapter = (!snapshot.adapter_path.is_empty()).then(|| snapshot.adapter_path.clone());
        self.discovering = snapshot.discovering;
        if let Ok(mut guard) = self.snapshots.write() {
            *guard = Arc::clone(&snapshot);
        }
        self.sink.publish((*snapshot).clone());
    }

    fn set_error(&mut self, error: &str) {
        self.state.set_last_error(error);
        self.publish();
    }

    async fn call(&self, path: &str, interface: &str, method: &str) -> Result<(), String> {
        let proxy = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::Proxy::new(&self.connection, BLUEZ_SERVICE, path, interface),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        tokio::time::timeout(DBUS_TIMEOUT, proxy.call_method(method, &()))
            .await
            .map_err(|_| "the Bluetooth service did not answer".to_string())?
            .map(|_| ())
            .map_err(|error| bus_error_text(&error))
    }

    async fn call_path(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        argument: &str,
    ) -> Result<(), String> {
        let proxy = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::Proxy::new(&self.connection, BLUEZ_SERVICE, path, interface),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        let object = zvariant::ObjectPath::try_from(argument)
            .map_err(|_| format!("invalid device path {argument}"))?;
        tokio::time::timeout(DBUS_TIMEOUT, proxy.call_method(method, &(object,)))
            .await
            .map_err(|_| "the Bluetooth service did not answer".to_string())?
            .map(|_| ())
            .map_err(|error| bus_error_text(&error))
    }

    async fn set_adapter_property(
        &self,
        name: &str,
        value: BluetoothPropertyValue,
    ) -> Result<(), String> {
        let Some(adapter) = self.adapter.clone() else {
            return Err("there is no Bluetooth adapter".to_string());
        };
        let properties = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::fdo::PropertiesProxy::builder(&self.connection)
                .destination(BLUEZ_SERVICE)
                .map_err(|error| bus_error_text(&error))?
                .path(adapter.as_str())
                .map_err(|error| bus_error_text(&error))?
                .build(),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        let interface = zbus::names::InterfaceName::try_from(ADAPTER_INTERFACE)
            .map_err(|error| bus_error_text(&error))?;
        let value = property_to_value(&value);
        tokio::time::timeout(DBUS_TIMEOUT, properties.set(interface, name, value))
            .await
            .map_err(|_| "the Bluetooth service did not answer".to_string())?
            .map_err(|error| bus_error_text(&error))
    }

    /// `GetManagedObjects` gives the state its initial contents.
    async fn enumerate(&mut self) {
        match self.get_managed_objects().await {
            Ok(objects) => {
                self.state.set_managed_objects(&objects);
                self.publish();
                if !self.startup_state_cleared && self.adapter.is_some() {
                    // bluetoothd may have been left pairable by a previous run.
                    if let Err(error) = self
                        .set_adapter_property("Pairable", value_bool(false))
                        .await
                    {
                        log_event("bluetooth-pairable-reset", &error);
                    }
                    self.startup_state_cleared = true;
                }
                self.register_agent_if_needed().await;
            }
            Err(error) => self.set_error(&error),
        }
    }

    async fn get_managed_objects(
        &self,
    ) -> Result<crate::bluetooth::state::BluetoothObjectMap, String> {
        let manager = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::fdo::ObjectManagerProxy::builder(&self.connection)
                .destination(BLUEZ_SERVICE)
                .map_err(|error| bus_error_text(&error))?
                .path(OBJECT_MANAGER_PATH)
                .map_err(|error| bus_error_text(&error))?
                .build(),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        let objects = tokio::time::timeout(DBUS_TIMEOUT, manager.get_managed_objects())
            .await
            .map_err(|_| "the Bluetooth service did not answer".to_string())?
            .map_err(|error| bus_error_text(&error))?;
        Ok(convert_objects(objects))
    }

    async fn attach_agent(&mut self) -> Result<(), String> {
        let agent = BluetoothAgent {
            active: Arc::clone(&self.active_pairing),
            canceled: Arc::clone(&self.canceled_pairing),
            registered: Arc::clone(&self.agent_registered),
        };
        tokio::time::timeout(
            DBUS_TIMEOUT,
            self.connection.object_server().at(AGENT_PATH, agent),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        Ok(())
    }

    async fn register_agent_if_needed(&mut self) {
        if self.pairing_enabled && self.adapter.is_some() && !self.is_agent_registered() {
            self.register_agent().await;
        }
    }

    fn is_agent_registered(&self) -> bool {
        self.agent_registered
            .lock()
            .map(|registered| *registered)
            .unwrap_or(false)
    }

    fn set_agent_registered(&self, registered: bool) {
        if let Ok(mut guard) = self.agent_registered.lock() {
            *guard = registered;
        }
    }

    async fn register_agent(&mut self) {
        if self.is_agent_registered() {
            return;
        }
        let path = zvariant::ObjectPath::try_from(AGENT_PATH).expect("agent path is valid");
        let capability = AGENT_CAPABILITY;
        let result = tokio::time::timeout(DBUS_TIMEOUT, async {
            let manager = zbus::Proxy::new(
                &self.connection,
                BLUEZ_SERVICE,
                AGENT_MANAGER_PATH,
                AGENT_MANAGER_INTERFACE,
            )
            .await?;
            manager
                .call_method("RegisterAgent", &(path.clone(), capability))
                .await?;
            manager.call_method("RequestDefaultAgent", &(path,)).await?;
            Ok::<(), zbus::Error>(())
        })
        .await;
        match result {
            Ok(Ok(())) => {
                self.set_agent_registered(true);
                if let Err(error) = self
                    .set_adapter_property(
                        "PairableTimeout",
                        value_unsigned(PAIRABLE_TIMEOUT as u64),
                    )
                    .await
                {
                    log_event("bluetooth-pairable-timeout", &error);
                }
                if let Err(error) = self
                    .set_adapter_property("Pairable", value_bool(true))
                    .await
                {
                    log_event("bluetooth-pairable-on", &error);
                }
            }
            Ok(Err(error)) => self.set_error(&describe_bus_error(&error)),
            Err(_) => self.set_error("the Bluetooth service did not answer"),
        }
    }

    async fn unregister_agent(&mut self) {
        if !self.is_agent_registered() {
            return;
        }
        let result = tokio::time::timeout(DBUS_TIMEOUT, async {
            let manager = zbus::Proxy::new(
                &self.connection,
                BLUEZ_SERVICE,
                AGENT_MANAGER_PATH,
                AGENT_MANAGER_INTERFACE,
            )
            .await?;
            let path = zvariant::ObjectPath::try_from(AGENT_PATH)?;
            manager.call_method("UnregisterAgent", &(path,)).await?;
            Ok::<(), zbus::Error>(())
        })
        .await;
        if let Ok(Err(error)) = result {
            log_event("bluetooth-agent-unregister", &describe_bus_error(&error));
        }
        self.set_agent_registered(false);
        if let Err(error) = self
            .set_adapter_property("Pairable", value_bool(false))
            .await
        {
            log_event("bluetooth-pairable-off", &error);
        }
    }

    async fn handle_command(&mut self, command: BluetoothCommand) {
        match command {
            BluetoothCommand::SetPowered(powered) => {
                if let Err(error) = self
                    .set_adapter_property("Powered", value_bool(powered))
                    .await
                {
                    self.set_error(&error);
                }
            }
            BluetoothCommand::StartDiscovery => self.start_discovery().await,
            BluetoothCommand::StopDiscovery => self.stop_discovery().await,
            BluetoothCommand::Pair(path) => self.pair(&path).await,
            BluetoothCommand::Connect(path) => self.connect(&path).await,
            BluetoothCommand::Disconnect(path) => self.disconnect(&path).await,
            BluetoothCommand::Forget(path) => self.forget(&path).await,
            BluetoothCommand::SetPairingEnabled(enabled) => {
                self.pairing_enabled = enabled;
                if enabled {
                    self.register_agent_if_needed().await;
                } else {
                    self.unregister_agent().await;
                }
            }
        }
    }

    async fn start_discovery(&mut self) {
        if self.adapter.is_none() {
            return;
        }
        if self.pairing_enabled {
            if let Err(error) = self
                .set_adapter_property("Pairable", value_bool(true))
                .await
            {
                log_event("bluetooth-pairable-on", &error);
            }
        }
        if let Err(error) = self.set_discovery_filter().await {
            self.set_error(&error);
            return;
        }
        let Some(adapter) = self.adapter.clone() else {
            return;
        };
        if let Err(error) = self
            .call(&adapter, ADAPTER_INTERFACE, "StartDiscovery")
            .await
        {
            self.set_error(&error);
        }
    }

    async fn set_discovery_filter(&mut self) -> Result<(), String> {
        let Some(adapter) = self.adapter.clone() else {
            return Err("there is no Bluetooth adapter".to_string());
        };
        let proxy = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::Proxy::new(
                &self.connection,
                BLUEZ_SERVICE,
                adapter.as_str(),
                ADAPTER_INTERFACE,
            ),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        let mut filter: BTreeMap<String, zvariant::Value<'_>> = BTreeMap::new();
        filter.insert("Transport".to_string(), zvariant::Value::from("auto"));
        filter.insert("DuplicateData".to_string(), zvariant::Value::from(false));
        tokio::time::timeout(
            DBUS_TIMEOUT,
            proxy.call_method("SetDiscoveryFilter", &(filter,)),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map(|_| ())
        .map_err(|error| bus_error_text(&error))
    }

    async fn stop_discovery(&mut self) {
        let Some(adapter) = self.adapter.clone() else {
            return;
        };
        if let Err(error) = self
            .call(&adapter, ADAPTER_INTERFACE, "StopDiscovery")
            .await
        {
            // Stopping a scan that is not running is not a failure worth showing.
            log_event("bluetooth-stop-discovery", &error);
        }
    }

    async fn pair(&mut self, device_path: &str) {
        if !begin_operation(
            &mut self.state,
            &mut self.active,
            device_path,
            BluetoothOp::Pairing,
        ) {
            return;
        }
        self.publish();
        if let Ok(mut active) = self.active_pairing.lock() {
            *active = Some(device_path.to_string());
        }
        if let Ok(mut canceled) = self.canceled_pairing.lock() {
            *canceled = None;
        }

        if self.pairing_enabled {
            if let Err(error) = self
                .set_adapter_property("Pairable", value_bool(true))
                .await
            {
                log_event("bluetooth-pairable-on", &error);
            }
        }
        if self.discovering {
            // Best effort: discovery may already be stopped.
            if let Some(adapter) = self.adapter.clone() {
                let _ = self
                    .call(&adapter, ADAPTER_INTERFACE, "StopDiscovery")
                    .await;
            }
        }

        let mut failure: Option<String> = None;
        if let Err(error) = self
            .set_device_property(device_path, "Trusted", value_bool(true))
            .await
        {
            failure = Some(error);
        } else if let Err(error) = self.call(device_path, DEVICE_INTERFACE, "Pair").await {
            failure = Some(error);
        }

        if let Ok(mut canceled) = self.canceled_pairing.lock() {
            if canceled.as_deref() == Some(device_path) {
                failure = Some("The pairing was canceled".to_string());
                *canceled = None;
            }
        }

        match failure {
            Some(error) => {
                self.set_error(&error);
                // The error is reported first; the cleanup is quiet.
                if let Some(adapter) = self.adapter.clone() {
                    let _ = self
                        .call_path(&adapter, ADAPTER_INTERFACE, "RemoveDevice", device_path)
                        .await;
                    log_event("bluetooth-remove-device", device_path);
                }
            }
            None => self.publish(),
        }

        if let Ok(mut active) = self.active_pairing.lock() {
            *active = None;
        }
        finish_operation(&mut self.state, &mut self.active, device_path);
        self.publish();
    }

    async fn set_device_property(
        &self,
        device_path: &str,
        name: &str,
        value: BluetoothPropertyValue,
    ) -> Result<(), String> {
        let properties = tokio::time::timeout(
            DBUS_TIMEOUT,
            zbus::fdo::PropertiesProxy::builder(&self.connection)
                .destination(BLUEZ_SERVICE)
                .map_err(|error| bus_error_text(&error))?
                .path(device_path)
                .map_err(|error| bus_error_text(&error))?
                .build(),
        )
        .await
        .map_err(|_| "the Bluetooth service did not answer".to_string())?
        .map_err(|error| bus_error_text(&error))?;
        let interface = zbus::names::InterfaceName::try_from(DEVICE_INTERFACE)
            .map_err(|error| bus_error_text(&error))?;
        let value = property_to_value(&value);
        tokio::time::timeout(DBUS_TIMEOUT, properties.set(interface, name, value))
            .await
            .map_err(|_| "the Bluetooth service did not answer".to_string())?
            .map_err(|error| bus_error_text(&error))
    }

    async fn connect(&mut self, device_path: &str) {
        if !begin_operation(
            &mut self.state,
            &mut self.active,
            device_path,
            BluetoothOp::Connecting,
        ) {
            return;
        }
        self.publish();
        if self.discovering {
            if let Some(adapter) = self.adapter.clone() {
                let _ = self
                    .call(&adapter, ADAPTER_INTERFACE, "StopDiscovery")
                    .await;
            }
        }
        let result = self.call(device_path, DEVICE_INTERFACE, "Connect").await;
        if let Err(error) = result {
            self.set_error(&error);
        }
        finish_operation(&mut self.state, &mut self.active, device_path);
        self.publish();
    }

    async fn disconnect(&mut self, device_path: &str) {
        if !begin_operation(
            &mut self.state,
            &mut self.active,
            device_path,
            BluetoothOp::Disconnecting,
        ) {
            return;
        }
        self.publish();
        if let Err(error) = self.call(device_path, DEVICE_INTERFACE, "Disconnect").await {
            self.set_error(&error);
        }
        finish_operation(&mut self.state, &mut self.active, device_path);
        self.publish();
    }

    async fn forget(&mut self, device_path: &str) {
        if !begin_operation(
            &mut self.state,
            &mut self.active,
            device_path,
            BluetoothOp::Removing,
        ) {
            return;
        }
        self.publish();
        let Some(adapter) = self.adapter.clone() else {
            finish_operation(&mut self.state, &mut self.active, device_path);
            return;
        };
        if let Err(error) = self
            .call_path(&adapter, ADAPTER_INTERFACE, "RemoveDevice", device_path)
            .await
        {
            self.set_error(&error);
        }
        log_event("bluetooth-remove-device", device_path);
        finish_operation(&mut self.state, &mut self.active, device_path);
        self.publish();
    }

    async fn handle_signal(&mut self, message: zbus::Message) {
        let Some(interface) = message.header().interface().map(|name| name.to_string()) else {
            return;
        };
        let Some(member) = message.header().member().map(|name| name.to_string()) else {
            return;
        };
        match (interface.as_str(), member.as_str()) {
            ("org.freedesktop.DBus.ObjectManager", "InterfacesAdded") => {
                if let Ok((path, interfaces)) = message.body().deserialize::<(
                    zvariant::OwnedObjectPath,
                    std::collections::HashMap<
                        String,
                        std::collections::HashMap<String, zvariant::OwnedValue>,
                    >,
                )>() {
                    let interfaces = convert_interfaces(interfaces);
                    self.state
                        .apply_interfaces_added(path.as_str(), &interfaces);
                    self.publish();
                    if !self.startup_state_cleared && self.adapter.is_some() {
                        if let Err(error) = self
                            .set_adapter_property("Pairable", value_bool(false))
                            .await
                        {
                            log_event("bluetooth-pairable-reset", &error);
                        }
                        self.startup_state_cleared = true;
                    }
                    self.register_agent_if_needed().await;
                }
            }
            ("org.freedesktop.DBus.ObjectManager", "InterfacesRemoved") => {
                if let Ok((path, interfaces)) = message
                    .body()
                    .deserialize::<(zvariant::OwnedObjectPath, Vec<String>)>()
                {
                    self.state
                        .apply_interfaces_removed(path.as_str(), &interfaces);
                    if self.adapter.as_deref() == Some(path.as_str()) {
                        self.adapter = None;
                    }
                    log_event("bluetooth-interfaces-removed", path.as_str());
                    self.publish();
                }
            }
            ("org.freedesktop.DBus.Properties", "PropertiesChanged") => {
                let path = message.header().path().map(|path| path.to_string());
                if let (Some(path), Some((interface, changed, invalidated))) =
                    (path, parse_properties_changed(&message))
                {
                    self.state
                        .apply_properties_changed(&path, &interface, &changed, &invalidated);
                    self.note_device_transitions(&path, &interface, &changed);
                    self.publish();
                }
            }
            ("org.freedesktop.DBus", "NameOwnerChanged") => {
                if let Ok((name, _old, new_owner)) =
                    message.body().deserialize::<(String, String, String)>()
                {
                    if name == BLUEZ_SERVICE {
                        self.handle_owner_changed(&new_owner).await;
                    }
                }
            }
            _ => {}
        }
    }

    fn note_device_transitions(&self, path: &str, interface: &str, changed: &BluetoothProperties) {
        if interface != DEVICE_INTERFACE {
            return;
        }
        for (name, value) in changed {
            if !matches!(name.as_str(), "Paired" | "Trusted") {
                continue;
            }
            if matches!(value, BluetoothPropertyValue::Bool(false)) {
                log_event("bluetooth-device-flag-cleared", &format!("{path} {name}"));
            }
        }
    }

    async fn handle_owner_changed(&mut self, new_owner: &str) {
        self.set_agent_registered(false);
        if new_owner.is_empty() {
            self.active.clear();
            self.state = BluetoothState::new();
            self.adapter = None;
            self.discovering = false;
            self.publish();
            return;
        }
        self.enumerate().await;
        self.register_agent_if_needed().await;
    }

    async fn shutdown(&mut self) {
        // A frontend that crashed must not leave the adapter inquiring or
        // pairable, and a half-paired device is removed quietly.
        let pairing: Vec<String> = self
            .active
            .iter()
            .filter(|(_, op)| **op == BluetoothOp::Pairing)
            .map(|(path, _)| path.clone())
            .collect();
        for path in pairing {
            if let Some(adapter) = self.adapter.clone() {
                let _ = self
                    .call_path(&adapter, ADAPTER_INTERFACE, "RemoveDevice", &path)
                    .await;
            }
        }
        self.active.clear();
        self.state.clear();
        self.publish();
    }
}

struct BluetoothAgent {
    active: Arc<Mutex<Option<String>>>,
    canceled: Arc<Mutex<Option<String>>>,
    registered: Arc<Mutex<bool>>,
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.bluez.Error")]
enum AgentError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Rejected(String),
}

impl BluetoothAgent {
    fn guard(&self, device: &zvariant::ObjectPath<'_>) -> Result<(), AgentError> {
        let active = self
            .active
            .lock()
            .map_err(|_| AgentError::Rejected("the agent state is unavailable".to_string()))?;
        if agent_device_allowed(&active, device.as_str()) {
            Ok(())
        } else {
            Err(AgentError::Rejected(format!(
                "{} is not pairing",
                device.as_str()
            )))
        }
    }
}

#[zbus::interface(name = "org.bluez.Agent1")]
impl BluetoothAgent {
    async fn request_pin_code(
        &self,
        device: zvariant::ObjectPath<'_>,
    ) -> Result<String, AgentError> {
        self.guard(&device)?;
        Ok("0000".to_string())
    }

    async fn request_confirmation(
        &self,
        device: zvariant::ObjectPath<'_>,
        _passkey: u32,
    ) -> Result<(), AgentError> {
        self.guard(&device)
    }

    async fn authorize_service(
        &self,
        device: zvariant::ObjectPath<'_>,
        _uuid: String,
    ) -> Result<(), AgentError> {
        self.guard(&device)
    }

    async fn request_passkey(&self, _device: zvariant::ObjectPath<'_>) -> Result<u32, AgentError> {
        // Nothing can be typed on a game controller.
        Err(AgentError::Rejected(agent_rejected().to_string()))
    }

    async fn request_authorization(
        &self,
        _device: zvariant::ObjectPath<'_>,
    ) -> Result<(), AgentError> {
        Err(AgentError::Rejected(agent_rejected().to_string()))
    }

    async fn cancel(&self) -> Result<(), AgentError> {
        if let Ok(mut active) = self.active.lock() {
            if let Some(path) = active.take() {
                // The worker turns this into "The pairing was canceled".
                if let Ok(mut canceled) = self.canceled.lock() {
                    *canceled = Some(path);
                }
            }
        }
        Ok(())
    }

    async fn release(&self) -> Result<(), AgentError> {
        if let Ok(mut active) = self.active.lock() {
            *active = None;
        }
        if let Ok(mut registered) = self.registered.lock() {
            *registered = false;
        }
        log_event("bluetooth-agent-release", "the agent was released");
        Ok(())
    }
}

/// The factory-reset wipe against the system bus, or against an explicit
/// address (used by the integration tests' private bus). A missing service is
/// an empty set; any other error is returned so a factory reset fails closed
/// before touching profile data.
pub fn clear_all_devices_at(bus_address: Option<&str>, timeout: Duration) -> Result<(), String> {
    let address = bus_address.map(|address| address.to_string());
    let (sender, receiver) = std::sync::mpsc::channel::<Result<(), String>>();
    let worker = std::thread::Builder::new()
        .name("bluetooth-clear".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = sender.send(Err(error.to_string()));
                    return;
                }
            };
            let result = runtime.block_on(clear_all_devices_async(address.as_deref(), timeout));
            let _ = sender.send(result);
        });
    let Ok(worker) = worker else {
        return Err("cannot start the Bluetooth cleanup".to_string());
    };
    let result = match receiver.recv_timeout(timeout) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err("the Bluetooth service did not answer within the cleanup timeout".to_string())
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("the Bluetooth cleanup failed".to_string())
        }
    };
    if result.is_err() {
        // The thread may still be blocked on a hung bus; nothing waits for it.
        drop(worker);
        return result;
    }
    let _ = worker.join();
    result
}

async fn clear_all_devices_async(
    bus_address: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let connection = match tokio::time::timeout(timeout, connect_bus(bus_address)).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) if is_missing_service(&error) => return Ok(()),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("the Bluetooth service did not answer".to_string()),
    };
    let manager = match tokio::time::timeout(
        timeout,
        zbus::fdo::ObjectManagerProxy::builder(&connection)
            .destination(BLUEZ_SERVICE)
            .map_err(|error| bus_error_text(&error))?
            .path(OBJECT_MANAGER_PATH)
            .map_err(|error| bus_error_text(&error))?
            .build(),
    )
    .await
    {
        Ok(Ok(manager)) => manager,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(describe_bus_error(&error)),
        Err(_) => return Err("the Bluetooth service did not answer".to_string()),
    };
    let objects = match tokio::time::timeout(timeout, manager.get_managed_objects()).await {
        Ok(Ok(objects)) => objects,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(describe_fdo_error(&error)),
        Err(_) => return Err("the Bluetooth service did not answer".to_string()),
    };

    for (adapter_path, device_path) in removable_devices(&objects) {
        match tokio::time::timeout(
            timeout,
            remove_device(&connection, &adapter_path, &device_path),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err("the Bluetooth service did not answer".to_string()),
        }
    }
    Ok(())
}

/// The `(adapter, device)` pairs a factory reset removes: every
/// `org.bluez.Device1` object under an adapter path. A child object of an
/// adapter that is not a device (a media control, an advertisement) is not a
/// device and is skipped.
fn removable_devices(objects: &ManagedObjects) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for (adapter_path, interfaces) in objects {
        if !interfaces.contains_key(ADAPTER_INTERFACE) {
            continue;
        }
        for (device_path, device_interfaces) in objects {
            if device_path.as_str() == adapter_path.as_str() {
                continue;
            }
            if !device_path
                .as_str()
                .starts_with(&format!("{adapter_path}/"))
            {
                continue;
            }
            if !device_interfaces.contains_key(DEVICE_INTERFACE) {
                continue;
            }
            pairs.push((
                adapter_path.as_str().to_string(),
                device_path.as_str().to_string(),
            ));
        }
    }
    pairs.sort();
    pairs
}

async fn remove_device(
    connection: &zbus::Connection,
    adapter_path: &str,
    device_path: &str,
) -> Result<(), String> {
    let proxy = zbus::Proxy::new(connection, BLUEZ_SERVICE, adapter_path, ADAPTER_INTERFACE)
        .await
        .map_err(|error| bus_error_text(&error))?;
    let object = zvariant::ObjectPath::try_from(device_path)
        .map_err(|_| format!("invalid device path {device_path}"))?;
    proxy
        .call_method("RemoveDevice", &(object,))
        .await
        .map(|_| ())
        .map_err(|error| bus_error_text(&error))
}

/// Anything the D-Bus stack returns is rendered through the canonical mapping
/// where it carries a D-Bus error name, and by its own text otherwise.
fn bus_error_text<E: BusErrorText>(error: &E) -> String {
    error.bus_error_text()
}

trait BusErrorText {
    fn bus_error_text(&self) -> String;
}

impl BusErrorText for zbus::Error {
    fn bus_error_text(&self) -> String {
        describe_bus_error(self)
    }
}

impl BusErrorText for zbus::fdo::Error {
    fn bus_error_text(&self) -> String {
        describe_fdo_error(self)
    }
}

impl BusErrorText for zvariant::Error {
    fn bus_error_text(&self) -> String {
        self.to_string()
    }
}

impl BusErrorText for zbus::names::Error {
    fn bus_error_text(&self) -> String {
        self.to_string()
    }
}

/// The user-facing text of a bus error. A D-Bus error name goes through the
/// canonical mapping so a caller sees the same text the frontend showed.
fn describe_bus_error(error: &zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, detail, _) => {
            describe_error(name.as_str(), detail.as_deref().unwrap_or(""))
        }
        other => other.to_string(),
    }
}

fn describe_fdo_error(error: &zbus::fdo::Error) -> String {
    match error {
        zbus::fdo::Error::ZBus(error) => describe_bus_error(error),
        other => other.to_string(),
    }
}

fn is_missing_service(message: &str) -> bool {
    message.contains("ServiceUnknown")
        || message.contains("does not exist")
        || message.contains("was not provided by any .service files")
        || message.contains("not activatable")
}

fn value_bool(value: bool) -> BluetoothPropertyValue {
    BluetoothPropertyValue::Bool(value)
}

fn value_unsigned(value: u64) -> BluetoothPropertyValue {
    BluetoothPropertyValue::Unsigned(value)
}

fn property_to_value(value: &BluetoothPropertyValue) -> zvariant::Value<'static> {
    match value {
        BluetoothPropertyValue::Bool(value) => zvariant::Value::from(*value),
        BluetoothPropertyValue::Signed(value) => zvariant::Value::from(*value),
        // The unsigned properties this worker writes (`PairableTimeout`) are
        // 32-bit in BlueZ's introspection data. The reduction keeps every
        // unsigned value as `u64`, so the wire type has to be narrowed back.
        BluetoothPropertyValue::Unsigned(value) => match u32::try_from(*value) {
            Ok(value) => zvariant::Value::from(value),
            Err(_) => zvariant::Value::from(*value),
        },
        BluetoothPropertyValue::Text(value) => zvariant::Value::from(value.clone()),
        BluetoothPropertyValue::TextList(values) => zvariant::Value::from(values.clone()),
    }
}

/// `org.freedesktop.DBus.Properties.PropertiesChanged` is `(sa{sv}as)`.
fn parse_properties_changed(
    message: &zbus::Message,
) -> Option<(String, BluetoothProperties, Vec<String>)> {
    let (interface, changed, invalidated) = message
        .body()
        .deserialize::<(
            String,
            std::collections::HashMap<String, zvariant::OwnedValue>,
            Vec<String>,
        )>()
        .ok()?;
    let mut properties = BluetoothProperties::new();
    for (name, value) in changed {
        if let Some(value) = convert_value(&value) {
            properties.insert(name, value);
        }
    }
    Some((interface, properties, invalidated))
}

fn convert_interfaces(
    interfaces: std::collections::HashMap<
        String,
        std::collections::HashMap<String, zvariant::OwnedValue>,
    >,
) -> crate::bluetooth::state::BluetoothInterfaces {
    let mut converted = crate::bluetooth::state::BluetoothInterfaces::new();
    for (name, properties) in interfaces {
        let mut values: BluetoothProperties = BTreeMap::new();
        for (property, value) in properties {
            if let Some(value) = convert_value(&value) {
                values.insert(property, value);
            }
        }
        converted.insert(name, values);
    }
    converted
}

/// The `GetManagedObjects` reply as zbus hands it over.
type ManagedObjects = std::collections::HashMap<
    zvariant::OwnedObjectPath,
    std::collections::HashMap<
        zbus::names::OwnedInterfaceName,
        std::collections::HashMap<String, zvariant::OwnedValue>,
    >,
>;

fn convert_objects(objects: ManagedObjects) -> crate::bluetooth::state::BluetoothObjectMap {
    let mut result = crate::bluetooth::state::BluetoothObjectMap::new();
    for (path, interfaces) in objects {
        let mut converted: crate::bluetooth::state::BluetoothInterfaces = BTreeMap::new();
        for (name, properties) in interfaces {
            let mut values: BluetoothProperties = BTreeMap::new();
            for (property, value) in properties {
                if let Some(value) = convert_value(&value) {
                    values.insert(property, value);
                }
            }
            converted.insert(name.as_str().to_string(), values);
        }
        result.insert(path.as_str().to_string(), converted);
    }
    result
}

fn convert_value(value: &zvariant::Value<'_>) -> Option<BluetoothPropertyValue> {
    match value {
        zvariant::Value::Bool(value) => Some(BluetoothPropertyValue::Bool(*value)),
        // `org.bluez.Battery1.Percentage` is a byte; the frontend reads `y`
        // into the unsigned branch, and without this the snapshot would always
        // report a zero battery.
        zvariant::Value::U8(value) => Some(BluetoothPropertyValue::Unsigned(*value as u64)),
        zvariant::Value::I16(value) => Some(BluetoothPropertyValue::Signed(*value as i64)),
        zvariant::Value::I32(value) => Some(BluetoothPropertyValue::Signed(*value as i64)),
        zvariant::Value::I64(value) => Some(BluetoothPropertyValue::Signed(*value)),
        zvariant::Value::U16(value) => Some(BluetoothPropertyValue::Unsigned(*value as u64)),
        zvariant::Value::U32(value) => Some(BluetoothPropertyValue::Unsigned(*value as u64)),
        zvariant::Value::U64(value) => Some(BluetoothPropertyValue::Unsigned(*value)),
        zvariant::Value::Str(value) => {
            Some(BluetoothPropertyValue::Text(value.as_str().to_string()))
        }
        zvariant::Value::ObjectPath(value) => {
            Some(BluetoothPropertyValue::Text(value.as_str().to_string()))
        }
        zvariant::Value::Array(values) => {
            let mut strings = Vec::new();
            for value in values.iter() {
                match value {
                    zvariant::Value::Str(value) => strings.push(value.as_str().to_string()),
                    _ => return None,
                }
            }
            Some(BluetoothPropertyValue::TextList(strings))
        }
        _ => None,
    }
}

/// The hardware half of a child-exit cleanup: stop a scan the dead frontend
/// started and close pairing again. The published snapshot decides whether a
/// stop is worth sending, so an idle adapter gets no redundant command.
pub fn cleanup_child_hardware(control: &dyn BluetoothControl) {
    let snapshot = control.snapshot();
    if snapshot.discovering {
        let _ = control.try_command(BluetoothCommand::StopDiscovery);
    }
    let _ = control.try_command(BluetoothCommand::SetPairingEnabled(false));
}

/// The snapshot of a device in the given operation, for diagnostics.
pub fn device_in_operation(snapshot: &BluetoothSnapshot, op: BluetoothOp) -> Vec<BluetoothDevice> {
    snapshot
        .devices
        .iter()
        .filter(|device| device.pending == op)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bluetooth::state::BATTERY_INTERFACE;

    #[test]
    fn the_agent_serves_only_the_device_that_is_pairing() {
        let pairing = Some("/org/bluez/hci0/dev_AA".to_string());
        assert!(!agent_device_allowed(&None, "/org/bluez/hci0/dev_AA"));
        assert!(agent_device_allowed(&pairing, "/org/bluez/hci0/dev_AA"));
        assert!(!agent_device_allowed(&pairing, "/org/bluez/hci0/dev_BB"));
        assert_eq!(agent_rejected(), "org.bluez.Error.Rejected");
    }

    #[test]
    fn the_busy_guard_rejects_a_duplicate_operation() {
        let mut state = BluetoothState::new();
        let mut active = BTreeMap::new();
        let path = "/org/bluez/hci0/dev_AA";

        assert!(begin_operation(
            &mut state,
            &mut active,
            path,
            BluetoothOp::Pairing
        ));
        assert!(!begin_operation(
            &mut state,
            &mut active,
            path,
            BluetoothOp::Connecting
        ));
        assert_eq!(active.get(path), Some(&BluetoothOp::Pairing));

        finish_operation(&mut state, &mut active, path);
        assert!(active.is_empty());
        assert!(begin_operation(
            &mut state,
            &mut active,
            path,
            BluetoothOp::Connecting
        ));
    }

    #[test]
    fn a_full_command_queue_is_refused_instead_of_blocking() {
        let (commands, receiver) = mpsc::channel(1);
        let handle = BluetoothHandle {
            commands,
            snapshots: Arc::new(RwLock::new(Arc::new(BluetoothSnapshot::default()))),
        };
        handle
            .try_command(BluetoothCommand::StartDiscovery)
            .expect("the first command fits");
        let error = handle
            .try_command(BluetoothCommand::StopDiscovery)
            .expect_err("a full queue must be refused");
        assert!(error.contains("queue is full"), "{error}");
        drop(receiver);

        let (commands, receiver) = mpsc::channel(1);
        let closed = BluetoothHandle {
            commands,
            snapshots: Arc::new(RwLock::new(Arc::new(BluetoothSnapshot::default()))),
        };
        drop(receiver);
        let error = closed
            .try_command(BluetoothCommand::StartDiscovery)
            .expect_err("a stopped worker must be refused");
        assert!(error.contains("not running"), "{error}");
    }

    #[test]
    fn properties_changed_signals_are_parsed() {
        let mut changed: std::collections::HashMap<String, zvariant::OwnedValue> =
            std::collections::HashMap::new();
        changed.insert(
            "Connected".to_string(),
            zvariant::Value::from(true).try_to_owned().expect("owned"),
        );
        changed.insert(
            "RSSI".to_string(),
            zvariant::Value::from(-33i16).try_to_owned().expect("owned"),
        );
        let message = zbus::Message::signal(
            "/org/bluez/hci0/dev_AA",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("builder")
        .build(&("org.bluez.Device1", changed, vec!["Alias".to_string()]))
        .expect("message");

        let (interface, properties, invalidated) =
            parse_properties_changed(&message).expect("the (sa{sv}as) body parses");
        assert_eq!(interface, "org.bluez.Device1");
        assert_eq!(
            properties.get("Connected"),
            Some(&BluetoothPropertyValue::Bool(true))
        );
        assert_eq!(
            properties.get("RSSI"),
            Some(&BluetoothPropertyValue::Signed(-33))
        );
        assert_eq!(invalidated, vec!["Alias".to_string()]);
    }

    #[test]
    fn method_errors_use_the_canonical_text() {
        let message = zbus::Message::signal("/a", "org.example.Interface", "Changed")
            .expect("builder")
            .build(&())
            .expect("message");
        let name =
            zbus::names::OwnedErrorName::try_from("org.bluez.Error.NotReady").expect("error name");
        let error = zbus::Error::MethodError(name, Some("adapter off".to_string()), message);
        assert_eq!(
            describe_bus_error(&error),
            "The Bluetooth adapter is not ready: adapter off"
        );

        let message = zbus::Message::signal("/a", "org.example.Interface", "Changed")
            .expect("builder")
            .build(&())
            .expect("message");
        let name =
            zbus::names::OwnedErrorName::try_from("org.bluez.Error.Failed").expect("error name");
        let failed = zbus::Error::MethodError(
            name,
            Some("br-connection-profile-unavailable".to_string()),
            message,
        );
        assert_eq!(
            describe_bus_error(&failed),
            "br-connection-profile-unavailable",
            "org.bluez.Error.Failed prefers the reason"
        );
    }

    #[test]
    fn only_device_objects_are_removed_by_the_factory_reset() {
        fn object(
            interfaces: &[&str],
        ) -> std::collections::HashMap<
            zbus::names::OwnedInterfaceName,
            std::collections::HashMap<String, zvariant::OwnedValue>,
        > {
            interfaces
                .iter()
                .map(|name| {
                    (
                        zbus::names::OwnedInterfaceName::try_from(*name).expect("interface"),
                        std::collections::HashMap::new(),
                    )
                })
                .collect()
        }

        let mut objects: ManagedObjects = std::collections::HashMap::new();
        for (path, interfaces) in [
            ("/org/bluez/hci0", &[ADAPTER_INTERFACE][..]),
            ("/org/bluez/hci0/dev_AA", &[DEVICE_INTERFACE]),
            ("/org/bluez/hci0/media", &["org.bluez.MediaControl1"]),
            ("/org/bluez/hci1", &[ADAPTER_INTERFACE]),
            ("/org/bluez/hci1/dev_BB", &[DEVICE_INTERFACE]),
            ("/org/bluez/hci1/child", &[BATTERY_INTERFACE]),
            (
                "/org/bluez/hci1/dev_CC",
                &[DEVICE_INTERFACE, BATTERY_INTERFACE],
            ),
        ] {
            objects.insert(
                zvariant::OwnedObjectPath::try_from(path).expect("path"),
                object(interfaces),
            );
        }

        assert_eq!(
            removable_devices(&objects),
            vec![
                (
                    "/org/bluez/hci0".to_string(),
                    "/org/bluez/hci0/dev_AA".to_string()
                ),
                (
                    "/org/bluez/hci1".to_string(),
                    "/org/bluez/hci1/dev_BB".to_string()
                ),
                (
                    "/org/bluez/hci1".to_string(),
                    "/org/bluez/hci1/dev_CC".to_string()
                ),
            ],
            "non-Device1 children and the adapters themselves are never removed"
        );
    }
}
