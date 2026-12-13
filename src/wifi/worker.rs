//! The Wi-Fi worker: the synchronous face the daemon shares, the wpa_supplicant
//! bus driver, the `/dev/rfkill` watcher and the factory-reset cleanup.
//!
//! One dedicated OS thread hosts a current-thread Tokio runtime that owns the
//! bus connection. The supervision loop never blocks on the bus: it only
//! enqueues a command into a bounded channel and reads the published snapshot.
//! Every D-Bus call carries an explicit timeout, so an unresponsive
//! wpa_supplicant or bus daemon cannot hang the worker, the supervision loop or
//! a factory reset.
//!
//! The decision logic lives in [`super::core`], a pure state machine ported from
//! `deps/es-de/es-core/src/wifi/WifiManagerWpaSupplicant.cpp`. This module turns
//! zbus messages into its events and executes the effects it returns.

use crate::sys::log_event;
use crate::wifi::core::{
    Call, Core, CoreEvent, Effect, PskValue, ReplyValue, SignalEvent, Token, WifiProperties,
    INTERFACE_INTERFACE, NETWORK_INTERFACE, PROPERTIES_INTERFACE, SERVICE, SERVICE_INTERFACE,
    SERVICE_PATH,
};
use crate::wifi::state::WifiSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::mpsc;
use zbus::zvariant;

pub const MAX_COMMANDS: usize = 32;
/// Every D-Bus call the worker or the cleanup makes is bounded.
pub const DBUS_TIMEOUT: Duration = Duration::from_secs(10);

const SERVICE_NO_ANSWER: &str = "The Wi-Fi service did not answer";
const RFKILL_PATH: &str = "/dev/rfkill";
pub(crate) const RFKILL_TYPE_WLAN: u8 = 1;
const RFKILL_OP_CHANGE_ALL: u8 = 3;
const RFKILL_EVENT_SIZE: usize = 8;

/// A passphrase buffer that zeroes itself when it is dropped. The RPC payload
/// and the worker command both hold this type, so a credential never survives
/// the request, not even in a dropped allocation. The zeroing is volatile, so
/// the compiler cannot drop the overwrite as dead code.
#[derive(Clone, Default)]
pub struct Secret(Vec<u8>);

#[allow(unsafe_code)]
pub(crate) fn zeroize_volatile(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into().into_bytes())
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret([redacted])")
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&String::from_utf8_lossy(&self.0))
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(Self::new(value))
    }
}

/// One command for the Wi-Fi worker. The supervisor and the RPC surface only
/// enqueue these; the worker owns every bus interaction.
#[derive(Debug)]
pub enum WifiCommand {
    SetPowered(bool),
    StartScan,
    Connect { ssid: Vec<u8> },
    ConnectWithPassword { ssid: Vec<u8>, passphrase: Secret },
    Disconnect,
    Forget { ssid: Vec<u8> },
}

impl WifiCommand {
    pub fn name(&self) -> &'static str {
        match self {
            WifiCommand::SetPowered(_) => "set-powered",
            WifiCommand::StartScan => "start-scan",
            WifiCommand::Connect { .. } => "connect",
            WifiCommand::ConnectWithPassword { .. } => "connect-with-password",
            WifiCommand::Disconnect => "disconnect",
            WifiCommand::Forget { .. } => "forget",
        }
    }

    pub fn ssid(&self) -> Option<&[u8]> {
        match self {
            WifiCommand::Connect { ssid }
            | WifiCommand::ConnectWithPassword { ssid, .. }
            | WifiCommand::Forget { ssid } => Some(ssid),
            _ => None,
        }
    }
}

/// Where the worker publishes a new snapshot. The supervisor implements this
/// with the shared snapshot store and the wakeup descriptor; tests record it.
pub trait SnapshotSink: Send + Sync {
    fn publish(&self, snapshot: WifiSnapshot);
}

/// The synchronous face of Wi-Fi for the daemon: the RPC dispatcher and the
/// factory reset use it, and tests provide their own implementation.
pub trait WifiControl: Send + Sync {
    fn snapshot(&self) -> WifiSnapshot;
    /// Enqueues a command. A full queue or a stopped worker is an error, never a
    /// block.
    fn try_command(&self, command: WifiCommand) -> Result<(), String>;
    /// Removes every saved network. A missing service is an empty set.
    fn clear_all_networks(&self, timeout: Duration) -> Result<(), String>;
}

/// Resolves the IPv4 address of an interface. The worker polls it after a
/// connection; tests inject a deterministic resolver.
pub trait Ipv4Resolver: Send + Sync {
    fn resolve(&self, interface: &str) -> Option<String>;
}

/// The real resolver, reading `getifaddrs` once per poll.
pub struct SystemIpv4;

impl Ipv4Resolver for SystemIpv4 {
    #[allow(unsafe_code)]
    fn resolve(&self, interface: &str) -> Option<String> {
        if interface.is_empty() {
            return None;
        }

        unsafe {
            let mut addresses: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut addresses) < 0 {
                return None;
            }

            let mut result = None;
            let mut cursor = addresses;
            while !cursor.is_null() {
                let entry = &*cursor;
                if !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
                    let name = std::ffi::CStr::from_ptr(entry.ifa_name);
                    let family = (*entry.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET && name.to_bytes() == interface.as_bytes() {
                        let address = &*(entry.ifa_addr as *const libc::sockaddr_in);
                        result = Some(
                            std::net::Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr))
                                .to_string(),
                        );
                        break;
                    }
                }
                cursor = entry.ifa_next;
            }

            libc::freeifaddrs(addresses);
            result
        }
    }
}

/// The handle the supervisor and the RPC dispatcher share.
pub struct WifiHandle {
    commands: mpsc::Sender<WifiCommand>,
    snapshots: Arc<RwLock<Arc<WifiSnapshot>>>,
}

impl WifiHandle {
    fn new(commands: mpsc::Sender<WifiCommand>, snapshots: Arc<RwLock<Arc<WifiSnapshot>>>) -> Self {
        Self {
            commands,
            snapshots,
        }
    }
}

impl WifiControl for WifiHandle {
    fn snapshot(&self) -> WifiSnapshot {
        match self.snapshots.read() {
            Ok(guard) => (**guard).clone(),
            Err(poisoned) => (**poisoned.into_inner()).clone(),
        }
    }

    fn try_command(&self, command: WifiCommand) -> Result<(), String> {
        match self.commands.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err("the Wi-Fi worker queue is full".to_string())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err("the Wi-Fi worker is not running".to_string())
            }
        }
    }

    fn clear_all_networks(&self, timeout: Duration) -> Result<(), String> {
        clear_all_networks_at(None, timeout)
    }
}

/// Owns the worker thread. Dropping the sender ends the loop and the thread.
pub struct WifiWorker {
    handle: Option<Arc<WifiHandle>>,
    thread: Option<JoinHandle<()>>,
}

impl WifiWorker {
    pub fn spawn<S: SnapshotSink + 'static>(sink: S) -> Self {
        Self::spawn_at(sink, None, None, None)
    }

    /// Starts the worker against a specific bus, rfkill path and IPv4 resolver.
    /// `None` keeps the system bus, `/dev/rfkill` and `getifaddrs`.
    pub fn spawn_at<S: SnapshotSink + 'static>(
        sink: S,
        bus_address: Option<String>,
        rfkill_path: Option<String>,
        ipv4_resolver: Option<Arc<dyn Ipv4Resolver>>,
    ) -> Self {
        let (commands, receiver) = mpsc::channel(MAX_COMMANDS);
        let snapshots = Arc::new(RwLock::new(Arc::new(WifiSnapshot::default())));
        sink.publish(WifiSnapshot::default());
        let handle = Arc::new(WifiHandle::new(commands, Arc::clone(&snapshots)));
        let rfkill_path = rfkill_path.unwrap_or_else(|| RFKILL_PATH.to_string());
        let resolver = ipv4_resolver.unwrap_or_else(|| Arc::new(SystemIpv4));

        let thread = std::thread::Builder::new()
            .name("wifi-worker".to_string())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(run_worker(
                    sink,
                    snapshots,
                    receiver,
                    bus_address,
                    rfkill_path,
                    resolver,
                ));
            })
            .ok();

        Self {
            handle: Some(handle),
            thread,
        }
    }

    pub fn handle(&self) -> Option<Arc<WifiHandle>> {
        self.handle.as_ref().map(Arc::clone)
    }
}

impl Drop for WifiWorker {
    fn drop(&mut self) {
        self.handle.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A Wi-Fi control that refuses commands and wipes nothing: test and fallback
/// scaffolding for code that only needs the synchronous face.
pub struct NoWifi;

impl WifiControl for NoWifi {
    fn snapshot(&self) -> WifiSnapshot {
        WifiSnapshot::default()
    }

    fn try_command(&self, _command: WifiCommand) -> Result<(), String> {
        Err("the Wi-Fi service is unavailable".to_string())
    }

    fn clear_all_networks(&self, _timeout: Duration) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RfkillEvent {
    pub(crate) idx: u32,
    pub(crate) kind: u8,
    pub(crate) op: u8,
    pub(crate) soft: u8,
    pub(crate) hard: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RfkillWatchMode {
    Watch,
    Disabled,
}

pub(crate) fn rfkill_watch_mode(metadata: &std::fs::Metadata) -> RfkillWatchMode {
    if metadata.is_file() {
        RfkillWatchMode::Disabled
    } else {
        RfkillWatchMode::Watch
    }
}

pub(crate) fn rfkill_change_all_bytes(powered: bool) -> [u8; RFKILL_EVENT_SIZE] {
    let mut bytes = [0u8; RFKILL_EVENT_SIZE];
    bytes[4] = RFKILL_TYPE_WLAN;
    bytes[5] = RFKILL_OP_CHANGE_ALL;
    bytes[6] = if powered { 0 } else { 1 };
    bytes
}

pub(crate) fn parse_rfkill_event(bytes: &[u8]) -> Option<RfkillEvent> {
    if bytes.len() != RFKILL_EVENT_SIZE {
        return None;
    }
    Some(RfkillEvent {
        idx: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        kind: bytes[4],
        op: bytes[5],
        soft: bytes[6],
        hard: bytes[7],
    })
}

#[derive(Default)]
struct RfkillDrain {
    events: Vec<RfkillEvent>,
    ended: bool,
}

struct Rfkill {
    source: Option<tokio::io::unix::AsyncFd<std::fs::File>>,
    file: Option<std::fs::File>,
}

impl Rfkill {
    fn open(path: &str) -> Option<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let mode = rfkill_watch_mode(&file.metadata().ok()?);
        match mode {
            RfkillWatchMode::Disabled => Some(Self {
                source: None,
                file: Some(file),
            }),
            RfkillWatchMode::Watch => match register_rfkill(file) {
                Ok(source) => Some(Self {
                    source: Some(source),
                    file: None,
                }),
                Err(error) => {
                    log_event("wifi-rfkill", &format!("could not watch {path}: {error}"));
                    None
                }
            },
        }
    }

    fn writable(&self) -> Option<&std::fs::File> {
        match (&self.source, &self.file) {
            (Some(source), _) => Some(source.get_ref()),
            (_, Some(file)) => Some(file),
            _ => None,
        }
    }

    #[allow(unsafe_code)]
    fn write_event(&self, powered: bool) -> Result<(), String> {
        let Some(file) = self.writable() else {
            return Err("the Wi-Fi radio state could not be changed".to_string());
        };
        let bytes = rfkill_change_all_bytes(powered);
        let written = unsafe {
            libc::write(
                file.as_raw_fd(),
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
            )
        };
        if written == bytes.len() as isize {
            Ok(())
        } else {
            Err(format!(
                "the Wi-Fi radio state could not be changed: {}",
                std::io::Error::last_os_error()
            ))
        }
    }

    async fn next_events(&mut self) -> RfkillDrain {
        let Some(source) = &self.source else {
            return RfkillDrain::default();
        };
        loop {
            let mut guard = match source.readable().await {
                Ok(guard) => guard,
                Err(_) => {
                    return RfkillDrain {
                        events: Vec::new(),
                        ended: true,
                    }
                }
            };
            match guard.try_io(|inner| drain_rfkill(inner.get_ref())) {
                Ok(Ok(drain)) => return drain,
                Ok(Err(_)) => {
                    return RfkillDrain {
                        events: Vec::new(),
                        ended: true,
                    }
                }
                Err(_) => continue,
            }
        }
    }
}

#[allow(unsafe_code)]
fn register_rfkill(
    file: std::fs::File,
) -> std::io::Result<tokio::io::unix::AsyncFd<std::fs::File>> {
    unsafe { tokio::io::unix::AsyncFd::register(file) }.map_err(std::io::Error::from)
}

#[allow(unsafe_code)]
fn drain_rfkill(file: &std::fs::File) -> std::io::Result<RfkillDrain> {
    let mut drain = RfkillDrain::default();
    loop {
        let mut buffer = [0u8; RFKILL_EVENT_SIZE];
        let count = unsafe {
            libc::read(
                file.as_raw_fd(),
                buffer.as_mut_ptr() as *mut libc::c_void,
                buffer.len(),
            )
        };

        if count == RFKILL_EVENT_SIZE as isize {
            if let Some(event) = parse_rfkill_event(&buffer) {
                drain.events.push(event);
            }
            continue;
        }
        if count == 0 {
            drain.ended = true;
            break;
        }
        if count < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                if drain.events.is_empty() && !drain.ended {
                    return Err(error);
                }
                break;
            }
            log_event(
                "wifi-rfkill",
                &format!("could not read the rfkill event: {error}"),
            );
            break;
        }
        break;
    }
    Ok(drain)
}

async fn connect_bus(bus_address: Option<&str>) -> Result<zbus::Connection, String> {
    match bus_address {
        Some(address) => zbus::connection::Builder::address(address)
            .map_err(|error| error.to_string())?
            .build()
            .await
            .map_err(|error| error.to_string()),
        None => zbus::Connection::system()
            .await
            .map_err(|error| error.to_string()),
    }
}

async fn proxy(
    connection: &zbus::Connection,
    path: &str,
    interface: &str,
) -> Result<zbus::Proxy<'static>, String> {
    proxy_for(connection, SERVICE, path, interface).await
}

async fn proxy_for(
    connection: &zbus::Connection,
    destination: &str,
    path: &str,
    interface: &str,
) -> Result<zbus::Proxy<'static>, String> {
    match tokio::time::timeout(
        DBUS_TIMEOUT,
        zbus::Proxy::new(
            connection,
            destination.to_string(),
            path.to_string(),
            interface.to_string(),
        ),
    )
    .await
    {
        Ok(Ok(proxy)) => Ok(proxy),
        Ok(Err(error)) => Err(describe_bus_error(&error)),
        Err(_) => Err(SERVICE_NO_ANSWER.to_string()),
    }
}

async fn dbus_call<T>(
    future: impl std::future::Future<Output = zbus::Result<T>>,
) -> Result<T, String> {
    match tokio::time::timeout(DBUS_TIMEOUT, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(describe_bus_error(&error)),
        Err(_) => Err(SERVICE_NO_ANSWER.to_string()),
    }
}

fn describe_bus_error(error: &zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, detail, _) => crate::wifi::state::WifiState::describe_error(
            name.as_str(),
            detail.as_deref().unwrap_or(""),
        ),
        other => other.to_string(),
    }
}

fn reply_body<T>(message: &zbus::Message) -> Result<T, String>
where
    for<'d> T: zvariant::DynamicDeserialize<'d>,
{
    let body = message.body();
    body.deserialize::<T>()
        .map_err(|error| format!("the Wi-Fi service sent an unexpected reply: {error}"))
}

fn value_string(value: &zvariant::Value<'_>) -> Option<String> {
    match value {
        zvariant::Value::Str(text) => Some(text.as_str().to_string()),
        zvariant::Value::ObjectPath(path) => Some(path.as_str().to_string()),
        zvariant::Value::Signature(signature) => Some(signature.to_string()),
        _ => None,
    }
}

fn value_object_paths(value: &zvariant::Value<'_>) -> Option<Vec<String>> {
    let zvariant::Value::Array(array) = value else {
        return None;
    };
    if array.signature().to_string() != "ao" {
        return None;
    }
    let mut paths = Vec::with_capacity(array.len());
    for element in array.inner() {
        match element {
            zvariant::Value::ObjectPath(path) => paths.push(path.as_str().to_string()),
            _ => return None,
        }
    }
    Some(paths)
}

fn property_from_value(value: &zvariant::Value<'_>) -> Option<crate::wifi::core::PropertyValue> {
    use crate::wifi::core::PropertyValue;
    use zvariant::Value;

    let value = match value {
        Value::Value(inner) => inner.as_ref(),
        other => other,
    };

    match value {
        Value::Bool(value) => Some(PropertyValue::Bool(*value)),
        Value::U8(value) => Some(PropertyValue::Unsigned(u64::from(*value))),
        Value::U16(value) => Some(PropertyValue::Unsigned(u64::from(*value))),
        Value::U32(value) => Some(PropertyValue::Unsigned(u64::from(*value))),
        Value::U64(value) => Some(PropertyValue::Unsigned(*value)),
        Value::I16(value) => Some(PropertyValue::Signed(i64::from(*value))),
        Value::I32(value) => Some(PropertyValue::Signed(i64::from(*value))),
        Value::I64(value) => Some(PropertyValue::Signed(*value)),
        Value::Str(text) => Some(PropertyValue::String(text.as_str().to_string())),
        Value::ObjectPath(path) => Some(PropertyValue::String(path.as_str().to_string())),
        Value::Signature(signature) => Some(PropertyValue::String(signature.to_string())),
        Value::Array(array) => match array.signature().to_string().as_str() {
            "ay" => {
                let mut bytes = Vec::with_capacity(array.len());
                for element in array.inner() {
                    match element {
                        Value::U8(byte) => bytes.push(*byte),
                        _ => return None,
                    }
                }
                Some(PropertyValue::Bytes(bytes))
            }
            "as" => {
                let mut strings = Vec::with_capacity(array.len());
                for element in array.inner() {
                    match element {
                        Value::Str(text) => strings.push(text.as_str().to_string()),
                        _ => return None,
                    }
                }
                Some(PropertyValue::Strings(strings))
            }
            "ao" => Some(PropertyValue::ObjectPaths(value_object_paths(value)?)),
            _ => None,
        },
        Value::Dict(dict) => nested_from_dict(dict),
        _ => None,
    }
}

fn nested_from_dict(dict: &zvariant::Dict<'_, '_>) -> Option<crate::wifi::core::PropertyValue> {
    use crate::wifi::core::PropertyValue;
    use zvariant::Value;

    let mut arrays: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut strings: BTreeMap<String, String> = BTreeMap::new();
    let mut has_arrays = false;

    for (key, value) in dict.iter() {
        let Value::Str(name) = key else {
            continue;
        };
        let name = name.as_str().to_string();
        let value = match value {
            Value::Value(inner) => inner.as_ref(),
            other => other,
        };
        match value {
            Value::Array(array) if array.signature().to_string() == "as" => {
                let mut suites = Vec::with_capacity(array.len());
                for element in array.inner() {
                    if let Value::Str(text) = element {
                        suites.push(text.as_str().to_string());
                    }
                }
                arrays.insert(name, suites);
                has_arrays = true;
            }
            Value::Str(text) => {
                strings.insert(name, text.as_str().to_string());
            }
            _ => {}
        }
    }

    if has_arrays {
        Some(PropertyValue::NestedArrays(arrays))
    } else {
        Some(PropertyValue::NestedStrings(strings))
    }
}

fn properties_from_map(map: HashMap<String, zvariant::OwnedValue>) -> WifiProperties {
    map.into_iter()
        .filter_map(|(name, value)| property_from_value(&value).map(|value| (name, value)))
        .collect()
}

fn parse_properties(message: &zbus::Message) -> Option<WifiProperties> {
    if message.body().signature().to_string() != "a{sv}" {
        return None;
    }
    let (map,): (HashMap<String, zvariant::OwnedValue>,) = message.body().deserialize().ok()?;
    Some(properties_from_map(map))
}

fn parse_signal(message: &zbus::Message) -> Option<SignalEvent> {
    let header = message.header();
    let member = header.member()?.as_str();
    let path = header.path()?.as_str().to_string();
    let interface = header
        .interface()
        .map(|interface| interface.as_str())
        .unwrap_or("");

    match member {
        "NameOwnerChanged" => {
            let (name, _old_owner, new_owner): (String, String, String) =
                message.body().deserialize().ok()?;
            Some(SignalEvent::NameOwnerChanged { name, new_owner })
        }
        "InterfaceAdded" => Some(SignalEvent::InterfaceAdded),
        "InterfaceRemoved" => {
            let (path,): (zvariant::OwnedObjectPath,) = message.body().deserialize().ok()?;
            Some(SignalEvent::InterfaceRemoved {
                path: path.as_str().to_string(),
            })
        }
        "ScanDone" => Some(SignalEvent::ScanDone),
        "BSSAdded" => {
            let (path, map): (
                zvariant::OwnedObjectPath,
                HashMap<String, zvariant::OwnedValue>,
            ) = message.body().deserialize().ok()?;
            Some(SignalEvent::BssAdded {
                path: path.as_str().to_string(),
                properties: properties_from_map(map),
            })
        }
        "BSSRemoved" => {
            let (path,): (zvariant::OwnedObjectPath,) = message.body().deserialize().ok()?;
            Some(SignalEvent::BssRemoved {
                path: path.as_str().to_string(),
            })
        }
        "NetworkAdded" => {
            let (path, map): (
                zvariant::OwnedObjectPath,
                HashMap<String, zvariant::OwnedValue>,
            ) = message.body().deserialize().ok()?;
            Some(SignalEvent::NetworkAdded {
                path: path.as_str().to_string(),
                properties: properties_from_map(map),
            })
        }
        "NetworkRemoved" => {
            let (path,): (zvariant::OwnedObjectPath,) = message.body().deserialize().ok()?;
            Some(SignalEvent::NetworkRemoved {
                path: path.as_str().to_string(),
            })
        }
        "NetworkSelected" => {
            let (path,): (zvariant::OwnedObjectPath,) = message.body().deserialize().ok()?;
            Some(SignalEvent::NetworkSelected {
                path: path.as_str().to_string(),
            })
        }
        "PropertiesChanged" => {
            let properties = if interface == PROPERTIES_INTERFACE {
                let (_interface, map, _invalidated): (
                    String,
                    HashMap<String, zvariant::OwnedValue>,
                    Vec<String>,
                ) = message.body().deserialize().ok()?;
                properties_from_map(map)
            } else if message.body().signature().to_string() == "a{sv}as" {
                let (map, _invalidated): (HashMap<String, zvariant::OwnedValue>, Vec<String>) =
                    message.body().deserialize().ok()?;
                properties_from_map(map)
            } else {
                parse_properties(message)?
            };
            Some(SignalEvent::PropertiesChanged { path, properties })
        }
        _ => None,
    }
}

async fn execute_call(
    connection: &zbus::Connection,
    token: &Token,
    call: &Call,
) -> Result<ReplyValue, String> {
    use zvariant::Value;

    match call {
        Call::Interfaces => {
            let properties = proxy(connection, SERVICE_PATH, PROPERTIES_INTERFACE).await?;
            let reply =
                dbus_call(properties.call_method("Get", &(SERVICE_INTERFACE, "Interfaces")))
                    .await?;
            let value: zvariant::OwnedValue = reply_body(&reply)?;
            let paths = value_object_paths(&value)
                .ok_or_else(|| "the wpa_supplicant interfaces are not object paths".to_string())?;
            Ok(ReplyValue::Interfaces(paths))
        }
        Call::Ifname { path } => {
            let properties = proxy(connection, path, PROPERTIES_INTERFACE).await?;
            let reply =
                dbus_call(properties.call_method("Get", &(INTERFACE_INTERFACE, "Ifname"))).await?;
            let value: zvariant::OwnedValue = reply_body(&reply)?;
            let ifname = value_string(&value)
                .ok_or_else(|| "the wpa_supplicant interface name is not a string".to_string())?;
            Ok(ReplyValue::Ifname(ifname))
        }
        Call::InterfaceProperties { path } => {
            let properties = proxy(connection, path, PROPERTIES_INTERFACE).await?;
            let reply =
                dbus_call(properties.call_method("GetAll", &(INTERFACE_INTERFACE,))).await?;
            let map: HashMap<String, zvariant::OwnedValue> = reply_body(&reply)?;
            Ok(ReplyValue::Properties(properties_from_map(map)))
        }
        Call::ObjectProperties { path, interface } => {
            let properties = proxy(connection, path, PROPERTIES_INTERFACE).await?;
            let reply = dbus_call(properties.call_method("GetAll", &(*interface,))).await?;
            let map: HashMap<String, zvariant::OwnedValue> = reply_body(&reply)?;
            Ok(ReplyValue::Properties(properties_from_map(map)))
        }
        Call::Scan => {
            let interface = proxy(connection, &token.path, INTERFACE_INTERFACE).await?;
            let mut arguments: HashMap<String, Value<'static>> = HashMap::new();
            arguments.insert("Type".to_string(), Value::from("active".to_string()));
            dbus_call(interface.call_method("Scan", &(arguments,))).await?;
            Ok(ReplyValue::Unit)
        }
        Call::AddNetwork { block } => {
            let interface = proxy(connection, &token.path, INTERFACE_INTERFACE).await?;
            let mut arguments: HashMap<String, Value<'static>> = HashMap::new();
            arguments.insert("ssid".to_string(), Value::from(block.ssid.clone()));
            arguments.insert(
                "key_mgmt".to_string(),
                Value::from(block.key_mgmt.to_string()),
            );
            if let Some(ieee80211w) = block.ieee80211w {
                arguments.insert("ieee80211w".to_string(), Value::from(ieee80211w));
            }
            match &block.psk {
                Some(PskValue::Ascii(secret)) => {
                    arguments.insert(
                        "psk".to_string(),
                        Value::from(String::from_utf8_lossy(secret.as_bytes()).into_owned()),
                    );
                }
                Some(PskValue::Raw(bytes)) => {
                    arguments.insert("psk".to_string(), Value::from(bytes.clone()));
                }
                None => {}
            }
            let reply = dbus_call(interface.call_method("AddNetwork", &(arguments,))).await?;
            let path: zvariant::OwnedObjectPath = reply_body(&reply)?;
            Ok(ReplyValue::ObjectPath(path.as_str().to_string()))
        }
        Call::SelectNetwork { path } => {
            let interface = proxy(connection, &token.path, INTERFACE_INTERFACE).await?;
            let object =
                zvariant::ObjectPath::try_from(path.as_str()).map_err(|error| error.to_string())?;
            dbus_call(interface.call_method("SelectNetwork", &(object,))).await?;
            Ok(ReplyValue::Unit)
        }
        Call::RemoveNetwork { path } => {
            let interface = proxy(connection, &token.path, INTERFACE_INTERFACE).await?;
            let object =
                zvariant::ObjectPath::try_from(path.as_str()).map_err(|error| error.to_string())?;
            dbus_call(interface.call_method("RemoveNetwork", &(object,))).await?;
            Ok(ReplyValue::Unit)
        }
        Call::SaveConfig => {
            let interface = proxy(connection, &token.path, INTERFACE_INTERFACE).await?;
            dbus_call(interface.call_method("SaveConfig", &())).await?;
            Ok(ReplyValue::Unit)
        }
        Call::Disconnect => {
            let interface = proxy(connection, &token.path, INTERFACE_INTERFACE).await?;
            dbus_call(interface.call_method("Disconnect", &())).await?;
            Ok(ReplyValue::Unit)
        }
        Call::CurrentNetwork => {
            let properties = proxy(connection, &token.path, PROPERTIES_INTERFACE).await?;
            let reply =
                dbus_call(properties.call_method("Get", &(INTERFACE_INTERFACE, "CurrentNetwork")))
                    .await?;
            let value: zvariant::OwnedValue = reply_body(&reply)?;
            let path = value_string(&value)
                .ok_or_else(|| "the current network is not a string".to_string())?;
            Ok(ReplyValue::CurrentNetwork(path))
        }
        Call::Networks => {
            let properties = proxy(connection, &token.path, PROPERTIES_INTERFACE).await?;
            let reply =
                dbus_call(properties.call_method("Get", &(INTERFACE_INTERFACE, "Networks")))
                    .await?;
            let value: zvariant::OwnedValue = reply_body(&reply)?;
            let paths = value_object_paths(&value)
                .ok_or_else(|| "the wpa_supplicant networks are not object paths".to_string())?;
            Ok(ReplyValue::NetworkPaths(paths))
        }
        Call::SetNetworkEnabled { path } => {
            let properties = proxy(connection, path, PROPERTIES_INTERFACE).await?;
            dbus_call(
                properties.call_method("Set", &(NETWORK_INTERFACE, "Enabled", Value::from(true))),
            )
            .await?;
            Ok(ReplyValue::Unit)
        }
    }
}

struct Signals {
    stream: zbus::MessageStream,
}

impl Signals {
    const MATCHES: [&'static str; 7] = [
        "type='signal',sender='fi.w1.wpa_supplicant1',path='/fi/w1/wpa_supplicant1',interface='fi.w1.wpa_supplicant1',member='InterfaceAdded'",
        "type='signal',sender='fi.w1.wpa_supplicant1',path='/fi/w1/wpa_supplicant1',interface='fi.w1.wpa_supplicant1',member='InterfaceRemoved'",
        "type='signal',sender='fi.w1.wpa_supplicant1',interface='fi.w1.wpa_supplicant1.Interface'",
        "type='signal',sender='fi.w1.wpa_supplicant1',interface='fi.w1.wpa_supplicant1.BSS'",
        "type='signal',sender='fi.w1.wpa_supplicant1',interface='fi.w1.wpa_supplicant1.Network'",
        "type='signal',sender='fi.w1.wpa_supplicant1',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'",
        "type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='fi.w1.wpa_supplicant1'",
    ];

    fn new(connection: &zbus::Connection) -> Self {
        Self {
            stream: zbus::MessageStream::from(connection),
        }
    }

    async fn add_matches(connection: &zbus::Connection) -> Result<(), String> {
        let bus = proxy_for(
            connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await?;
        for rule in Self::MATCHES {
            dbus_call(bus.call_method("AddMatch", &(rule,))).await?;
        }
        Ok(())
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

async fn next_signal(signals: &mut Option<Signals>) -> Option<zbus::Message> {
    match signals {
        Some(signals) => signals.next().await,
        None => std::future::pending().await,
    }
}

async fn next_rfkill(rfkill: &mut Option<Rfkill>) -> RfkillDrain {
    match rfkill {
        Some(rfkill) => rfkill.next_events().await,
        None => std::future::pending().await,
    }
}

#[derive(Default)]
struct Timers {
    connect: Option<tokio::time::Instant>,
    ip: Option<tokio::time::Instant>,
}

impl Timers {
    fn next(&self) -> Option<tokio::time::Instant> {
        match (self.connect, self.ip) {
            (Some(connect), Some(ip)) => Some(connect.min(ip)),
            (Some(connect), None) => Some(connect),
            (None, Some(ip)) => Some(ip),
            (None, None) => None,
        }
    }

    fn due(&mut self, now: tokio::time::Instant) -> Option<bool> {
        if self
            .connect
            .map(|deadline| deadline <= now)
            .unwrap_or(false)
        {
            self.connect = None;
            return Some(true);
        }
        if self.ip.map(|deadline| deadline <= now).unwrap_or(false) {
            self.ip = None;
            return Some(false);
        }
        None
    }
}

async fn sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

fn publish_now<S: SnapshotSink>(
    sink: &S,
    snapshots: &RwLock<Arc<WifiSnapshot>>,
    snapshot: &WifiSnapshot,
) {
    if let Ok(mut guard) = snapshots.write() {
        *guard = Arc::new(snapshot.clone());
    }
    sink.publish(snapshot.clone());
}

async fn run_worker<S: SnapshotSink>(
    sink: S,
    snapshots: Arc<RwLock<Arc<WifiSnapshot>>>,
    mut commands: mpsc::Receiver<WifiCommand>,
    bus_address: Option<String>,
    rfkill_path: String,
    resolver: Arc<dyn Ipv4Resolver>,
) {
    let connection =
        match tokio::time::timeout(DBUS_TIMEOUT, connect_bus(bus_address.as_deref())).await {
            Ok(Ok(connection)) => Some(connection),
            Ok(Err(error)) => {
                log_event("wifi-connect", &error);
                None
            }
            Err(_) => {
                log_event("wifi-connect", SERVICE_NO_ANSWER);
                None
            }
        };

    let rfkill = Rfkill::open(&rfkill_path);
    if rfkill.is_none() {
        log_event(
            "wifi-rfkill",
            &format!("could not open {rfkill_path}; the radio state cannot be written"),
        );
    }

    let mut core = Core::new(connection.is_some(), rfkill.is_some());
    let mut timers = Timers::default();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Token, Result<ReplyValue, String>)>(64);
    let mut queue: std::collections::VecDeque<CoreEvent> = std::collections::VecDeque::new();
    let mut signals = connection.as_ref().map(Signals::new);
    let mut rfkill = rfkill;

    if let Some(connection) = &connection {
        if let Err(error) = Signals::add_matches(connection).await {
            log_event("wifi-match", &error);
        }
        queue.push_back(CoreEvent::Refresh);
    } else {
        queue.push_back(CoreEvent::ServiceUnavailable);
    }

    loop {
        while let Some(event) = queue.pop_front() {
            let effects = core.handle(event);
            let mut resolve_now = false;
            for effect in effects {
                match effect {
                    Effect::Publish => publish_now(&sink, &snapshots, core.published()),
                    Effect::Log { event, detail } => log_event(event, &detail),
                    Effect::Call { token, call } => {
                        if let Some(connection) = connection.clone() {
                            let replies = reply_tx.clone();
                            tokio::spawn(async move {
                                let result = execute_call(&connection, &token, &call).await;
                                let _ = replies.send((token, result)).await;
                            });
                        }
                    }
                    Effect::SetConnectTimer(duration) => {
                        timers.connect = Some(tokio::time::Instant::now() + duration);
                    }
                    Effect::CancelConnectTimer => timers.connect = None,
                    Effect::SetIpTimer(duration) => {
                        timers.ip = Some(tokio::time::Instant::now() + duration);
                    }
                    Effect::CancelIpTimer => timers.ip = None,
                    Effect::ResolveIpNow => resolve_now = true,
                    Effect::WriteRfkill { powered } => {
                        let result = match &rfkill {
                            Some(rfkill) => rfkill.write_event(powered),
                            None => Err("the Wi-Fi radio state could not be changed".to_string()),
                        };
                        queue.push_back(CoreEvent::RfkillWritten { powered, result });
                    }
                }
            }
            if resolve_now {
                let address = resolver.resolve(core.interface_name());
                queue.push_back(CoreEvent::IpPoll(address));
            }
        }

        let deadline = timers.next();
        let watched = rfkill
            .as_ref()
            .map(|rfkill| rfkill.source.is_some())
            .unwrap_or(false);

        tokio::select! {
            command = commands.recv() => {
                match command {
                    Some(command) => queue.push_back(CoreEvent::Command(command)),
                    None => break,
                }
            }
            reply = reply_rx.recv() => {
                if let Some((token, result)) = reply {
                    queue.push_back(CoreEvent::Reply(token, result));
                }
            }
            message = next_signal(&mut signals) => {
                match message {
                    Some(message) => {
                        if let Some(signal) = parse_signal(&message) {
                            queue.push_back(CoreEvent::Signal(signal));
                        }
                    }
                    None => signals = None,
                }
            }
            drain = next_rfkill(&mut rfkill), if watched => {
                if !drain.events.is_empty() {
                    queue.push_back(CoreEvent::Rfkill(drain.events));
                }
                if drain.ended {
                    rfkill = None;
                }
            }
            _ = sleep_until(deadline), if deadline.is_some() => {
                if let Some(connect) = timers.due(tokio::time::Instant::now()) {
                    if connect {
                        queue.push_back(CoreEvent::ConnectTimeout);
                    } else {
                        let address = resolver.resolve(core.interface_name());
                        queue.push_back(CoreEvent::IpPoll(address));
                    }
                }
            }
        }
    }
}

/// The factory-reset wipe. It queries the interface list on the system bus (or
/// the explicit address used by tests) and runs `RemoveAllNetworks` and
/// `SaveConfig` for every interface. A missing `fi.w1.wpa_supplicant1` is an
/// empty set; any other bus error is returned so the reset fails closed before
/// touching profile data.
pub fn clear_all_networks_at(bus_address: Option<&str>, timeout: Duration) -> Result<(), String> {
    let address = bus_address.map(|address| address.to_string());
    let (sender, receiver) = std::sync::mpsc::channel::<Result<(), String>>();
    let worker = std::thread::Builder::new()
        .name("wifi-clear".to_string())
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
            let result = runtime.block_on(clear_all_networks_async(address.as_deref(), timeout));
            let _ = sender.send(result);
        });
    let Ok(worker) = worker else {
        return Err("cannot start the Wi-Fi cleanup".to_string());
    };
    let result = match receiver.recv_timeout(timeout) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err("the Wi-Fi service did not answer within the cleanup timeout".to_string())
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("the Wi-Fi cleanup failed".to_string())
        }
    };
    if result.is_err() {
        drop(worker);
        return result;
    }
    let _ = worker.join();
    result
}

async fn clear_all_networks_async(
    bus_address: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let connection = match tokio::time::timeout(timeout, connect_bus(bus_address)).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) if is_missing_service(&error) => return Ok(()),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("the Wi-Fi service did not answer".to_string()),
    };
    let properties = match tokio::time::timeout(
        timeout,
        zbus::fdo::PropertiesProxy::builder(&connection)
            .destination(SERVICE)
            .map_err(|error| error.to_string())?
            .path(SERVICE_PATH)
            .map_err(|error| error.to_string())?
            .build(),
    )
    .await
    {
        Ok(Ok(properties)) => properties,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => return Err("the Wi-Fi service did not answer".to_string()),
    };
    let interface = match zbus::names::InterfaceName::try_from(SERVICE_INTERFACE) {
        Ok(interface) => interface,
        Err(error) => return Err(error.to_string()),
    };
    let value = match tokio::time::timeout(timeout, properties.get(interface, "Interfaces")).await {
        Ok(Ok(value)) => value,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => return Err("the Wi-Fi service did not answer".to_string()),
    };
    let paths = match Vec::<zvariant::OwnedObjectPath>::try_from(value) {
        Ok(paths) => paths,
        Err(error) => {
            return Err(format!(
                "the wpa_supplicant interfaces are not object paths: {error}"
            ))
        }
    };
    for path in paths {
        let proxy = match tokio::time::timeout(
            timeout,
            zbus::Proxy::new(&connection, SERVICE, path.as_str(), INTERFACE_INTERFACE),
        )
        .await
        {
            Ok(Ok(proxy)) => proxy,
            Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
            Ok(Err(error)) => return Err(error.to_string()),
            Err(_) => return Err("the Wi-Fi service did not answer".to_string()),
        };
        for method in ["RemoveAllNetworks", "SaveConfig"] {
            match tokio::time::timeout(timeout, proxy.call_method(method, &())).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
                Ok(Err(error)) => return Err(error.to_string()),
                Err(_) => return Err("the Wi-Fi service did not answer".to_string()),
            }
        }
    }
    Ok(())
}

fn is_missing_service(message: &str) -> bool {
    message.contains("ServiceUnknown")
        || message.contains("was not provided by any .service files")
        || message.contains("not activatable")
        || (message.contains("The name")
            && message.contains(SERVICE)
            && message.contains("was not provided"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink {
        snapshots: Mutex<Vec<WifiSnapshot>>,
    }

    impl RecordingSink {
        fn snapshots(&self) -> Vec<WifiSnapshot> {
            self.snapshots.lock().expect("snapshots").clone()
        }
    }

    impl SnapshotSink for RecordingSink {
        fn publish(&self, snapshot: WifiSnapshot) {
            self.snapshots.lock().expect("snapshots").push(snapshot);
        }
    }

    impl SnapshotSink for Arc<RecordingSink> {
        fn publish(&self, snapshot: WifiSnapshot) {
            self.as_ref().publish(snapshot);
        }
    }

    fn temporary_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("nitropie-wifi-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).expect("write the temporary file");
        path
    }

    #[test]
    fn a_missing_wpa_supplicant_service_is_an_empty_set() {
        for message in [
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "The name fi.w1.wpa_supplicant1 was not provided by any .service files",
            "not activatable",
        ] {
            assert!(is_missing_service(message), "{message}");
        }
        assert!(!is_missing_service(
            "org.freedesktop.DBus.Error.AccessDenied"
        ));
    }

    #[test]
    fn a_bad_bus_address_fails_the_wipe_closed() {
        let error = clear_all_networks_at(
            Some("unix:path=/nonexistent/nitropie-wifi-bus"),
            Duration::from_millis(100),
        )
        .expect_err("an unreachable bus must fail closed");
        assert!(!error.is_empty());
    }

    #[test]
    fn the_secret_is_redacted_and_round_trips() {
        let secret = Secret::new("hunter2hunter2");
        let rendered = format!("{secret:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert_eq!(secret.as_bytes(), b"hunter2hunter2");

        let json = serde_json::to_string(&secret).expect("serialize");
        assert_eq!(json, "\"hunter2hunter2\"");
        let parsed: Secret = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.as_bytes(), b"hunter2hunter2");
    }

    #[test]
    fn secret_buffers_are_zeroed_volatilely() {
        let mut bytes = b"correct horse battery".to_vec();
        zeroize_volatile(&mut bytes);
        assert!(
            bytes.iter().all(|byte| *byte == 0),
            "every byte must be overwritten"
        );
    }

    #[test]
    fn a_regular_rfkill_file_is_not_watched() {
        let path = temporary_file("rfkill-regular", b"");
        let metadata = std::fs::metadata(&path).expect("metadata");
        assert_eq!(
            rfkill_watch_mode(&metadata),
            RfkillWatchMode::Disabled,
            "a regular file must not be watched: epoll would spin on the always-ready EOF"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_rfkill_change_all_event_targets_the_wlan_radio() {
        assert_eq!(RFKILL_TYPE_WLAN, 1);
        assert_eq!(
            rfkill_change_all_bytes(true),
            [0, 0, 0, 0, 1, 3, 0, 0],
            "CHANGE_ALL for WLAN with soft unblocked"
        );
        assert_eq!(
            rfkill_change_all_bytes(false),
            [0, 0, 0, 0, 1, 3, 1, 0],
            "CHANGE_ALL for WLAN with a soft block"
        );
    }

    #[test]
    fn rfkill_events_keep_the_kernel_layout() {
        let event = parse_rfkill_event(&rfkill_change_all_bytes(false)).expect("an event");
        assert_eq!(
            event,
            RfkillEvent {
                idx: 0,
                kind: RFKILL_TYPE_WLAN,
                op: RFKILL_OP_CHANGE_ALL,
                soft: 1,
                hard: 0,
            }
        );
        assert!(parse_rfkill_event(&[0; RFKILL_EVENT_SIZE - 1]).is_none());
    }

    #[test]
    fn a_regular_rfkill_file_reaches_eof_and_stops() {
        let mut contents = Vec::new();
        contents.extend_from_slice(&rfkill_change_all_bytes(true));
        let mut bluetooth = rfkill_change_all_bytes(false);
        bluetooth[4] = 2;
        contents.extend_from_slice(&bluetooth);

        let path = temporary_file("rfkill-drain", &contents);
        let file = std::fs::File::open(&path).expect("open");
        let drain = drain_rfkill(&file).expect("drain");

        assert_eq!(drain.events.len(), 2);
        assert_eq!(drain.events[0].kind, RFKILL_TYPE_WLAN);
        assert_eq!(drain.events[0].soft, 0);
        assert_eq!(drain.events[1].kind, 2);
        assert!(
            drain.ended,
            "a regular file reaches EOF and must not stay watched"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_full_worker_queue_refuses_instead_of_blocking() {
        let (commands, _receiver) = mpsc::channel(1);
        let snapshots = Arc::new(RwLock::new(Arc::new(WifiSnapshot::default())));
        let handle = WifiHandle::new(commands, snapshots);

        handle
            .try_command(WifiCommand::StartScan)
            .expect("the first command fits");
        assert_eq!(
            handle.try_command(WifiCommand::StartScan),
            Err("the Wi-Fi worker queue is full".to_string())
        );
    }

    #[test]
    fn a_stopped_worker_refuses_commands() {
        let (commands, receiver) = mpsc::channel(1);
        drop(receiver);
        let snapshots = Arc::new(RwLock::new(Arc::new(WifiSnapshot::default())));
        let handle = WifiHandle::new(commands, snapshots);

        assert_eq!(
            handle.try_command(WifiCommand::StartScan),
            Err("the Wi-Fi worker is not running".to_string())
        );
    }

    #[test]
    fn the_system_resolver_ignores_an_unknown_interface() {
        assert_eq!(
            SystemIpv4.resolve("nitropie-no-such-interface"),
            None,
            "an interface that does not exist has no address"
        );
    }

    #[test]
    fn the_worker_publishes_the_baseline_and_the_service_error() {
        let sink = Arc::new(RecordingSink::default());
        let rfkill = temporary_file("rfkill-worker", b"");
        let worker = WifiWorker::spawn_at(
            Arc::clone(&sink),
            Some("unix:path=/nonexistent/nitropie-wifi-bus".to_string()),
            Some(rfkill.to_string_lossy().into_owned()),
            None,
        );
        assert_eq!(sink.snapshots().first(), Some(&WifiSnapshot::default()));

        drop(worker);

        let snapshots = sink.snapshots();
        let last = snapshots.last().expect("a published snapshot");
        assert_eq!(last.last_error, "The Wi-Fi service is not available");
        assert!(!last.available);
        let _ = std::fs::remove_file(&rfkill);
    }
}
