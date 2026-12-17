use super::state::WifiSnapshot;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Instant;

pub(crate) const RFKILL_TYPE_WLAN: u8 = 1;

/// A passphrase buffer that zeroes itself when it is dropped. The RPC payload
/// and the worker command both hold this type, so a credential never survives
/// the request, not even in a dropped allocation. The zeroing is volatile, so
/// the compiler cannot drop the overwrite as dead code.
#[derive(Clone, Default)]
pub struct Secret(Vec<u8>);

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
        crate::sys::zeroize_volatile(&mut self.0);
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
    /// Removes every saved network before `deadline`. A missing service is an
    /// empty set.
    fn clear_all_networks(&self, deadline: Instant) -> Result<(), String>;
}

/// Resolves the IPv4 address of an interface. The worker polls it after a
/// connection; tests inject a deterministic resolver.
pub trait Ipv4Resolver: Send + Sync {
    fn resolve(&self, interface: &str) -> Option<String>;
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

    fn clear_all_networks(&self, _deadline: Instant) -> Result<(), String> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
