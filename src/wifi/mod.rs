//! Wi-Fi: the wpa_supplicant state reduction, the snapshot JSON contract and
//! the worker boundary.
//!
//! The reducer is platform independent and ported from
//! `deps/es-de/es-core/src/wifi/WifiState.cpp`, so the frontend the daemon
//! replaces keeps the same SSID handling, classification, ordering, passphrase
//! validation and error text. The async wpa_supplicant worker that feeds it
//! lives in the `worker` module.

mod bus;
mod cleanup;
pub(crate) mod core;
mod rfkill;
pub mod state;
mod types;
pub mod worker;

pub use state::{
    WifiBss, WifiKeyMgmt, WifiNetwork, WifiOp, WifiSavedNetwork, WifiSecurity, WifiSnapshot,
    WifiState,
};

pub use cleanup::clear_all_networks_at;
pub use types::{Ipv4Resolver, NoWifi, Secret, SnapshotSink, WifiCommand, WifiControl};
pub use worker::{WifiHandle, WifiWorker, MAX_COMMANDS};
