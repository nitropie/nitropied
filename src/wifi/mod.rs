//! Wi-Fi: the wpa_supplicant state reduction, the snapshot JSON contract and
//! the worker boundary.
//!
//! The reducer is platform independent and ported from
//! `deps/es-de/es-core/src/wifi/WifiState.cpp`, so the frontend the daemon
//! replaces keeps the same SSID handling, classification, ordering, passphrase
//! validation and error text. The async wpa_supplicant worker that feeds it
//! lives in a later slice.

mod bus;
mod cleanup;
pub(crate) mod core;
pub mod state;
pub mod worker;

pub use state::{
    WifiBss, WifiKeyMgmt, WifiNetwork, WifiOp, WifiSavedNetwork, WifiSecurity, WifiSnapshot,
    WifiState,
};

pub use cleanup::clear_all_networks_at;
pub use worker::{
    Ipv4Resolver, NoWifi, Secret, SnapshotSink, WifiCommand, WifiControl, WifiHandle, WifiWorker,
    MAX_COMMANDS,
};
