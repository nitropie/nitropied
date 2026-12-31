//! nitropied: the appliance daemon and its socket client.
//!
//! The daemon supervises the single ES-DE child, owns the durable session
//! files and the device database, and serves the live Unix-socket RPC surface.
//! `nitropiectl` is a strict client of that socket; it never opens the device
//! database itself.

#![deny(unsafe_code)]

pub mod actions;
pub mod bluetooth;
pub mod cgroup;
#[cfg(feature = "check-fixtures")]
pub mod check_fixtures;
pub(crate) mod cleanup;
pub mod config;
pub mod ctl;
pub mod device;
pub mod display;
pub mod domain;
pub(crate) mod error;
pub(crate) mod events;
pub(crate) mod layout;
pub(crate) mod lock;
pub mod migrate;
pub mod passcode;
pub(crate) mod paths;
pub mod prepare;
pub(crate) mod proc_source;
pub mod protocol;
pub mod rpc;
pub mod runner;
pub(crate) mod schema_upgrade;
#[allow(unsafe_code)]
pub mod sys;
pub mod system_ops;
pub mod wifi;
pub mod wipe;

pub mod supervisor;

pub use supervisor::run as run_daemon;
