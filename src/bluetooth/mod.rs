//! Bluetooth: the BlueZ state reduction and the snapshot JSON contract.
//!
//! The reducer is platform independent and ported from
//! `deps/es-de/es-core/src/bluetooth/BluetoothState.cpp`, so the frontend the
//! daemon replaces keeps the same classification, ordering and error text. The
//! async BlueZ worker that feeds it lives in a later slice.

pub mod state;
pub mod worker;

/// A Bluetooth control that refuses commands and wipes nothing: test scaffolding
/// for the code that only needs the synchronous face.
#[cfg(test)]
pub struct NoBluetooth;

#[cfg(test)]
impl worker::BluetoothControl for NoBluetooth {
    fn snapshot(&self) -> state::BluetoothSnapshot {
        state::BluetoothSnapshot::default()
    }

    fn try_command(&self, _command: worker::BluetoothCommand) -> Result<(), String> {
        Err("the Bluetooth service is unavailable".to_string())
    }

    fn clear_all_devices(&self, _timeout: std::time::Duration) -> Result<(), String> {
        Ok(())
    }
}

pub use worker::{
    agent_device_allowed, agent_rejected, begin_operation, cleanup_child_hardware,
    clear_all_devices_at, finish_operation, BluetoothCommand, BluetoothControl, BluetoothHandle,
    BluetoothWorker, SnapshotSink, MAX_COMMANDS,
};

pub use state::{
    describe_error, BluetoothDevice, BluetoothDeviceKind, BluetoothOp, BluetoothPropertyValue,
    BluetoothSnapshot, BluetoothState,
};
