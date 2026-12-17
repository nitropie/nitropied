//! Deadline-bounded factory-reset Bluetooth cleanup. Every D-Bus step uses
//! only the remaining time until the shared absolute deadline; once the
//! deadline passes or the worker is cancelled, no further removal call starts.

use super::bus::{
    bus_error_text, connect_bus, describe_bus_error, describe_fdo_error, ManagedObjects,
    ADAPTER_INTERFACE, BLUEZ_SERVICE, DEVICE_INTERFACE, OBJECT_MANAGER_PATH,
};
use crate::cleanup::{before_deadline, run_bounded};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zbus::zvariant;

const SERVICE_NO_ANSWER: &str = "the Bluetooth service did not answer";

fn stopped(completed: Option<(usize, usize)>) -> String {
    match completed {
        Some((removed, total)) => format!(
            "{SERVICE_NO_ANSWER} within the cleanup deadline; removed {removed} of {total} devices"
        ),
        None => format!("{SERVICE_NO_ANSWER} within the cleanup deadline"),
    }
}

/// Runs the factory-reset Bluetooth wipe against the system bus, or against an
/// explicit address used by tests, with a caller-provided relative timeout.
pub fn clear_all_devices_at(bus_address: Option<&str>, timeout: Duration) -> Result<(), String> {
    clear_all_devices_until(bus_address, Instant::now() + timeout)
}

/// Runs the factory-reset Bluetooth wipe against one absolute deadline shared
/// with the Wi-Fi wipe.
pub(crate) fn clear_all_devices_until(
    bus_address: Option<&str>,
    deadline: Instant,
) -> Result<(), String> {
    let address = bus_address.map(str::to_string);
    run_bounded(
        "bluetooth-clear",
        "Bluetooth",
        deadline,
        move |deadline, cancelled| async move {
            clear_all_devices_async(address.as_deref(), deadline, cancelled).await
        },
    )
}

async fn clear_all_devices_async(
    bus_address: Option<&str>,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
) -> Result<(), String> {
    let connection = match before_deadline(deadline, &cancelled, connect_bus(bus_address)).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(error)) if is_missing_service(&error) => return Ok(()),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(stopped(None)),
    };
    let manager_future = async {
        zbus::fdo::ObjectManagerProxy::builder(&connection)
            .destination(BLUEZ_SERVICE)?
            .path(OBJECT_MANAGER_PATH)?
            .build()
            .await
    };
    let manager = match before_deadline(deadline, &cancelled, manager_future).await {
        Ok(Ok(manager)) => manager,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(describe_bus_error(&error)),
        Err(_) => return Err(stopped(None)),
    };
    let objects = match before_deadline(deadline, &cancelled, manager.get_managed_objects()).await {
        Ok(Ok(objects)) => objects,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(describe_fdo_error(&error)),
        Err(_) => return Err(stopped(None)),
    };
    let targets = removable_devices(&objects);
    let total = targets.len();
    let mut removed = 0usize;
    for (adapter_path, device_path) in targets {
        match before_deadline(
            deadline,
            &cancelled,
            remove_device(&connection, &adapter_path, &device_path),
        )
        .await
        {
            Ok(Ok(())) => removed += 1,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(stopped(Some((removed, total)))),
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

fn is_missing_service(message: &str) -> bool {
    message.contains("ServiceUnknown")
        || message.contains("does not exist")
        || message.contains("was not provided by any .service files")
        || message.contains("not activatable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bluetooth::state::BATTERY_INTERFACE;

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
