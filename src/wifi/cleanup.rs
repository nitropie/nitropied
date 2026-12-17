//! Deadline-bounded factory-reset Wi-Fi cleanup. Every D-Bus step uses only
//! the remaining time until the shared absolute deadline; once the deadline
//! passes or the worker is cancelled, no further removal or save call starts.

use super::bus::connect_bus;
use super::core::{INTERFACE_INTERFACE, SERVICE, SERVICE_INTERFACE, SERVICE_PATH};
use crate::cleanup::{before_deadline, run_bounded};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zbus::zvariant;

const SERVICE_NO_ANSWER: &str = "the Wi-Fi service did not answer";

fn stopped(completed: Option<(usize, usize)>) -> String {
    match completed {
        Some((cleared, total)) => format!(
            "{SERVICE_NO_ANSWER} within the cleanup deadline; cleared {cleared} of {total} interfaces"
        ),
        None => format!("{SERVICE_NO_ANSWER} within the cleanup deadline"),
    }
}

/// Runs the factory-reset Wi-Fi wipe against the system bus, or against an
/// explicit address used by tests, with a caller-provided relative timeout.
pub fn clear_all_networks_at(bus_address: Option<&str>, timeout: Duration) -> Result<(), String> {
    clear_all_networks_until(bus_address, Instant::now() + timeout)
}

/// Runs the factory-reset Wi-Fi wipe against one absolute deadline shared with
/// the Bluetooth wipe.
pub(crate) fn clear_all_networks_until(
    bus_address: Option<&str>,
    deadline: Instant,
) -> Result<(), String> {
    let address = bus_address.map(str::to_string);
    run_bounded(
        "wifi-clear",
        "Wi-Fi",
        deadline,
        move |deadline, cancelled| async move {
            clear_all_networks_async(address.as_deref(), deadline, cancelled).await
        },
    )
}

async fn clear_all_networks_async(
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
    let properties_future = async {
        zbus::fdo::PropertiesProxy::builder(&connection)
            .destination(SERVICE)
            .map_err(|error| error.to_string())?
            .path(SERVICE_PATH)
            .map_err(|error| error.to_string())?
            .build()
            .await
            .map_err(|error| error.to_string())
    };
    let properties = match before_deadline(deadline, &cancelled, properties_future).await {
        Ok(Ok(properties)) => properties,
        Ok(Err(error)) if is_missing_service(&error) => return Ok(()),
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(stopped(None)),
    };
    let interface = match zbus::names::InterfaceName::try_from(SERVICE_INTERFACE) {
        Ok(interface) => interface,
        Err(error) => return Err(error.to_string()),
    };
    let interfaces = match before_deadline(
        deadline,
        &cancelled,
        properties.get(interface, "Interfaces"),
    )
    .await
    {
        Ok(Ok(value)) => value,
        Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => return Err(stopped(None)),
    };
    let paths = match Vec::<zvariant::OwnedObjectPath>::try_from(interfaces) {
        Ok(paths) => paths,
        Err(error) => {
            return Err(format!(
                "the wpa_supplicant interfaces are not object paths: {error}"
            ))
        }
    };
    let total = paths.len();
    for (cleared, path) in paths.into_iter().enumerate() {
        let proxy_future = async {
            zbus::Proxy::new(&connection, SERVICE, path.as_str(), INTERFACE_INTERFACE)
                .await
                .map_err(|error| error.to_string())
        };
        let proxy = match before_deadline(deadline, &cancelled, proxy_future).await {
            Ok(Ok(proxy)) => proxy,
            Ok(Err(error)) if is_missing_service(&error) => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(stopped(Some((cleared, total)))),
        };
        for method in ["RemoveAllNetworks", "SaveConfig"] {
            match before_deadline(deadline, &cancelled, proxy.call_method(method, &())).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) if is_missing_service(&error.to_string()) => return Ok(()),
                Ok(Err(error)) => return Err(error.to_string()),
                Err(_) => return Err(stopped(Some((cleared, total)))),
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
}
