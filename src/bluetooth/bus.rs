//! BlueZ zbus connection, error-text and object-manager helpers shared by the
//! worker and its bounded factory-reset cleanup.

use zbus::zvariant;

pub(super) const BLUEZ_SERVICE: &str = "org.bluez";
pub(super) const OBJECT_MANAGER_PATH: &str = "/";
pub(super) const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";
pub(super) const DEVICE_INTERFACE: &str = "org.bluez.Device1";

/// The `GetManagedObjects` reply as zbus hands it over.
pub(super) type ManagedObjects = std::collections::HashMap<
    zvariant::OwnedObjectPath,
    std::collections::HashMap<
        zbus::names::OwnedInterfaceName,
        std::collections::HashMap<String, zvariant::OwnedValue>,
    >,
>;

/// Connects to the system bus, or to an explicit address used by tests.
pub(super) async fn connect_bus(bus_address: Option<&str>) -> Result<zbus::Connection, String> {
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

/// Anything the D-Bus stack returns is rendered through the canonical mapping
/// where it carries a D-Bus error name, and by its own text otherwise.
pub(super) fn bus_error_text<E: BusErrorText>(error: &E) -> String {
    error.bus_error_text()
}

pub(super) trait BusErrorText {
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
pub(super) fn describe_bus_error(error: &zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, detail, _) => {
            crate::bluetooth::state::describe_error(name.as_str(), detail.as_deref().unwrap_or(""))
        }
        other => other.to_string(),
    }
}

pub(super) fn describe_fdo_error(error: &zbus::fdo::Error) -> String {
    match error {
        zbus::fdo::Error::ZBus(error) => describe_bus_error(error),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests;
