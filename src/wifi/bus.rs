//! The zbus connection helper shared by the Wi-Fi worker and its bounded
//! factory-reset cleanup.

/// Connects to the system bus, or to an explicit address used by tests.
pub(super) async fn connect_bus(bus_address: Option<&str>) -> Result<zbus::Connection, String> {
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
