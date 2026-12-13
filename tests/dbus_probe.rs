//! A private-bus probe: the integration tests spawn their own `dbus-daemon`
//! so the real zbus surface runs in the sandbox without a system bus.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

struct PrivateBus {
    child: Child,
    address: String,
}

impl PrivateBus {
    fn start() -> Self {
        let config = std::env::var("NITROPIE_DBUS_SESSION_CONFIG").unwrap_or_else(|_| {
            panic!("NITROPIE_DBUS_SESSION_CONFIG is not set; the check phase exports it")
        });
        let mut child = Command::new("dbus-daemon")
            .args([
                "--nofork",
                "--nopidfile",
                "--print-address=1",
                "--config-file",
                &config,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the private bus");
        let stdout = child.stdout.take().expect("address pipe");
        let mut reader = BufReader::new(stdout);
        let mut address = String::new();
        reader.read_line(&mut address).expect("read the address");
        Self {
            child,
            address: address.trim().to_string(),
        }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_private_bus_accepts_a_zbus_connection() {
    let bus = PrivateBus::start();
    assert!(
        bus.address.starts_with("unix:"),
        "unexpected bus address {:?}",
        bus.address
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let connection = runtime.block_on(async {
        zbus::connection::Builder::address(bus.address.as_str())
            .expect("address")
            .build()
            .await
    });
    let connection = connection.expect("a zbus connection to the private bus");
    let unique = connection.unique_name().map(|name| name.to_string());
    assert!(unique.is_some(), "the connection has no unique name");
}
