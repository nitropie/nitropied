//! Dropping or stopping the long-lived Wi-Fi and Bluetooth workers is bounded.
//!
//! A silent unix socket stands in for a system bus that accepts the connection
//! and never completes the handshake, so the worker is blocked in its startup
//! bus connect, which is bounded only by a ten second D-Bus timeout. A clone of
//! the worker handle that outlives the worker must not keep the thread running.

use nitropied::bluetooth::worker::ShutdownOutcome;
use nitropied::bluetooth::{BluetoothSnapshot, BluetoothWorker};
use nitropied::wifi::{WifiSnapshot, WifiWorker};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

const GRACE: Duration = Duration::from_secs(2);
/// Far below the ten second bus timeout the unbounded join used to wait for.
const BOUND: Duration = Duration::from_secs(5);

struct Scratch(PathBuf);

impl Scratch {
    /// The path stays short: a unix socket path is limited to about 100 bytes.
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("np-ws-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch directory");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A bus address whose socket accepts connections and never answers.
fn silent_bus(scratch: &Scratch) -> (UnixListener, String) {
    let path = scratch.path("bus.sock");
    let listener = UnixListener::bind(&path).expect("bind the silent bus");
    (listener, bus_address(&path))
}

/// A bus address nobody listens on: the connect fails at once.
fn absent_bus(scratch: &Scratch) -> String {
    bus_address(&scratch.path("absent.sock"))
}

fn bus_address(path: &Path) -> String {
    format!("unix:path={}", path.display())
}

/// A sink that holds a token, so the test sees when the worker thread dropped it.
struct Sink {
    _alive: Arc<()>,
}

impl nitropied::wifi::SnapshotSink for Sink {
    fn publish(&self, _snapshot: WifiSnapshot) {}
}

impl nitropied::bluetooth::SnapshotSink for Sink {
    fn publish(&self, _snapshot: BluetoothSnapshot) {}
}

fn sink() -> (Sink, Arc<()>) {
    let alive = Arc::new(());
    (
        Sink {
            _alive: Arc::clone(&alive),
        },
        alive,
    )
}

fn wifi_worker(bus: String, scratch: &Scratch) -> (WifiWorker, Arc<()>) {
    let (sink, alive) = sink();
    let rfkill = scratch.path("rfkill").display().to_string();
    (
        WifiWorker::spawn_at(sink, Some(bus), Some(rfkill), None),
        alive,
    )
}

fn bluetooth_worker(bus: String) -> (BluetoothWorker, Arc<()>) {
    let (sink, alive) = sink();
    (BluetoothWorker::spawn_at(sink, Some(bus)), alive)
}

/// Runs `drop_it` on its own thread so a hang fails the test instead of
/// blocking it.
fn dropped_within(bound: Duration, drop_it: impl FnOnce() + Send + 'static) -> bool {
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        drop_it();
        let _ = done.send(());
    });
    finished.recv_timeout(bound).is_ok()
}

#[test]
fn a_wifi_worker_blocked_in_bus_startup_stops_within_the_grace_despite_a_live_handle() {
    let scratch = Scratch::new("w-blocked");
    let (_listener, bus) = silent_bus(&scratch);
    let (mut worker, alive) = wifi_worker(bus, &scratch);
    let handle = worker.handle().expect("the worker handle");
    std::thread::sleep(Duration::from_millis(200));

    let started = Instant::now();
    assert_eq!(worker.shutdown_bounded(GRACE), ShutdownOutcome::Stopped);
    assert!(started.elapsed() < BOUND, "{:?}", started.elapsed());
    assert_eq!(
        Arc::strong_count(&alive),
        1,
        "the worker thread ended and released its sink"
    );
    assert!(
        nitropied::wifi::WifiControl::try_command(
            handle.as_ref(),
            nitropied::wifi::WifiCommand::StartScan
        )
        .is_err(),
        "the stopped worker refuses commands"
    );
}

#[test]
fn dropping_a_wifi_worker_returns_while_a_handle_clone_is_alive() {
    let scratch = Scratch::new("w-drop");
    let (_listener, bus) = silent_bus(&scratch);
    let (worker, _alive) = wifi_worker(bus, &scratch);
    let _handle = worker.handle().expect("the worker handle");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        dropped_within(BOUND, move || drop(worker)),
        "the drop did not return within the bound"
    );
}

#[test]
fn a_running_wifi_worker_is_joined_before_the_drop_returns() {
    let scratch = Scratch::new("w-normal");
    let (worker, alive) = wifi_worker(absent_bus(&scratch), &scratch);
    std::thread::sleep(Duration::from_millis(200));
    drop(worker);
    assert_eq!(
        Arc::strong_count(&alive),
        1,
        "the drop returned before the worker thread ended"
    );
}

#[test]
fn a_bluetooth_worker_blocked_in_bus_startup_stops_within_the_grace_despite_a_live_handle() {
    let scratch = Scratch::new("b-blocked");
    let (_listener, bus) = silent_bus(&scratch);
    let (mut worker, alive) = bluetooth_worker(bus);
    let handle = worker.handle().expect("the worker handle");
    std::thread::sleep(Duration::from_millis(200));

    let started = Instant::now();
    assert_eq!(worker.shutdown_bounded(GRACE), ShutdownOutcome::Stopped);
    assert!(started.elapsed() < BOUND, "{:?}", started.elapsed());
    assert_eq!(
        Arc::strong_count(&alive),
        1,
        "the worker thread ended and released its sink"
    );
    assert!(
        nitropied::bluetooth::BluetoothControl::try_command(
            handle.as_ref(),
            nitropied::bluetooth::BluetoothCommand::StartDiscovery
        )
        .is_err(),
        "the stopped worker refuses commands"
    );
}

#[test]
fn dropping_a_bluetooth_worker_returns_while_a_handle_clone_is_alive() {
    let scratch = Scratch::new("b-drop");
    let (_listener, bus) = silent_bus(&scratch);
    let (worker, _alive) = bluetooth_worker(bus);
    let _handle = worker.handle().expect("the worker handle");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        dropped_within(BOUND, move || drop(worker)),
        "the drop did not return within the bound"
    );
}

#[test]
fn a_bluetooth_worker_without_a_bus_stops_despite_a_live_handle() {
    let scratch = Scratch::new("b-nobus");
    let (mut worker, alive) = bluetooth_worker(absent_bus(&scratch));
    let _handle = worker.handle().expect("the worker handle");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(worker.shutdown_bounded(GRACE), ShutdownOutcome::Stopped);
    assert_eq!(Arc::strong_count(&alive), 1);
}

#[test]
fn a_running_bluetooth_worker_is_joined_before_the_drop_returns() {
    let scratch = Scratch::new("b-normal");
    let (worker, alive) = bluetooth_worker(absent_bus(&scratch));
    std::thread::sleep(Duration::from_millis(200));
    drop(worker);
    assert_eq!(
        Arc::strong_count(&alive),
        1,
        "the drop returned before the worker thread ended"
    );
}
