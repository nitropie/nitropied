//! System operations the supervisor performs outside the session tree: the
//! factory-reset hardware wipe and the confirmed power actions. The command
//! runner is injected so tests can assert the exact calls and prove that a
//! failure aborts before any data is removed.

use crate::bluetooth::BluetoothControl;
use crate::error::Refusal;
use crate::wifi::WifiControl;

pub trait CommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String>;
}

pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .map_err(|err| format!("cannot run {program}: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "{program} {args:?} failed with {:?}: {}",
                output.status.code(),
                stderr.trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// The factory reset removes every saved Wi-Fi network and every BlueZ device
/// through the daemon's own hardware channels. This is how long a hung bus may
/// take before the reset fails closed.
pub const WIFI_CLEAR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
pub const BLUETOOTH_CLEAR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Removes every saved Wi-Fi network and every Bluetooth device. Both wipes use
/// the in-process channels; a failure is returned before the caller wipes
/// profile data.
pub fn clear_wifi_and_bluetooth(
    bluetooth: &dyn BluetoothControl,
    wifi: &dyn WifiControl,
) -> Result<(), Refusal> {
    wifi.clear_all_networks(WIFI_CLEAR_TIMEOUT)
        .map_err(Refusal)?;
    bluetooth
        .clear_all_devices(BLUETOOTH_CLEAR_TIMEOUT)
        .map_err(Refusal)
}

/// Runs the confirmed power action. The caller has already authorized it.
pub fn power(action: &str, runner: &dyn CommandRunner) -> Result<(), Refusal> {
    if !crate::protocol::POWER_ACTIONS.contains(&action) {
        return Err(Refusal(format!("unknown power action {action:?}")));
    }
    runner
        .run("systemctl", &[action])
        .map(|_| ())
        .map_err(Refusal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bluetooth::{BluetoothCommand, BluetoothControl, BluetoothSnapshot};
    use crate::wifi::{WifiCommand, WifiControl, WifiSnapshot};
    use std::sync::Mutex;

    struct Recorder {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        replies: Mutex<std::collections::VecDeque<Result<String, String>>>,
    }

    impl CommandRunner for Recorder {
        fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
            self.calls.lock().expect("calls").push((
                program.to_string(),
                args.iter().map(|a| a.to_string()).collect(),
            ));
            self.replies
                .lock()
                .expect("replies")
                .pop_front()
                .unwrap_or_else(|| Ok(String::new()))
        }
    }

    struct FakeBluetooth {
        cleared: Mutex<Vec<std::time::Duration>>,
        result: Result<(), String>,
    }

    impl FakeBluetooth {
        fn ok() -> Self {
            Self {
                cleared: Mutex::new(Vec::new()),
                result: Ok(()),
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                cleared: Mutex::new(Vec::new()),
                result: Err(message.to_string()),
            }
        }

        fn clear_count(&self) -> usize {
            self.cleared.lock().expect("cleared").len()
        }
    }

    impl BluetoothControl for FakeBluetooth {
        fn snapshot(&self) -> BluetoothSnapshot {
            BluetoothSnapshot::default()
        }

        fn try_command(&self, _command: BluetoothCommand) -> Result<(), String> {
            Ok(())
        }

        fn clear_all_devices(&self, timeout: std::time::Duration) -> Result<(), String> {
            self.cleared.lock().expect("cleared").push(timeout);
            self.result.clone()
        }
    }

    struct FakeWifi {
        cleared: Mutex<Vec<std::time::Duration>>,
        result: Result<(), String>,
    }

    impl FakeWifi {
        fn ok() -> Self {
            Self {
                cleared: Mutex::new(Vec::new()),
                result: Ok(()),
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                cleared: Mutex::new(Vec::new()),
                result: Err(message.to_string()),
            }
        }

        fn clear_count(&self) -> usize {
            self.cleared.lock().expect("cleared").len()
        }
    }

    impl WifiControl for FakeWifi {
        fn snapshot(&self) -> WifiSnapshot {
            WifiSnapshot::default()
        }

        fn try_command(&self, _command: WifiCommand) -> Result<(), String> {
            Ok(())
        }

        fn clear_all_networks(&self, timeout: std::time::Duration) -> Result<(), String> {
            self.cleared.lock().expect("cleared").push(timeout);
            self.result.clone()
        }
    }

    fn recorder(replies: Vec<Result<String, String>>) -> Recorder {
        Recorder {
            calls: Mutex::new(Vec::new()),
            replies: Mutex::new(replies.into()),
        }
    }

    #[test]
    fn clears_wifi_then_bluetooth_through_the_daemon_channels() {
        let wifi = FakeWifi::ok();
        let bluetooth = FakeBluetooth::ok();
        clear_wifi_and_bluetooth(&bluetooth, &wifi).expect("clear");
        assert_eq!(wifi.clear_count(), 1);
        assert_eq!(bluetooth.clear_count(), 1);
        assert_eq!(wifi.cleared.lock().expect("cleared")[0], WIFI_CLEAR_TIMEOUT);
        assert_eq!(
            bluetooth.cleared.lock().expect("cleared")[0],
            BLUETOOTH_CLEAR_TIMEOUT
        );
    }

    #[test]
    fn a_failed_wifi_wipe_fails_the_reset_closed() {
        let wifi = FakeWifi::failing("the Wi-Fi service did not answer");
        let bluetooth = FakeBluetooth::ok();
        let error = clear_wifi_and_bluetooth(&bluetooth, &wifi).expect_err("must refuse");
        assert!(
            error.0.contains("did not answer"),
            "the bus error must reach the caller: {}",
            error.0
        );
        assert_eq!(bluetooth.clear_count(), 0, "Bluetooth is not reached");
    }

    #[test]
    fn a_failed_bluetooth_wipe_fails_the_reset_closed() {
        let wifi = FakeWifi::ok();
        let bluetooth = FakeBluetooth::failing("the Bluetooth service did not answer");
        let error = clear_wifi_and_bluetooth(&bluetooth, &wifi).expect_err("must refuse");
        assert!(
            error.0.contains("did not answer"),
            "the bus error must reach the caller: {}",
            error.0
        );
        assert_eq!(wifi.clear_count(), 1, "Wi-Fi was wiped exactly once");
        assert_eq!(
            bluetooth.clear_count(),
            1,
            "the Bluetooth wipe was attempted exactly once"
        );
    }

    #[test]
    fn power_runs_the_confirmed_systemctl_action() {
        let recorder = recorder(vec![Ok(String::new()), Ok(String::new())]);
        power("reboot", &recorder).expect("reboot");
        power("poweroff", &recorder).expect("poweroff");
        assert!(power("halt", &recorder).is_err());
        let calls = recorder.calls.lock().expect("calls").clone();
        assert_eq!(
            calls[0],
            ("systemctl".to_string(), vec!["reboot".to_string()])
        );
        assert_eq!(
            calls[1],
            ("systemctl".to_string(), vec!["poweroff".to_string()])
        );
    }
}
