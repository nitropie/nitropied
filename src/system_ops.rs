//! System operations the supervisor performs outside the session tree: the
//! factory-reset hardware wipe and the confirmed power actions. The command
//! runner is injected so tests can assert the exact calls and prove that a
//! failure aborts before any data is removed.

use crate::bluetooth::BluetoothControl;
use crate::error::Refusal;
use crate::sys;
use crate::wifi::WifiControl;
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub trait CommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String>;
}

/// The longest a confirmed external power command may run before it is killed
/// and reaped.
pub const POWER_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes retained per command output stream; excess output is drained and
/// discarded so a noisy child cannot exhaust memory.
const MAX_CAPTURED_OUTPUT_BYTES: usize = 64 * 1024;
/// Bytes drained from one pipe per wait-loop pass so a continuously writing
/// child cannot hold the loop inside `drain_pipe` past its deadline.
const DRAIN_PASS_BUDGET: usize = 64 * 1024;

pub struct SystemRunner {
    timeout: Duration,
}

impl SystemRunner {
    pub const fn new() -> Self {
        Self::with_timeout(POWER_COMMAND_TIMEOUT)
    }

    pub const fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Default for SystemRunner {
    fn default() -> Self {
        Self::new()
    }
}

/// Terminates and reaps a timed-out child: SIGKILL first, then `wait` so the
/// process cannot remain a zombie or linger after the call returns.
/// `Child::kill` reports InvalidInput when the child exited between `try_wait`
/// and the signal; `wait` above has reaped it in that case.
fn terminate_and_reap(child: &mut Child) -> Result<(), String> {
    let kill = child.kill();
    let wait = child.wait();
    if let Err(error) = wait {
        return Err(format!("cannot reap the timed-out child: {error}"));
    }
    match kill {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        Err(error) => Err(format!("cannot terminate the timed-out child: {error}")),
    }
}

fn drain_pipe<R: Read>(
    pipe: &mut Option<R>,
    out: &mut Vec<u8>,
    deadline: Instant,
) -> Result<(), String> {
    let Some(reader) = pipe.as_mut() else {
        return Ok(());
    };
    let mut chunk = [0u8; 4096];
    let mut drained = 0usize;
    loop {
        if drained >= DRAIN_PASS_BUDGET || Instant::now() >= deadline {
            return Ok(());
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                *pipe = None;
                return Ok(());
            }
            Ok(count) => {
                drained += count;
                let room = MAX_CAPTURED_OUTPUT_BYTES.saturating_sub(out.len());
                let retain = count.min(room);
                out.extend_from_slice(&chunk[..retain]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                *pipe = None;
                return Err(format!("cannot read the command output: {err}"));
            }
        }
    }
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let deadline = Instant::now() + self.timeout;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("cannot run {program}: {err}"))?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        for pipe in [
            stdout.as_ref().map(|pipe| pipe.as_raw_fd()),
            stderr.as_ref().map(|pipe| pipe.as_raw_fd()),
        ]
        .into_iter()
        .flatten()
        {
            if let Err(error) = sys::set_nonblocking(pipe, true) {
                let _ = terminate_and_reap(&mut child);
                return Err(format!(
                    "cannot configure the {program} output pipe: {error}"
                ));
            }
        }
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    let termination = terminate_and_reap(&mut child);
                    return Err(match termination {
                        Ok(()) => format!("cannot wait for {program}: {error}"),
                        Err(reap) => format!("cannot wait for {program}: {error}; {reap}"),
                    });
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(match terminate_and_reap(&mut child) {
                    Ok(()) => format!(
                        "{program} {args:?} did not complete within {:?} and was terminated",
                        self.timeout
                    ),
                    Err(reap) => format!(
                        "{program} {args:?} did not complete within {:?}; {reap}",
                        self.timeout
                    ),
                });
            }
            if let Err(error) = drain_pipe(&mut stdout, &mut out, deadline)
                .and_then(|()| drain_pipe(&mut stderr, &mut err, deadline))
            {
                let _ = terminate_and_reap(&mut child);
                return Err(error);
            }
            let mut fds: Vec<libc::pollfd> = Vec::new();
            for pipe in [
                stdout.as_ref().map(|pipe| pipe.as_raw_fd()),
                stderr.as_ref().map(|pipe| pipe.as_raw_fd()),
            ]
            .into_iter()
            .flatten()
            {
                fds.push(libc::pollfd {
                    fd: pipe,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let slice = remaining.min(Duration::from_millis(10));
            if fds.is_empty() {
                std::thread::sleep(slice);
            } else {
                let timeout_ms = slice.as_millis().clamp(1, i32::MAX as u128) as i32;
                match sys::poll(&mut fds, timeout_ms) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        let _ = terminate_and_reap(&mut child);
                        return Err(format!("cannot wait for {program}: {error}"));
                    }
                }
            }
        };
        let final_drain = Instant::now() + Duration::from_millis(100);
        drain_pipe(&mut stdout, &mut out, final_drain)?;
        drain_pipe(&mut stderr, &mut err, final_drain)?;
        if !status.success() {
            let stderr = String::from_utf8_lossy(&err);
            return Err(format!(
                "{program} {args:?} failed with {:?}: {}",
                status.code(),
                stderr.trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

/// The runner call deadline reserves this margin after hardware cleanup for
/// SQLite persistence and the runner reply.
pub const FACTORY_RESET_REPLY_MARGIN: Duration = Duration::from_secs(5);
/// The shared Wi-Fi and Bluetooth cleanup budget inside the 30-second runner
/// call deadline.
pub const FACTORY_RESET_CLEANUP_BUDGET: Duration = Duration::from_secs(25);

/// Removes every saved Wi-Fi network and every Bluetooth device. Both wipes
/// share one absolute deadline that leaves the runner reply margin, so a
/// stalled hardware bus cannot consume the complete 30-second runner call. A
/// failure is returned before the caller wipes profile data.
pub fn clear_wifi_and_bluetooth(
    bluetooth: &dyn BluetoothControl,
    wifi: &dyn WifiControl,
) -> Result<(), Refusal> {
    let deadline = Instant::now() + FACTORY_RESET_CLEANUP_BUDGET;
    clear_wifi_and_bluetooth_until(bluetooth, wifi, deadline)
}

pub(crate) fn clear_wifi_and_bluetooth_until(
    bluetooth: &dyn BluetoothControl,
    wifi: &dyn WifiControl,
    deadline: Instant,
) -> Result<(), Refusal> {
    wifi.clear_all_networks(deadline).map_err(Refusal)?;
    bluetooth.clear_all_devices(deadline).map_err(Refusal)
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
        cleared: Mutex<Vec<Instant>>,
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

        fn clear_all_devices(&self, deadline: Instant) -> Result<(), String> {
            self.cleared.lock().expect("cleared").push(deadline);
            self.result.clone()
        }
    }

    struct FakeWifi {
        cleared: Mutex<Vec<Instant>>,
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

        fn clear_all_networks(&self, deadline: Instant) -> Result<(), String> {
            self.cleared.lock().expect("cleared").push(deadline);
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
    fn the_factory_reset_budget_respects_the_runner_deadline_with_a_reply_margin() {
        assert_eq!(
            FACTORY_RESET_CLEANUP_BUDGET + FACTORY_RESET_REPLY_MARGIN,
            crate::protocol::RUNNER_CALL_DEADLINE,
            "cleanup plus the persistence/reply margin must fit the runner call deadline"
        );
        assert!(
            FACTORY_RESET_REPLY_MARGIN > Duration::ZERO,
            "the reply margin must be explicit and positive"
        );
    }

    #[test]
    fn clears_wifi_then_bluetooth_with_one_shared_absolute_deadline() {
        let wifi = FakeWifi::ok();
        let bluetooth = FakeBluetooth::ok();
        let before = Instant::now();
        clear_wifi_and_bluetooth(&bluetooth, &wifi).expect("clear");
        let after = Instant::now();
        assert_eq!(wifi.clear_count(), 1);
        assert_eq!(bluetooth.clear_count(), 1);
        let wifi_deadline = wifi.cleared.lock().expect("cleared")[0];
        let bluetooth_deadline = bluetooth.cleared.lock().expect("cleared")[0];
        assert_eq!(
            wifi_deadline, bluetooth_deadline,
            "both wipes must share the same absolute deadline"
        );
        assert!(
            wifi_deadline >= before + FACTORY_RESET_CLEANUP_BUDGET
                && wifi_deadline <= after + FACTORY_RESET_CLEANUP_BUDGET,
            "the deadline must be the cleanup budget from now"
        );
        assert!(
            wifi_deadline < before + crate::protocol::RUNNER_CALL_DEADLINE,
            "the deadline must leave the reply margin inside the runner deadline"
        );
    }

    #[test]
    fn an_expired_shared_deadline_stops_before_bluetooth() {
        struct DeadlineWaitingWifi {
            deadlines: Mutex<Vec<Instant>>,
        }
        impl WifiControl for DeadlineWaitingWifi {
            fn snapshot(&self) -> WifiSnapshot {
                WifiSnapshot::default()
            }
            fn try_command(&self, _command: WifiCommand) -> Result<(), String> {
                Ok(())
            }
            fn clear_all_networks(&self, deadline: Instant) -> Result<(), String> {
                self.deadlines.lock().expect("deadlines").push(deadline);
                let wait = deadline.saturating_duration_since(Instant::now());
                assert!(wait <= Duration::from_millis(100));
                std::thread::sleep(wait);
                Err("the Wi-Fi service did not answer within the cleanup deadline".to_string())
            }
        }
        let wifi = DeadlineWaitingWifi {
            deadlines: Mutex::new(Vec::new()),
        };
        let bluetooth = FakeBluetooth::ok();
        let deadline = Instant::now() + Duration::from_millis(60);
        let started = Instant::now();
        let error = clear_wifi_and_bluetooth_until(&bluetooth, &wifi, deadline)
            .expect_err("a stalled Wi-Fi wipe must fail closed");
        assert!(error.0.contains("did not answer"), "{}", error.0);
        assert_eq!(
            bluetooth.clear_count(),
            0,
            "Bluetooth must not start after the deadline"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the expired cleanup budget must end promptly"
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

    #[test]
    fn system_runner_captures_successful_output() {
        let output = SystemRunner::with_timeout(Duration::from_secs(2))
            .run("sh", &["-c", "printf hello"])
            .expect("a short command completes");
        assert_eq!(output, "hello");
    }

    fn kill_and_check_reaped(pid: i32) {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match sys::kill(pid, 0) {
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => break,
                Err(error) => {
                    panic!("the timed-out child {pid} was not terminated and reaped: {error}")
                }
                Ok(()) => {
                    assert!(
                        Instant::now() < deadline,
                        "the timed-out child {pid} is still alive or a zombie"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    #[test]
    fn system_runner_caps_retained_output() {
        let output = SystemRunner::with_timeout(Duration::from_secs(5))
            .run(
                "sh",
                &[
                    "-c",
                    "i=0; while [ \"$i\" -lt 8000 ]; do printf '0123456789'; i=$((i+1)); done",
                ],
            )
            .expect("a noisy but finite command completes");
        assert_eq!(output.len(), MAX_CAPTURED_OUTPUT_BYTES);
        assert!(output.starts_with("0123456789"));
    }

    #[test]
    fn system_runner_times_out_a_continuously_writing_command_and_reaps_it() {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let pidfile = std::env::temp_dir().join(format!(
            "nitropie-stalled-flood-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let runner = SystemRunner::with_timeout(Duration::from_millis(150));
        let started = Instant::now();
        let error = runner
            .run(
                "sh",
                &[
                    "-c",
                    "echo $$ > \"$1\"; while :; do printf '0123456789abcdef'; done",
                    "sh",
                    pidfile.to_str().expect("pidfile path"),
                ],
            )
            .expect_err("a continuously writing command must still time out");
        let elapsed = started.elapsed();
        assert!(
            error.contains("did not complete"),
            "the timeout must be reported: {error}"
        );
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(3),
            "the timeout must be timely, took {elapsed:?}"
        );
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("the fake wrote its pid")
            .trim()
            .parse()
            .expect("pid");
        let _ = std::fs::remove_file(&pidfile);
        kill_and_check_reaped(pid);
    }

    #[test]
    fn system_runner_times_out_a_stalled_command_and_reaps_it() {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let pidfile = std::env::temp_dir().join(format!(
            "nitropie-stalled-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let runner = SystemRunner::with_timeout(Duration::from_millis(150));
        let started = Instant::now();
        let error = runner
            .run(
                "sh",
                &[
                    "-c",
                    "echo $$ > \"$1\"; exec sleep 30",
                    "sh",
                    pidfile.to_str().expect("pidfile path"),
                ],
            )
            .expect_err("a stalled command must fail");
        let elapsed = started.elapsed();
        assert!(
            error.contains("did not complete"),
            "the timeout must be reported: {error}"
        );
        assert!(
            elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(3),
            "the timeout must be timely, took {elapsed:?}"
        );
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("the fake wrote its pid")
            .trim()
            .parse()
            .expect("pid");
        let _ = std::fs::remove_file(&pidfile);
        kill_and_check_reaped(pid);
    }
}
