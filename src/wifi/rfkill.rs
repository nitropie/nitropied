use super::types::{RfkillEvent, RFKILL_TYPE_WLAN};
use crate::sys::log_event;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;

pub(super) const RFKILL_PATH: &str = "/dev/rfkill";
const RFKILL_OP_CHANGE_ALL: u8 = 3;
const RFKILL_EVENT_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RfkillWatchMode {
    Watch,
    Disabled,
}

fn rfkill_watch_mode(metadata: &std::fs::Metadata) -> RfkillWatchMode {
    if metadata.is_file() {
        RfkillWatchMode::Disabled
    } else {
        RfkillWatchMode::Watch
    }
}

fn rfkill_change_all_bytes(powered: bool) -> [u8; RFKILL_EVENT_SIZE] {
    let mut bytes = [0u8; RFKILL_EVENT_SIZE];
    bytes[4] = RFKILL_TYPE_WLAN;
    bytes[5] = RFKILL_OP_CHANGE_ALL;
    bytes[6] = if powered { 0 } else { 1 };
    bytes
}

fn parse_rfkill_event(bytes: &[u8]) -> Option<RfkillEvent> {
    if bytes.len() != RFKILL_EVENT_SIZE {
        return None;
    }
    Some(RfkillEvent {
        idx: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        kind: bytes[4],
        op: bytes[5],
        soft: bytes[6],
        hard: bytes[7],
    })
}

#[derive(Default)]
pub(super) struct RfkillDrain {
    pub(super) events: Vec<RfkillEvent>,
    pub(super) ended: bool,
}

pub(super) struct Rfkill {
    source: Option<tokio::io::unix::AsyncFd<std::fs::File>>,
    file: Option<std::fs::File>,
}

impl Rfkill {
    pub(super) fn open(path: &str) -> Option<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let mode = rfkill_watch_mode(&file.metadata().ok()?);
        match mode {
            RfkillWatchMode::Disabled => Some(Self {
                source: None,
                file: Some(file),
            }),
            RfkillWatchMode::Watch => match register_rfkill(file) {
                Ok(source) => Some(Self {
                    source: Some(source),
                    file: None,
                }),
                Err(error) => {
                    log_event("wifi-rfkill", &format!("could not watch {path}: {error}"));
                    None
                }
            },
        }
    }

    pub(super) fn watched(&self) -> bool {
        self.source.is_some()
    }

    fn writable(&self) -> Option<&std::fs::File> {
        match (&self.source, &self.file) {
            (Some(source), _) => Some(source.get_ref()),
            (_, Some(file)) => Some(file),
            _ => None,
        }
    }

    pub(super) fn write_event(&self, powered: bool) -> Result<(), String> {
        let Some(file) = self.writable() else {
            return Err("the Wi-Fi radio state could not be changed".to_string());
        };
        let bytes = rfkill_change_all_bytes(powered);
        let written = crate::sys::write_fd(file.as_raw_fd(), &bytes)
            .map_err(|error| format!("the Wi-Fi radio state could not be changed: {error}"))?;
        if written == bytes.len() {
            Ok(())
        } else {
            Err(format!(
                "the Wi-Fi radio state could not be changed: {}",
                std::io::Error::new(std::io::ErrorKind::WriteZero, "short write")
            ))
        }
    }

    pub(super) async fn next_events(&mut self) -> RfkillDrain {
        let Some(source) = &self.source else {
            return RfkillDrain::default();
        };
        loop {
            let mut guard = match source.readable().await {
                Ok(guard) => guard,
                Err(_) => {
                    return RfkillDrain {
                        events: Vec::new(),
                        ended: true,
                    }
                }
            };
            match guard.try_io(|inner| drain_rfkill(inner.get_ref())) {
                Ok(Ok(drain)) => return drain,
                Ok(Err(_)) => {
                    return RfkillDrain {
                        events: Vec::new(),
                        ended: true,
                    }
                }
                Err(_) => continue,
            }
        }
    }
}

/// Registers an owned rfkill file with the current Tokio reactor.
///
/// The file is moved into the `AsyncFd` and stays open for the `AsyncFd`'s
/// entire lifetime; this wrapper never exposes or replaces the descriptor.
#[allow(deprecated)]
fn register_rfkill(
    file: std::fs::File,
) -> std::io::Result<tokio::io::unix::AsyncFd<std::fs::File>> {
    tokio::io::unix::AsyncFd::new(file)
}

fn drain_rfkill(file: &std::fs::File) -> std::io::Result<RfkillDrain> {
    let mut drain = RfkillDrain::default();
    loop {
        let mut buffer = [0u8; RFKILL_EVENT_SIZE];
        match crate::sys::read_fd(file.as_raw_fd(), &mut buffer) {
            Ok(count) if count == RFKILL_EVENT_SIZE => {
                if let Some(event) = parse_rfkill_event(&buffer) {
                    drain.events.push(event);
                }
                continue;
            }
            Ok(0) => {
                drain.ended = true;
                break;
            }
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if drain.events.is_empty() && !drain.ended {
                    return Err(error);
                }
                break;
            }
            Err(error) => {
                log_event(
                    "wifi-rfkill",
                    &format!("could not read the rfkill event: {error}"),
                );
                break;
            }
        }
    }
    Ok(drain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("nitropie-wifi-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).expect("write the temporary file");
        path
    }

    #[test]
    fn a_regular_rfkill_file_is_not_watched() {
        let path = temporary_file("rfkill-regular", b"");
        let metadata = std::fs::metadata(&path).expect("metadata");
        assert_eq!(
            rfkill_watch_mode(&metadata),
            RfkillWatchMode::Disabled,
            "a regular file must not be watched: epoll would spin on the always-ready EOF"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_rfkill_change_all_event_targets_the_wlan_radio() {
        assert_eq!(RFKILL_TYPE_WLAN, 1);
        assert_eq!(
            rfkill_change_all_bytes(true),
            [0, 0, 0, 0, 1, 3, 0, 0],
            "CHANGE_ALL for WLAN with soft unblocked"
        );
        assert_eq!(
            rfkill_change_all_bytes(false),
            [0, 0, 0, 0, 1, 3, 1, 0],
            "CHANGE_ALL for WLAN with a soft block"
        );
    }

    #[test]
    fn rfkill_events_keep_the_kernel_layout() {
        let event = parse_rfkill_event(&rfkill_change_all_bytes(false)).expect("an event");
        assert_eq!(
            event,
            RfkillEvent {
                idx: 0,
                kind: RFKILL_TYPE_WLAN,
                op: RFKILL_OP_CHANGE_ALL,
                soft: 1,
                hard: 0,
            }
        );
        assert!(parse_rfkill_event(&[0; RFKILL_EVENT_SIZE - 1]).is_none());
    }

    #[test]
    fn a_regular_rfkill_file_reaches_eof_and_stops() {
        let mut contents = Vec::new();
        contents.extend_from_slice(&rfkill_change_all_bytes(true));
        let mut bluetooth = rfkill_change_all_bytes(false);
        bluetooth[4] = 2;
        contents.extend_from_slice(&bluetooth);

        let path = temporary_file("rfkill-drain", &contents);
        let file = std::fs::File::open(&path).expect("open");
        let drain = drain_rfkill(&file).expect("drain");

        assert_eq!(drain.events.len(), 2);
        assert_eq!(drain.events[0].kind, RFKILL_TYPE_WLAN);
        assert_eq!(drain.events[0].soft, 0);
        assert_eq!(drain.events[1].kind, 2);
        assert!(
            drain.ended,
            "a regular file reaches EOF and must not stay watched"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_rfkill_path_is_not_watched() {
        assert!(Rfkill::open("/nonexistent/nitropie-rfkill").is_none());
    }

    #[test]
    fn a_regular_rfkill_file_accepts_a_write_without_watching() {
        let path = temporary_file("rfkill-write", b"");
        let rfkill = Rfkill::open(path.to_str().expect("utf8 path")).expect("open rfkill");
        assert!(!rfkill.watched());
        rfkill.write_event(true).expect("write event");
        assert_eq!(
            std::fs::read(&path).expect("read event"),
            rfkill_change_all_bytes(true)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rfkill_short_and_invalid_events_are_rejected() {
        assert!(parse_rfkill_event(&[]).is_none());
        assert!(parse_rfkill_event(&[0; RFKILL_EVENT_SIZE - 1]).is_none());
        assert!(parse_rfkill_event(&[0; RFKILL_EVENT_SIZE + 1]).is_none());

        let path = temporary_file("rfkill-invalid", &[1, 2, 3, 4, 5]);
        let file = std::fs::File::open(&path).expect("open");
        let drain = drain_rfkill(&file).expect("drain stops on a partial event");
        assert!(drain.events.is_empty(), "a partial event is not parsed");
        assert!(!drain.ended, "the short read stops without claiming EOF");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rfkill_write_failures_are_reported() {
        let empty = Rfkill {
            source: None,
            file: None,
        };
        assert_eq!(
            empty.write_event(true).expect_err("no rfkill file"),
            "the Wi-Fi radio state could not be changed"
        );

        let path = temporary_file("rfkill-readonly", b"");
        let file = std::fs::File::open(&path).expect("read-only file");
        let read_only = Rfkill {
            source: None,
            file: Some(file),
        };
        let error = read_only
            .write_event(true)
            .expect_err("a read-only descriptor cannot be written");
        assert!(
            error.starts_with("the Wi-Fi radio state could not be changed: "),
            "{error}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rfkill_read_failures_stop_the_drain_without_panicking() {
        let path = temporary_file("rfkill-writeonly", b"");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("write-only file");
        let drain = drain_rfkill(&file).expect("a read error stops the drain");
        assert!(drain.events.is_empty());
        assert!(!drain.ended);
        let _ = std::fs::remove_file(&path);
    }
}
