use super::*;
use crate::display::fakes::{monitor, FakeDrm, ManualClock, MemoryStore};
use crate::display::Size;

const FULL: &str = "1920x1080@60";
const HD: &str = "1280x720@60";
const UHD: &str = "3840x2160@30";

struct Rig {
    live: LiveDisplay,
    store: MemoryStore,
    clock: ManualClock,
}

fn stored(mode: &str) -> StoredDisplay {
    StoredDisplay {
        output: "HDMI-A-1".to_string(),
        mode: mode.to_string(),
        updated_by: "admin-1".to_string(),
        updated_at: "2026-12-01T00:00:00Z".to_string(),
    }
}

fn rig_with(config: DisplayConfig, outputs: Vec<Output>, store: MemoryStore) -> Rig {
    let clock = ManualClock::new();
    let live = LiveDisplay::new(
        config,
        Box::new(FakeDrm(Ok(outputs))),
        Box::new(store.clone()),
        Box::new(clock.clone()),
    );
    Rig { live, store, clock }
}

fn rig() -> Rig {
    rig_with(
        DisplayConfig::default(),
        vec![monitor()],
        MemoryStore::with(stored(FULL)),
    )
}

fn effective(status: &DisplayStatus) -> String {
    status.device.as_ref().unwrap().mode.id.to_string()
}

#[test]
fn apply_makes_the_candidate_effective_without_touching_the_store() {
    let rig = rig();
    let status = rig.live.apply("HDMI-A-1", HD).unwrap();
    let pending = status.pending.clone().expect("pending");
    assert_eq!(
        (pending.output.as_str(), pending.mode.as_str()),
        ("HDMI-A-1", HD)
    );
    assert_eq!(pending.remaining_ms, 10_000);
    assert_eq!(effective(&status), HD);
    assert_eq!(status.stored, Some(stored(FULL)));
    assert_eq!(rig.store.saves(), 0);
    let answer = rig.live.resolve(Preference::Default, &Accept::Any).unwrap();
    assert_eq!(answer.mode.id.to_string(), HD);
}

#[test]
fn apply_refuses_choices_the_live_snapshot_cannot_honour() {
    let mut off = monitor();
    off.name = "HDMI-A-2".to_string();
    off.connected = false;
    off.index = None;
    let rig = rig_with(
        DisplayConfig {
            max_mode: Some(Size::new(1920, 1080).unwrap()),
            default_mode: None,
        },
        vec![monitor(), off],
        MemoryStore::default(),
    );
    for (output, mode, needle) in [
        ("DP-9", FULL, "unknown display output"),
        ("HDMI-A-2", FULL, "is not connected"),
        ("HDMI-A-1", "1920x1080", "not a canonical mode id"),
        ("HDMI-A-1", "1920x1080@60.00", "not a canonical mode id"),
        ("HDMI-A-1", "1920x1080@59.94", "not a canonical mode id"),
        ("HDMI-A-1", "1920x1080@50i", "not a canonical mode id"),
        ("HDMI-A-1", "1920x1080@50.00i", "not a canonical mode id"),
        ("HDMI-A-1", "1024x768@60", "is not available"),
        ("HDMI-A-1", UHD, "is not available"),
    ] {
        let err = rig.live.apply(output, mode).expect_err(needle);
        assert!(err.0.contains(needle), "{output} {mode}: {}", err.0);
    }
    assert!(rig.live.status().unwrap().pending.is_none());
    assert_eq!(rig.live.next_deadline(), None);
}

#[test]
fn a_cap_ignored_output_accepts_any_of_its_modes() {
    let rig = rig_with(
        DisplayConfig {
            max_mode: Some(Size::new(640, 480).unwrap()),
            default_mode: None,
        },
        vec![monitor()],
        MemoryStore::default(),
    );
    assert!(rig.live.apply("HDMI-A-1", UHD).is_ok());
}

#[test]
fn only_one_change_can_be_pending() {
    let rig = rig();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    let err = rig.live.apply("HDMI-A-1", UHD).expect_err("second apply");
    assert_eq!(err.0, "a display change is already awaiting confirmation");
    let pending = rig.live.status().unwrap().pending.unwrap();
    assert_eq!(pending.mode, HD);
}

#[test]
fn confirm_persists_the_candidate_and_clears_pending() {
    let rig = rig();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    rig.clock.advance(Duration::from_secs(9));
    let status = rig
        .live
        .confirm("operator", "2026-12-02T10:00:00Z")
        .unwrap();
    assert!(status.pending.is_none());
    let row = status.stored.clone().expect("stored");
    assert_eq!(row.mode, HD);
    assert_eq!(row.updated_by, "operator");
    assert_eq!(row.updated_at, "2026-12-02T10:00:00Z");
    assert_eq!(rig.store.load().unwrap(), Some(row));
    assert_eq!(effective(&status), HD);
    assert_eq!(rig.store.saves(), 1);
    assert!(rig.live.confirm("operator", "x").is_err());
}

#[test]
fn confirm_inside_the_server_grace_still_succeeds_and_after_it_is_refused() {
    let rig = rig();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    rig.clock.advance(Duration::from_millis(14_999));
    let status = rig.live.status().unwrap();
    assert_eq!(status.pending.expect("pending in grace").remaining_ms, 0);
    assert!(rig.live.confirm("operator", "now").is_ok());

    let late = self::rig();
    late.live.apply("HDMI-A-1", HD).unwrap();
    late.clock.advance(Duration::from_secs(15));
    let err = late.live.confirm("operator", "now").expect_err("expired");
    assert_eq!(err.0, "no display change is awaiting confirmation");
    assert_eq!(late.store.saves(), 0);
    assert_eq!(late.store.load().unwrap(), Some(stored(FULL)));
}

#[test]
fn confirm_and_revert_refuse_when_nothing_is_pending() {
    let rig = rig();
    assert_eq!(
        rig.live.confirm("operator", "now").unwrap_err().0,
        "no display change is awaiting confirmation"
    );
    assert_eq!(
        rig.live.revert().unwrap_err().0,
        "no display change is awaiting confirmation"
    );
    assert_eq!(rig.store.saves(), 0);
}

#[test]
fn revert_drops_the_candidate_and_leaves_the_stored_row() {
    let rig = rig();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    let status = rig.live.revert().unwrap();
    assert!(status.pending.is_none());
    assert_eq!(effective(&status), FULL);
    assert_eq!(rig.store.saves(), 0);
    assert_eq!(rig.store.load().unwrap(), Some(stored(FULL)));
    assert!(rig.live.apply("HDMI-A-1", UHD).is_ok());
}

#[test]
fn expiry_drops_the_candidate_and_reports_it_once() {
    let rig = rig();
    assert_eq!(rig.live.take_change(), Some(DisplayChange::Initial));
    rig.live.apply("HDMI-A-1", HD).unwrap();
    assert_eq!(rig.live.take_change(), Some(DisplayChange::Applied));
    let deadline = rig.live.next_deadline().expect("deadline");
    rig.clock.advance(Duration::from_secs(14));
    rig.live.tick();
    assert_eq!(rig.live.take_change(), None);
    rig.clock.advance(Duration::from_secs(1));
    assert!(rig.clock_now() >= deadline);
    rig.live.tick();
    assert_eq!(rig.live.take_change(), Some(DisplayChange::Expired));
    assert_eq!(rig.live.take_change(), None);
    let status = rig.live.status().unwrap();
    assert!(status.pending.is_none());
    assert_eq!(effective(&status), FULL);
    assert_eq!(rig.store.saves(), 0);
    assert_eq!(rig.live.next_deadline(), None);
}

#[test]
fn confirm_and_revert_report_their_change() {
    let rig = rig();
    rig.live.take_change();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    rig.live.revert().unwrap();
    assert_eq!(rig.live.take_change(), Some(DisplayChange::Reverted));
    rig.live.apply("HDMI-A-1", HD).unwrap();
    rig.live.confirm("operator", "now").unwrap();
    assert_eq!(rig.live.take_change(), Some(DisplayChange::Confirmed));
}

#[test]
fn a_failing_save_keeps_the_change_pending() {
    let rig = rig();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    rig.store.fail_saves();
    let err = rig.live.confirm("operator", "now").expect_err("save fails");
    assert_eq!(err.0, "disk full");
    assert_eq!(rig.live.status().unwrap().pending.unwrap().mode, HD);
    assert_eq!(rig.store.saves(), 0);
}

#[test]
fn a_restart_reads_the_stored_row_and_has_no_pending_change() {
    let rig = rig();
    rig.live.apply("HDMI-A-1", HD).unwrap();
    rig.live.confirm("operator", "now").unwrap();
    rig.live.apply("HDMI-A-1", UHD).unwrap();
    let restarted = rig_with(DisplayConfig::default(), vec![monitor()], rig.store.clone());
    let status = restarted.live.status().unwrap();
    assert!(status.pending.is_none());
    assert_eq!(effective(&status), HD);
    assert_eq!(restarted.live.take_change(), Some(DisplayChange::Initial));
}

#[test]
fn a_store_that_cannot_be_read_refuses_status() {
    struct Broken;
    impl DisplayStore for Broken {
        fn load(&self) -> Result<Option<StoredDisplay>, String> {
            Err("locked".to_string())
        }
        fn save(&self, _stored: &StoredDisplay) -> Result<(), String> {
            Err("locked".to_string())
        }
    }
    let live = LiveDisplay::new(
        DisplayConfig::default(),
        Box::new(FakeDrm(Ok(vec![monitor()]))),
        Box::new(Broken),
        Box::new(ManualClock::new()),
    );
    assert_eq!(live.status().unwrap_err().0, "locked");
}

impl Rig {
    fn clock_now(&self) -> Instant {
        use crate::display::Clock;
        self.clock.now()
    }
}
