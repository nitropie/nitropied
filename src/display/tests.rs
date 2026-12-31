use super::control::{build_status, PendingTransaction, StoredDisplay};
use super::enumerate::{card_paths, outputs_from_connectors, pick_card};
use super::fakes::{mode, monitor, output, FakeDrm, CARD};
use super::resolve::{device, resolve, Reason, ResolveError, Selection};
use super::*;
use crate::sys::drm::{RawConnector, RawMode};
use std::io;
use std::path::PathBuf;

fn id(text: &str) -> ModeId {
    ModeId::parse(text).expect("canonical id")
}

fn size(width: u32, height: u32) -> Size {
    Size::new(width, height).expect("size")
}

fn config(cap: Option<Size>, default: Option<&str>) -> DisplayConfig {
    DisplayConfig {
        max_mode: cap,
        default_mode: default.map(id),
    }
}

fn ask(
    outputs: &[Output],
    config: &DisplayConfig,
    selection: Option<Selection<'_>>,
    prefer: &str,
    accept: &Accept,
) -> Result<Answer, ResolveError> {
    resolve(
        outputs,
        config,
        selection,
        Preference::parse(prefer).expect("preference"),
        accept,
    )
}

fn answer_mode(answer: &Answer) -> String {
    answer.mode.id.to_string()
}

#[test]
fn canonical_mode_ids_round_trip() {
    for text in ["1920x1080@60", "1920x1080@50", "720x480@60", "3840x2160@30"] {
        assert_eq!(id(text).to_string(), text);
    }
    assert_eq!(id("1920x1080@60").hz, 60);
    assert_eq!(id("3840x2160@30").size, size(3840, 2160));
}

#[test]
fn malformed_mode_ids_are_rejected() {
    for text in [
        "",
        "1920x1080",
        "1920x1080@",
        "1920x1080@60.",
        "1920x1080@.5",
        "01920x1080@60",
        "1920x1080@060",
        "1920x1080@00",
        "0x1080@60",
        "1920x0@60",
        "1920x1080@0",
        "1920x1080@-60",
        "1920x1080@6e1",
        "1920x1080@+60",
        "1920x1080@ 60",
        " 1920x1080@60",
        "1920X1080@60",
        "65536x1080@60",
        "1920x1080@99999999999",
        "max:1920x1080",
    ] {
        assert!(ModeId::parse(text).is_err(), "{text:?} must be rejected");
    }
}

#[test]
fn the_earlier_two_decimal_and_interlaced_ids_are_refused_with_the_reason() {
    for text in [
        "1920x1080@60.00",
        "1920x1080@59.94",
        "1920x1080@60.0",
        "1920x1080@60.000",
        "1920x1080@50i",
        "1920x1080@50.00i",
        "720x480@59.94i",
        "1920x1080@60.00I",
    ] {
        let err = ModeId::parse(text).expect_err(text);
        assert!(
            err.0.contains("whole hertz") && err.0.contains("two-decimal"),
            "{text:?}: {}",
            err.0
        );
        assert!(
            serde_json::from_value::<ModeId>(serde_json::json!(text)).is_err(),
            "{text:?} must not deserialize"
        );
    }
}

#[test]
fn mode_ids_round_the_refresh_to_whole_hertz_half_up() {
    for (milli_hz, expected) in [
        (60_000, "1920x1080@60"),
        (59_940, "1920x1080@60"),
        (50_000, "1920x1080@50"),
        (59_500, "1920x1080@60"),
        (59_499, "1920x1080@59"),
        (24_000, "1920x1080@24"),
        (23_976, "1920x1080@24"),
        (500, "1920x1080@1"),
    ] {
        assert_eq!(
            mode(1920, 1080, milli_hz).id.to_string(),
            expected,
            "{milli_hz} mHz"
        );
    }
}

#[test]
fn a_mode_carries_the_integer_and_the_exact_refresh() {
    let mode = mode(1920, 1080, 59_940);
    assert_eq!((mode.refresh_hz, mode.refresh_milli_hz), (60, 59_940));
    let json = serde_json::to_value(&mode).expect("serialize");
    assert_eq!(json["refreshHz"], 60);
    assert_eq!(json["refreshMilliHz"], 59_940);
    assert_eq!(json["id"], "1920x1080@60");
    assert_eq!(json["interlaced"], false);
    assert_eq!(serde_json::from_value::<Mode>(json).expect("parse"), mode);
}

#[test]
fn a_rate_that_rounds_to_zero_has_no_mode() {
    assert!(Mode::new(1920, 1080, 499).is_none());
    assert!(Mode::new(1920, 1080, 0).is_none());
    assert!(Mode::new(0, 1080, 60_000).is_none());
    assert!(Mode::new(1920, 0, 60_000).is_none());
}

#[test]
fn refresh_is_computed_from_the_drm_timings_like_the_kernel_does() {
    assert_eq!(
        refresh_milli_hz(148_500, 2200, 1125, 0, false),
        Some(60_000)
    );
    assert_eq!(
        refresh_milli_hz(148_352, 2200, 1125, 0, false),
        Some(59_940)
    );
    assert_eq!(refresh_milli_hz(50_350, 800, 525, 0, true), Some(59_940));
    assert_eq!(refresh_milli_hz(50_350, 800, 525, 2, false), Some(59_940));
    assert_eq!(refresh_milli_hz(50_350, 800, 525, 1, false), Some(119_881));
}

#[test]
fn timings_that_describe_no_signal_have_no_refresh() {
    assert_eq!(refresh_milli_hz(0, 2200, 1125, 0, false), None);
    assert_eq!(refresh_milli_hz(148_500, 0, 1125, 0, false), None);
    assert_eq!(refresh_milli_hz(148_500, 2200, 0, 0, false), None);
}

#[test]
fn preferences_parse_to_the_three_forms() {
    assert_eq!(Preference::parse("default").unwrap(), Preference::Default);
    assert_eq!(
        Preference::parse("1920x1080@60").unwrap(),
        Preference::Exact(id("1920x1080@60"))
    );
    assert_eq!(
        Preference::parse("max:1280x720").unwrap(),
        Preference::Max(size(1280, 720))
    );
}

#[test]
fn malformed_preferences_are_rejected() {
    for text in [
        "",
        "Default",
        "defaults",
        "max:",
        "max:1920",
        "max:1920x1080@60",
        "max:0x720",
        "max:1280x720i",
        "fast",
        "1920x1080",
        "1920x1080@60.00",
        "1920x1080@59.94",
        "1920x1080@50i",
        "1920x1080@50.00i",
        "1920x1080@0",
        "1920x1080@060",
    ] {
        assert!(
            Preference::parse(text).is_err(),
            "{text:?} must be rejected"
        );
    }
}

#[test]
fn sizes_are_canonical_and_bounded() {
    assert_eq!(Size::parse("1920x1080").unwrap(), size(1920, 1080));
    for text in [
        "",
        "1920x",
        "x1080",
        "1920*1080",
        "0x720",
        "-1x720",
        "01x1",
        "99999x1",
        "1x1x1",
    ] {
        assert!(Size::parse(text).is_err(), "{text:?} must be rejected");
    }
    assert!(Size::new(0, 1).is_err());
    assert!(Size::new(1, 0).is_err());
}

#[test]
fn accept_is_any_or_a_non_empty_list_of_valid_sizes() {
    assert_eq!(Accept::from_sizes(None).unwrap(), Accept::Any);
    assert!(Accept::from_sizes(Some(Vec::new())).is_err());
    let bad = Size {
        width: 0,
        height: 720,
    };
    assert!(Accept::from_sizes(Some(vec![bad])).is_err());
    let accept = Accept::from_sizes(Some(vec![size(1280, 720)])).unwrap();
    assert!(accept.allows(&mode(1280, 720, 60_000)));
    assert!(!accept.allows(&mode(1920, 1080, 60_000)));
    assert!(Accept::Any.allows(&mode(1920, 1080, 60_000)));
}

fn raw(
    clock: u32,
    w: u16,
    h: u16,
    htotal: u16,
    vtotal: u16,
    flags: u32,
    preferred: bool,
) -> RawMode {
    RawMode {
        clock,
        hdisplay: w,
        vdisplay: h,
        htotal,
        vtotal,
        vscan: 0,
        flags,
        preferred,
    }
}

fn connector(kind: u32, kind_id: u32, connected: bool, modes: Vec<RawMode>) -> RawConnector {
    RawConnector {
        connector_type: kind,
        connector_type_id: kind_id,
        connected,
        modes,
    }
}

#[test]
fn connectors_become_named_outputs_indexed_among_the_connected_ones() {
    let outputs = outputs_from_connectors(
        CARD,
        &[
            connector(14, 1, false, vec![]),
            connector(
                11,
                1,
                true,
                vec![raw(148_500, 1920, 1080, 2200, 1125, 0, true)],
            ),
            connector(
                10,
                3,
                true,
                vec![raw(148_500, 1920, 1080, 2200, 1125, 0, true)],
            ),
            connector(99, 7, false, vec![]),
        ],
    );
    let names: Vec<&str> = outputs.iter().map(|output| output.name.as_str()).collect();
    assert_eq!(names, ["eDP-1", "HDMI-A-1", "DP-3", "Unknown-7"]);
    let indexes: Vec<Option<u32>> = outputs.iter().map(|output| output.index).collect();
    assert_eq!(indexes, [None, Some(0), Some(1), None]);
    assert!(outputs.iter().all(|output| output.card == CARD));
    assert!(!outputs[0].connected && outputs[1].connected);
}

#[test]
fn the_first_of_duplicate_mode_ids_is_kept_in_drm_order() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(148_352, 1920, 1080, 2200, 1125, 0, false),
                raw(74_250, 1280, 720, 1650, 750, 0, false),
                raw(148_500, 1920, 1080, 2200, 1125, 0, false),
            ],
        )],
    );
    let modes = &outputs[0].modes;
    assert_eq!(modes.len(), 2);
    assert_eq!(modes[0].refresh_milli_hz, 59_940, "59.94 Hz came first");
    assert_eq!(modes[0].id.to_string(), "1920x1080@60");
    assert_eq!(modes[1].id.to_string(), "1280x720@60");

    let reversed = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(148_500, 1920, 1080, 2200, 1125, 0, false),
                raw(148_352, 1920, 1080, 2200, 1125, 0, false),
            ],
        )],
    );
    assert_eq!(reversed[0].modes.len(), 1);
    assert_eq!(reversed[0].modes[0].refresh_milli_hz, 60_000);
}

#[test]
fn interlaced_modes_are_dropped_even_when_nothing_else_is_left() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(74_250, 1920, 1080, 2640, 1125, 1 << 4, false),
                raw(148_500, 1920, 1080, 2200, 1125, 0, false),
                raw(13_500, 720, 480, 858, 525, 1 << 4, false),
            ],
        )],
    );
    let ids: Vec<String> = outputs[0].modes.iter().map(|m| m.id.to_string()).collect();
    assert_eq!(ids, ["1920x1080@60"]);
    assert!(outputs[0].modes.iter().all(|mode| !mode.interlaced));

    let only_interlaced = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![raw(74_250, 1920, 1080, 2640, 1125, 1 << 4, true)],
        )],
    );
    assert!(only_interlaced[0].modes.is_empty());
    assert!(only_interlaced[0].preferred.is_none());
}

#[test]
fn an_interlaced_preferred_mode_is_never_the_preferred_mode() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(74_250, 1920, 1080, 2640, 1125, 1 << 4, true),
                raw(148_500, 1920, 1080, 2200, 1125, 0, false),
                raw(74_250, 1280, 720, 1650, 750, 0, true),
            ],
        )],
    );
    let preferred = outputs[0].preferred.as_ref().expect("preferred");
    assert_eq!(
        preferred.id.to_string(),
        "1280x720@60",
        "the first progressive mode the kernel flags"
    );
    let unflagged = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(74_250, 1920, 1080, 2640, 1125, 1 << 4, true),
                raw(148_500, 1920, 1080, 2200, 1125, 0, false),
            ],
        )],
    );
    assert!(unflagged[0].preferred.is_none());
}

#[test]
fn the_preferred_mode_is_the_first_flagged_one_mapped_to_its_kept_duplicate() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(74_250, 1280, 720, 1650, 750, 0, false),
                raw(148_500, 1920, 1080, 2200, 1125, 0, false),
                raw(148_352, 1920, 1080, 2200, 1125, 0, true),
                raw(27_000, 720, 480, 858, 525, 0, true),
            ],
        )],
    );
    let preferred = outputs[0].preferred.as_ref().expect("preferred");
    assert_eq!(preferred.id.to_string(), "1920x1080@60");
    assert_eq!(
        preferred.refresh_milli_hz, 60_000,
        "the kept first duplicate"
    );
}

#[test]
fn an_output_without_a_preferred_flag_has_no_preferred_mode() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![raw(148_500, 1920, 1080, 2200, 1125, 0, false)],
        )],
    );
    assert!(outputs[0].preferred.is_none());
}

#[test]
fn timings_without_a_signal_are_dropped() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(148_500, 1920, 1080, 0, 1125, 0, true),
                raw(0, 1280, 720, 1650, 750, 0, false),
                raw(74_250, 0, 720, 1650, 750, 0, false),
                raw(74_250, 1280, 720, 1650, 750, 0, false),
            ],
        )],
    );
    assert_eq!(outputs[0].modes.len(), 1);
    assert_eq!(outputs[0].modes[0].id.to_string(), "1280x720@60");
    assert!(
        outputs[0].preferred.is_none(),
        "the flagged timing was dropped"
    );
}

#[test]
fn the_first_card_with_connectors_wins_and_unreadable_cards_are_skipped() {
    let c = |n: &str| PathBuf::from(n);
    let one = vec![connector(11, 1, true, vec![])];
    let picked = pick_card(vec![
        (c("/dev/dri/card0"), Ok(vec![])),
        (
            c("/dev/dri/card1"),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ),
        (c("/dev/dri/card2"), Ok(one.clone())),
        (
            c("/dev/dri/card3"),
            Ok(vec![connector(10, 1, true, vec![])]),
        ),
    ])
    .expect("card");
    assert_eq!(picked.0, c("/dev/dri/card2"));
    assert_eq!(picked.1, one);
}

#[test]
fn no_usable_card_reports_why() {
    let c = |n: &str| PathBuf::from(n);
    let err = pick_card(vec![]).expect_err("no cards");
    assert!(err.0.contains("no DRM card with connectors"), "{err}");
    let err = pick_card(vec![(c("/dev/dri/card0"), Ok(vec![]))]).expect_err("empty card");
    assert!(err.0.contains("no DRM card with connectors"), "{err}");
    let err = pick_card(vec![
        (
            c("/dev/dri/card0"),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ),
        (
            c("/dev/dri/card1"),
            Err(io::Error::from(io::ErrorKind::NotFound)),
        ),
    ])
    .expect_err("unreadable cards");
    assert!(
        err.0.contains("card0"),
        "the first error is reported: {err}"
    );
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("np-display-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("scratch");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn open_fds_below(directory: &std::path::Path) -> Vec<PathBuf> {
    std::fs::read_dir("/proc/self/fd")
        .expect("fd table")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target.starts_with(directory))
        .collect()
}

#[cfg(target_os = "linux")]
#[test]
fn the_kernel_source_holds_no_card_fd_between_or_after_requests() {
    let scratch = Scratch::new("no-held-fd");
    for name in ["card0", "card1"] {
        std::fs::write(scratch.0.join(name), b"").expect("card stand-in");
    }
    let source = KernelDrm::new(&scratch.0);
    for _ in 0..3 {
        let err = source.outputs().expect_err("a regular file is no KMS card");
        assert!(err.contains("cannot read the DRM card"), "{err}");
        assert_eq!(
            open_fds_below(&scratch.0),
            Vec::<PathBuf>::new(),
            "an fd on a card outlived the request"
        );
    }
}

#[test]
fn only_card_nodes_are_listed_in_numeric_order() {
    let scratch = Scratch::new("cards");
    for name in [
        "card1",
        "card0",
        "card10",
        "card2",
        "renderD128",
        "cardX",
        "card",
        "by-path",
    ] {
        std::fs::write(scratch.0.join(name), b"").expect("node");
    }
    let names: Vec<String> = card_paths(&scratch.0)
        .expect("cards")
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, ["card0", "card1", "card2", "card10"]);
}

#[test]
fn a_missing_device_directory_is_refused() {
    let err = card_paths(&PathBuf::from("/nonexistent/dri")).expect_err("no directory");
    assert!(err.0.contains("cannot list"), "{err}");
}

#[test]
fn the_kernel_source_reports_a_directory_without_cards() {
    let scratch = Scratch::new("empty");
    let err = KernelDrm::new(&scratch.0).outputs().expect_err("no cards");
    assert!(err.contains("no DRM card with connectors"), "{err}");
}

#[test]
fn no_display_spec_means_no_cap_and_no_default() {
    assert_eq!(
        DisplayConfig::from_spec(None).unwrap(),
        DisplayConfig::default()
    );
    assert!(DisplayConfig::default().max_mode.is_none());
}

fn spec(value: serde_json::Value) -> Result<DisplayConfig, String> {
    let spec: DisplaySpec = serde_json::from_value(value).map_err(|err| err.to_string())?;
    DisplayConfig::from_spec(Some(spec)).map_err(|err| err.0)
}

#[test]
fn a_display_spec_carries_the_cap_and_the_default_mode() {
    let parsed = spec(serde_json::json!({
        "maxMode": {"width": 1920, "height": 1080},
        "defaultMode": "1280x720@60"
    }))
    .unwrap();
    assert_eq!(parsed.max_mode, Some(size(1920, 1080)));
    assert_eq!(parsed.default_mode, Some(id("1280x720@60")));
    let nulls = spec(serde_json::json!({"maxMode": null, "defaultMode": null})).unwrap();
    assert_eq!(nulls, DisplayConfig::default());
    assert_eq!(
        spec(serde_json::json!({})).unwrap(),
        DisplayConfig::default()
    );
}

#[test]
fn invalid_display_specs_are_rejected() {
    let cases = [
        serde_json::json!({"maxMode": {"width": 0, "height": 1080}}),
        serde_json::json!({"maxMode": {"width": 1920, "height": 0}}),
        serde_json::json!({"maxMode": {"width": -1, "height": 1080}}),
        serde_json::json!({"maxMode": {"width": 1920}}),
        serde_json::json!({"maxMode": {"width": 1920, "height": 1080, "depth": 8}}),
        serde_json::json!({"maxMode": "1920x1080"}),
        serde_json::json!({"defaultMode": "1920x1080"}),
        serde_json::json!({"defaultMode": "1920x1080@60.00"}),
        serde_json::json!({"defaultMode": "1920x1080@59.94"}),
        serde_json::json!({"defaultMode": "1920x1080@50i"}),
        serde_json::json!({"defaultMode": "1920x1080@50.00i"}),
        serde_json::json!({"defaultMode": "1920x1080@0"}),
        serde_json::json!({"defaultMode": "default"}),
        serde_json::json!({"defaultMode": 60}),
        serde_json::json!({"colorDepth": 24}),
    ];
    for case in cases {
        assert!(spec(case.clone()).is_err(), "{case} must be rejected");
    }
    let old = spec(serde_json::json!({"defaultMode": "1920x1080@59.94"})).unwrap_err();
    assert!(
        old.contains("display.defaultMode") && old.contains("whole hertz"),
        "{old}"
    );
}

fn dp_output() -> Output {
    output(
        "DP-1",
        Some(1),
        None,
        vec![
            mode(2560, 1440, 144_000),
            mode(2560, 1440, 60_000),
            mode(1920, 1080, 60_000),
        ],
    )
}

#[test]
fn the_device_output_is_the_stored_one_while_it_is_connected() {
    let outputs = [monitor(), dp_output()];
    let selection = Selection {
        output: "DP-1",
        mode: "1920x1080@60",
    };
    let found = device(&outputs, &config(None, None), Some(selection)).unwrap();
    assert_eq!(found.output.name, "DP-1");
    assert_eq!(found.index, 1);
}

#[test]
fn a_disconnected_or_unknown_stored_output_falls_back_to_the_first_connected_one() {
    let mut gone = dp_output();
    gone.connected = false;
    gone.index = None;
    for stored in ["DP-1", "HDMI-B-9"] {
        let outputs = [gone.clone(), monitor()];
        let selection = Selection {
            output: stored,
            mode: "1920x1080@60",
        };
        let found = device(&outputs, &config(None, None), Some(selection)).unwrap();
        assert_eq!(found.output.name, "HDMI-A-1", "stored {stored}");
    }
    let outputs = [monitor(), dp_output()];
    assert_eq!(
        device(&outputs, &config(None, None), None)
            .unwrap()
            .output
            .name,
        "HDMI-A-1"
    );
}

#[test]
fn a_disconnected_output_is_never_the_device_whatever_its_index() {
    let mut off = dp_output();
    off.connected = false;
    let outputs = [off, monitor()];
    let selection = Selection {
        output: "DP-1",
        mode: "1920x1080@60",
    };
    let found = device(&outputs, &config(None, None), Some(selection)).unwrap();
    assert_eq!(found.output.name, "HDMI-A-1");
    let found = device(&outputs, &config(None, None), None).unwrap();
    assert_eq!(found.output.name, "HDMI-A-1");
}

#[test]
fn without_a_connected_output_nothing_resolves() {
    let mut off = monitor();
    off.connected = false;
    off.index = None;
    assert_eq!(
        device(&[off.clone()], &config(None, None), None).unwrap_err(),
        ResolveError::NoConnectedOutput
    );
    assert_eq!(
        device(&[], &config(None, None), None).unwrap_err(),
        ResolveError::NoConnectedOutput
    );
    let err = ask(&[off], &config(None, None), None, "default", &Accept::Any).unwrap_err();
    assert_eq!(err, ResolveError::NoConnectedOutput);
}

#[test]
fn an_output_without_modes_cannot_be_resolved() {
    let empty = output("HDMI-A-1", Some(0), None, vec![]);
    assert_eq!(
        device(&[empty], &config(None, None), None).unwrap_err(),
        ResolveError::NoModes
    );
}

#[test]
fn the_cap_hides_larger_modes_in_every_answer() {
    let outputs = [monitor()];
    let cfg = config(Some(size(1920, 1080)), None);
    let found = device(&outputs, &cfg, None).unwrap();
    assert!(!found.cap_ignored);
    assert!(found
        .valid
        .iter()
        .all(|mode| mode.width <= 1920 && mode.height <= 1080));
    assert_eq!(found.valid.len(), 4);
    let answer = ask(&outputs, &cfg, None, "3840x2160@30", &Accept::Any).unwrap();
    assert_eq!(answer.reason, Reason::Fallback);
    assert_eq!(answer_mode(&answer), "1920x1080@60");
    let answer = ask(&outputs, &cfg, None, "max:3840x2160", &Accept::Any).unwrap();
    assert_eq!(
        answer_mode(&answer),
        "1920x1080@60",
        "max never exceeds the cap"
    );
}

#[test]
fn the_cap_applies_to_the_cap_width_and_height_separately() {
    let wide = output(
        "HDMI-A-1",
        Some(0),
        None,
        vec![mode(1920, 1200, 60_000), mode(1280, 800, 60_000)],
    );
    let wide = [wide];
    let found = device(&wide, &config(Some(size(1920, 1080)), None), None).unwrap();
    let ids: Vec<String> = found.valid.iter().map(|mode| mode.id.to_string()).collect();
    assert_eq!(ids, ["1280x800@60"], "1920x1200 is taller than the cap");
}

#[test]
fn a_cap_that_excludes_every_mode_is_ignored_for_that_output_and_reported() {
    let outputs = [output(
        "HDMI-A-1",
        Some(0),
        Some(mode(2560, 1440, 60_000)),
        vec![mode(2560, 1440, 60_000), mode(3840, 2160, 30_000)],
    )];
    let cfg = config(Some(size(1920, 1080)), None);
    let found = device(&outputs, &cfg, None).unwrap();
    assert!(found.cap_ignored);
    assert_eq!(found.valid.len(), 2);
    assert_eq!(found.mode.id.to_string(), "2560x1440@60");
    let status = build_status(outputs.to_vec(), &cfg, None, None);
    assert!(status.cap_ignored);
    assert_eq!(status.cap, Some(size(1920, 1080)));
}

#[test]
fn the_device_mode_prefers_stored_then_default_then_preferred() {
    let outputs = [monitor()];
    let stored = Selection {
        output: "HDMI-A-1",
        mode: "1280x720@60",
    };
    let cfg = config(None, Some("1920x1080@50"));
    let pick = |selection, cfg: &DisplayConfig| {
        device(&outputs, cfg, selection)
            .unwrap()
            .mode
            .id
            .to_string()
    };
    assert_eq!(pick(Some(stored), &cfg), "1280x720@60");
    assert_eq!(pick(None, &cfg), "1920x1080@50");
    assert_eq!(pick(None, &config(None, None)), "1920x1080@60");
}

#[test]
fn an_invalid_stored_or_default_mode_falls_through_the_chain() {
    let outputs = [monitor()];
    let missing = Selection {
        output: "HDMI-A-1",
        mode: "800x600@60",
    };
    let cfg = config(None, Some("1024x768@60"));
    let found = device(&outputs, &cfg, Some(missing)).unwrap();
    assert_eq!(
        found.mode.id.to_string(),
        "1920x1080@60",
        "both are unknown: preferred"
    );
    let junk = Selection {
        output: "HDMI-A-1",
        mode: "not a mode",
    };
    let found = device(&outputs, &config(None, None), Some(junk)).unwrap();
    assert_eq!(found.mode.id.to_string(), "1920x1080@60");
}

#[test]
fn a_stored_row_in_an_earlier_form_is_not_honoured() {
    let outputs = [monitor()];
    for mode in [
        "1280x720@60.00",
        "1280x720@59.94",
        "1280x720@50i",
        "1280x720@60.00i",
    ] {
        let stored = Selection {
            output: "HDMI-A-1",
            mode,
        };
        let found = device(&outputs, &config(None, None), Some(stored)).unwrap();
        assert_eq!(found.mode.id.to_string(), "1920x1080@60", "{mode}");
    }
    let current = Selection {
        output: "HDMI-A-1",
        mode: "1280x720@60",
    };
    let found = device(&outputs, &config(None, None), Some(current)).unwrap();
    assert_eq!(found.mode.id.to_string(), "1280x720@60");
}

#[test]
fn a_stored_mode_above_the_cap_is_not_valid() {
    let outputs = [monitor()];
    let stored = Selection {
        output: "HDMI-A-1",
        mode: "3840x2160@30",
    };
    let cfg = config(Some(size(1920, 1080)), None);
    assert_eq!(
        device(&outputs, &cfg, Some(stored))
            .unwrap()
            .mode
            .id
            .to_string(),
        "1920x1080@60"
    );
}

#[test]
fn a_stored_mode_of_another_output_does_not_apply_to_the_fallback_output() {
    let mut gone = dp_output();
    gone.connected = false;
    gone.index = None;
    let outputs = [gone, monitor()];
    let selection = Selection {
        output: "DP-1",
        mode: "1280x720@60",
    };
    let found = device(&outputs, &config(None, None), Some(selection)).unwrap();
    assert_eq!(found.mode.id.to_string(), "1920x1080@60");
}

#[test]
fn without_a_valid_preferred_mode_the_largest_by_area_and_then_refresh_wins() {
    let mut no_pref = monitor();
    no_pref.preferred = None;
    let outputs = [no_pref.clone()];
    let found = device(&outputs, &config(None, None), None).unwrap();
    assert_eq!(
        found.mode.id.to_string(),
        "3840x2160@30",
        "area beats refresh"
    );
    let cfg = config(Some(size(1920, 1080)), None);
    let outputs = [no_pref];
    let found = device(&outputs, &cfg, None).unwrap();
    assert_eq!(
        found.mode.id.to_string(),
        "1920x1080@60",
        "refresh breaks the area tie"
    );
    let mut big_pref = monitor();
    big_pref.preferred = Some(mode(3840, 2160, 30_000));
    let outputs = [big_pref];
    let found = device(&outputs, &cfg, None).unwrap();
    assert_eq!(found.mode.id.to_string(), "1920x1080@60");
}

#[test]
fn the_largest_mode_fallback_keeps_the_first_of_equal_modes() {
    let tie = output(
        "HDMI-A-1",
        Some(0),
        None,
        vec![mode(1920, 1080, 60_000), mode(1080, 1920, 60_000)],
    );
    let outputs = [tie];
    let found = device(&outputs, &config(None, None), None).unwrap();
    assert_eq!((found.mode.width, found.mode.height), (1920, 1080));
}

#[test]
fn default_resolves_to_the_device_mode_whatever_the_engine_accepts() {
    let outputs = [monitor()];
    let accept = Accept::from_sizes(Some(vec![size(1280, 720)])).unwrap();
    let answer = ask(&outputs, &config(None, None), None, "default", &accept).unwrap();
    assert_eq!(answer.reason, Reason::Default);
    assert_eq!(answer_mode(&answer), "1920x1080@60");
    assert_eq!(answer.output.name, "HDMI-A-1");
    assert_eq!(answer.output.card, CARD);
    assert_eq!(answer.output.index, 0);
}

#[test]
fn an_exact_preference_is_honored_when_the_mode_is_valid() {
    let outputs = [monitor()];
    let answer = ask(
        &outputs,
        &config(None, None),
        None,
        "1280x720@60",
        &Accept::Any,
    )
    .unwrap();
    assert_eq!(answer.reason, Reason::Exact);
    assert_eq!(answer_mode(&answer), "1280x720@60");
}

#[test]
fn an_exact_preference_that_is_not_valid_falls_back_to_the_device_mode() {
    let outputs = [monitor()];
    let cfg = config(None, None);
    for prefer in ["1280x720@50", "800x600@60", "1920x1080@75"] {
        let answer = ask(&outputs, &cfg, None, prefer, &Accept::Any).unwrap();
        assert_eq!(answer.reason, Reason::Fallback, "{prefer}");
        assert_eq!(answer_mode(&answer), "1920x1080@60", "{prefer}");
    }
}

#[test]
fn an_exact_preference_the_engine_does_not_accept_falls_back() {
    let outputs = [monitor()];
    let accept = Accept::from_sizes(Some(vec![size(1920, 1080)])).unwrap();
    let answer = ask(&outputs, &config(None, None), None, "1280x720@60", &accept).unwrap();
    assert_eq!(answer.reason, Reason::Fallback);
    assert_eq!(answer_mode(&answer), "1920x1080@60");
}

#[test]
fn max_picks_the_largest_valid_mode_within_the_limit() {
    let outputs = [monitor()];
    let cfg = config(None, None);
    let answer = ask(&outputs, &cfg, None, "max:1280x720", &Accept::Any).unwrap();
    assert_eq!(answer.reason, Reason::Max);
    assert_eq!(answer_mode(&answer), "1280x720@60");
    let answer = ask(&outputs, &cfg, None, "max:1919x1079", &Accept::Any).unwrap();
    assert_eq!(
        answer_mode(&answer),
        "1280x720@60",
        "both dimensions are limits"
    );
    let answer = ask(&outputs, &cfg, None, "max:4000x4000", &Accept::Any).unwrap();
    assert_eq!(answer_mode(&answer), "3840x2160@30");
}

#[test]
fn max_prefers_the_device_refresh_then_the_nearest_then_the_highest() {
    let modes = vec![
        mode(1920, 1080, 24_000),
        mode(1920, 1080, 50_000),
        mode(1920, 1080, 75_000),
        mode(1920, 1080, 60_000),
        mode(1280, 720, 60_000),
    ];
    let cfg = config(None, None);
    let run = |preferred: Mode, max: &str| {
        let mut all = modes.clone();
        if !all.contains(&preferred) {
            all.push(preferred.clone());
        }
        let outputs = [output("HDMI-A-1", Some(0), Some(preferred), all)];
        let answer = ask(&outputs, &cfg, None, max, &Accept::Any).unwrap();
        assert_eq!(answer.reason, Reason::Max);
        answer_mode(&answer)
    };
    assert_eq!(
        run(mode(1280, 720, 60_000), "max:1920x1080"),
        "1920x1080@60"
    );
    assert_eq!(
        run(mode(1920, 1080, 50_000), "max:1920x1080"),
        "1920x1080@50"
    );
    assert_eq!(
        run(mode(1280, 720, 52_000), "max:1920x1080"),
        "1920x1080@50"
    );
    assert_eq!(
        run(mode(1280, 720, 55_000), "max:1920x1080"),
        "1920x1080@60"
    );
    assert_eq!(
        run(mode(1280, 720, 144_000), "max:1920x1080"),
        "1920x1080@75"
    );
}

#[test]
fn interlaced_modes_reach_neither_status_nor_resolve() {
    let outputs = outputs_from_connectors(
        CARD,
        &[connector(
            11,
            1,
            true,
            vec![
                raw(74_250, 1920, 1080, 2640, 1125, 1 << 4, true),
                raw(148_500, 2560, 1440, 2720, 1481, 1 << 4, false),
                raw(74_250, 1280, 720, 1650, 750, 0, false),
            ],
        )],
    );
    let status = build_status(outputs.clone(), &config(None, None), None, None);
    let json = serde_json::to_value(&status).unwrap();
    let valid: Vec<&str> = json["device"]["validModes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mode| mode["id"].as_str().unwrap())
        .collect();
    assert_eq!(valid, ["1280x720@60"]);
    assert_eq!(json["device"]["mode"]["id"], "1280x720@60");
    for prefer in ["max:2560x1440", "1920x1080@50", "1920x1080@60", "default"] {
        let answer = ask(&outputs, &config(None, None), None, prefer, &Accept::Any).unwrap();
        assert_eq!(answer_mode(&answer), "1280x720@60", "{prefer}");
    }
}

#[test]
fn max_with_no_mode_inside_the_limit_falls_back_to_the_device_mode() {
    let outputs = [monitor()];
    let answer = ask(
        &outputs,
        &config(None, None),
        None,
        "max:640x480",
        &Accept::Any,
    )
    .unwrap();
    assert_eq!(answer.reason, Reason::Fallback);
    assert_eq!(answer_mode(&answer), "1920x1080@60");
}

#[test]
fn accept_narrows_the_candidates_of_max() {
    let outputs = [monitor()];
    let accept = Accept::from_sizes(Some(vec![size(1280, 720), size(720, 480)])).unwrap();
    let answer = ask(
        &outputs,
        &config(None, None),
        None,
        "max:1920x1080",
        &accept,
    )
    .unwrap();
    assert_eq!(answer.reason, Reason::Max);
    assert_eq!(answer_mode(&answer), "1280x720@60");
    let accept = Accept::from_sizes(Some(vec![size(1024, 768)])).unwrap();
    let answer = ask(
        &outputs,
        &config(None, None),
        None,
        "max:1920x1080",
        &accept,
    )
    .unwrap();
    assert_eq!(answer.reason, Reason::Fallback, "nothing accepted fits");
}

#[test]
fn resolution_uses_the_stored_selection() {
    let outputs = [monitor()];
    let selection = Selection {
        output: "HDMI-A-1",
        mode: "1280x720@60",
    };
    let answer = ask(
        &outputs,
        &config(None, None),
        Some(selection),
        "default",
        &Accept::Any,
    )
    .unwrap();
    assert_eq!(answer_mode(&answer), "1280x720@60");
}

fn stored(mode: &str) -> StoredDisplay {
    StoredDisplay {
        output: "HDMI-A-1".to_string(),
        mode: mode.to_string(),
        updated_by: "11111111-1111-4111-8111-111111111111".to_string(),
        updated_at: "2026-12-31T10:00:00Z".to_string(),
    }
}

fn pending(mode: &str) -> PendingTransaction {
    PendingTransaction {
        output: "HDMI-A-1".to_string(),
        mode: mode.to_string(),
        remaining_ms: 7_500,
    }
}

#[test]
fn status_without_stored_or_pending_state_reports_null_for_both() {
    let status = build_status(vec![monitor()], &config(None, None), None, None);
    let json = serde_json::to_value(&status).unwrap();
    assert!(json["stored"].is_null());
    assert!(json["pending"].is_null());
    assert!(json["cap"].is_null());
    assert!(json["defaultMode"].is_null());
    assert_eq!(json["capIgnored"], false);
    assert!(json["problem"].is_null());
    assert_eq!(json["device"]["output"]["name"], "HDMI-A-1");
    assert_eq!(json["device"]["output"]["index"], 0);
    assert_eq!(json["device"]["mode"]["id"], "1920x1080@60");
    assert_eq!(json["device"]["mode"]["refreshMilliHz"], 60000);
    assert_eq!(json["device"]["validModes"].as_array().unwrap().len(), 5);
    assert_eq!(json["outputs"][0]["modes"][1]["interlaced"], false);
    assert_eq!(json["outputs"][0]["preferred"]["id"], "1920x1080@60");
}

#[test]
fn status_reports_the_stored_selection_and_the_pending_candidate_wins() {
    let cfg = config(Some(size(1920, 1080)), Some("1920x1080@50"));
    let only_stored = build_status(vec![monitor()], &cfg, Some(stored("1280x720@60")), None);
    assert_eq!(
        only_stored.device.as_ref().unwrap().mode.id.to_string(),
        "1280x720@60"
    );
    assert_eq!(only_stored.stored.as_ref().unwrap().mode, "1280x720@60");
    let both = build_status(
        vec![monitor()],
        &cfg,
        Some(stored("1280x720@60")),
        Some(pending("720x480@60")),
    );
    assert_eq!(
        both.device.as_ref().unwrap().mode.id.to_string(),
        "720x480@60"
    );
    let json = serde_json::to_value(&both).unwrap();
    assert_eq!(json["pending"]["remainingMs"], 7500);
    assert_eq!(
        json["stored"]["updatedBy"],
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(json["cap"]["width"], 1920);
    assert_eq!(json["defaultMode"], "1920x1080@50");
}

#[test]
fn status_without_a_connected_output_says_why_instead_of_inventing_a_device() {
    let mut off = monitor();
    off.connected = false;
    off.index = None;
    let status = build_status(vec![off], &config(None, None), None, None);
    assert!(status.device.is_none());
    assert_eq!(
        status.problem.as_deref(),
        Some("no display output is connected")
    );
    assert_eq!(status.outputs.len(), 1, "the outputs are still listed");
}

#[test]
fn status_round_trips_through_json_for_the_clients() {
    let status = build_status(
        vec![monitor(), dp_output()],
        &config(Some(size(1920, 1080)), None),
        Some(stored("1280x720@60")),
        Some(pending("720x480@60")),
    );
    let text = serde_json::to_string(&status).unwrap();
    let back: DisplayStatus = serde_json::from_str(&text).unwrap();
    assert_eq!(back, status);
}

#[test]
fn a_failing_source_is_a_refusal_not_an_empty_status() {
    let live = fakes::live(DisplayConfig::default(), FakeDrm(Err("boom".into())));
    let err = live.status().expect_err("status");
    assert_eq!(err.0, "cannot read the display outputs: boom");
    let err = live
        .resolve(Preference::Default, &Accept::Any)
        .expect_err("resolve");
    assert_eq!(err.0, "cannot read the display outputs: boom");
}

#[test]
fn the_live_service_answers_from_its_source_and_configuration() {
    let live = fakes::live(
        config(Some(size(1280, 720)), None),
        FakeDrm(Ok(vec![monitor()])),
    );
    let status = live.status().unwrap();
    assert_eq!(status.device.unwrap().mode.id.to_string(), "1280x720@60");
    let answer = live.resolve(Preference::Default, &Accept::Any).unwrap();
    assert_eq!(answer.mode.id.to_string(), "1280x720@60");
    let none = fakes::live(DisplayConfig::default(), FakeDrm(Ok(vec![])));
    assert_eq!(
        none.resolve(Preference::Default, &Accept::Any)
            .unwrap_err()
            .0,
        "no display output is connected"
    );
}

#[test]
fn the_absent_backend_refuses_everything() {
    assert!(NoDisplay.status().is_err());
    assert!(NoDisplay
        .resolve(Preference::Default, &Accept::Any)
        .is_err());
}
