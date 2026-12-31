use super::*;
use crate::display::fakes::{live, monitor, FakeDrm};
use crate::display::{DisplayConfig, DisplayControl};

fn expected() -> Vec<(&'static str, &'static str)> {
    vec![
        ("NITROPIE_DISPLAY_CARD", "/dev/dri/card1"),
        ("NITROPIE_DISPLAY_OUTPUT", "HDMI-A-1"),
        ("NITROPIE_DISPLAY_INDEX", "0"),
        ("NITROPIE_DISPLAY_WIDTH", "1920"),
        ("NITROPIE_DISPLAY_HEIGHT", "1080"),
        ("NITROPIE_DISPLAY_REFRESH_HZ", "60"),
        ("NITROPIE_DISPLAY_MODE", "1920x1080@60"),
    ]
}

fn vars(env: &DisplayEnv) -> Vec<(&str, &str)> {
    let mut pairs: Vec<_> = env
        .vars()
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    pairs.sort();
    pairs
}

#[test]
fn the_effective_device_becomes_the_seven_contract_variables() {
    let display = live(DisplayConfig::default(), FakeDrm(Ok(vec![monitor()])));
    let (env, reason) = display_env_for(display.status());
    let mut want = expected();
    want.sort();
    assert_eq!(vars(&env.expect("exported")), want);
    assert_eq!(reason, None);
}

#[test]
fn a_selected_mode_is_exported_with_its_whole_hertz_rate() {
    let display = live(DisplayConfig::default(), FakeDrm(Ok(vec![monitor()])));
    display.apply("HDMI-A-1", "1280x720@60").expect("apply");
    let (env, _) = display_env_for(display.status());
    let env = env.expect("exported");
    assert_eq!(env.vars()["NITROPIE_DISPLAY_WIDTH"], "1280");
    assert_eq!(env.vars()["NITROPIE_DISPLAY_HEIGHT"], "720");
    assert_eq!(env.vars()["NITROPIE_DISPLAY_MODE"], "1280x720@60");
}

#[test]
fn no_connected_output_exports_nothing_and_reports_why() {
    let display = live(DisplayConfig::default(), FakeDrm(Ok(Vec::new())));
    let status = display.status().expect("status");
    let problem = status.problem.clone().expect("a problem");
    let (env, reason) = display_env_for(Ok(status));
    assert_eq!(env, None);
    assert_eq!(reason, Some(problem));
}

#[test]
fn a_backend_error_exports_nothing_and_reports_the_error() {
    let display = live(
        DisplayConfig::default(),
        FakeDrm(Err("no DRM card".to_string())),
    );
    let (env, reason) = display_env_for(display.status());
    assert_eq!(env, None);
    let reason = reason.expect("a reason");
    assert!(reason.contains("no DRM card"), "{reason}");
}

#[test]
fn a_status_without_device_or_problem_still_reports_a_reason() {
    let mut status = crate::display::DisplayStatus::unavailable("x");
    status.problem = None;
    let (env, reason) = display_env_for(Ok(status));
    assert_eq!(env, None);
    assert_eq!(reason.as_deref(), Some("no effective display device"));
}

#[test]
fn wire_values_must_carry_exactly_the_contract_keys() {
    let full: BTreeMap<String, String> = expected()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert!(DisplayEnv::from_wire(full.clone()).is_ok());
    let mut missing = full.clone();
    missing.remove("NITROPIE_DISPLAY_MODE");
    assert!(DisplayEnv::from_wire(missing).is_err());
    let mut extra = full;
    extra.insert("NITROPIE_DISPLAY_EXTRA".to_string(), "1".to_string());
    assert!(DisplayEnv::from_wire(extra).is_err());
    assert!(DisplayEnv::from_wire(BTreeMap::new()).is_err());
}
