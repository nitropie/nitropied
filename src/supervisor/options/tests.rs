use super::*;
use crate::rpc;

#[cfg(target_os = "linux")]
#[test]
fn daemon_options_enable_the_runner_socket_and_refuse_runner_flags() {
    let arguments = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
    };
    let opts = parse_daemon(&arguments(&[
        "--config-file",
        "/etc/nitropie/profile-config.json",
        "--session-uid",
        "1000",
        "--session-group",
        "100",
        "--session-cgroup",
        "/a/b",
        "--session-unit",
        "es-de.service",
    ]))
    .expect("daemon options");
    assert!(opts.daemon);
    assert!(opts.runner_socket);
    assert_eq!(opts.session_uid, Some(1000));
    assert_eq!(opts.session_group, Some(100));
    assert_eq!(opts.session_cgroup.as_deref(), Some("/a/b"));
    for (flag, value) in [
        ("--ready-timeout-secs", "1"),
        ("--straggler-wait-secs", "1"),
        ("--cgroup-procs-file", "/tmp/x"),
        ("--backoff-seconds", "1"),
    ] {
        let mut argv = arguments(&["--config-file", "/etc/nitropie/profile-config.json"]);
        argv.extend(arguments(&[flag, value]));
        let error = parse_daemon(&argv).err().expect(flag);
        assert!(error.0.contains("not valid for the daemon"), "{flag}");
    }
    let session_opts = parse_session(&arguments(&[
        "--config-file",
        "/etc/nitropie/profile-config.json",
        "--ready-timeout-secs",
        "1",
    ]))
    .expect("session options");
    assert_eq!(session_opts.ready_timeout, Duration::from_secs(1));
}

#[test]
fn session_options_accept_the_session_flags_and_refuse_daemon_flags() {
    let arguments = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
    };
    let opts = parse_session(&arguments(&[
        "--config-file",
        "/etc/nitropie/profile-config.json",
        "--ready-timeout-secs",
        "12.5",
        "--straggler-wait-secs",
        "1.5",
        "--cgroup-procs-file",
        "/tmp/procs",
        "--backoff-seconds",
        "0.1,0.2",
    ]))
    .expect("session options");
    assert_eq!(opts.config_file, "/etc/nitropie/profile-config.json");
    assert_eq!(opts.ready_timeout, Duration::from_secs_f64(12.5));
    assert_eq!(opts.straggler_wait, Duration::from_secs_f64(1.5));
    assert_eq!(
        opts.cgroup_procs_file.as_deref(),
        Some(std::path::Path::new("/tmp/procs"))
    );
    assert_eq!(opts.backoff, vec![0.1, 0.2]);
    for flag in [
        "--session-uid",
        "--session-group",
        "--session-cgroup",
        "--session-unit",
        "--runner-socket",
    ] {
        let mut argv = arguments(&["--config-file", "/etc/nitropie/profile-config.json"]);
        argv.push(flag.to_string());
        let error = parse_session(&argv).err().expect(flag);
        assert_eq!(error.0, format!("{flag} is not valid for the session"));
    }
    let error = parse_session(&arguments(&["--nonsense"]))
        .err()
        .expect("unknown");
    assert!(error.0.contains("unknown option"));
}

#[test]
fn session_timing_invariant_is_exact_at_eighty_seconds() {
    let mut opts = session::SessionOptions::new("/etc/nitropie/profile-config.json".to_string());
    opts.ready_timeout = Duration::from_secs(80);
    opts.straggler_wait = Duration::ZERO;
    session::validate_session_timing(&opts).expect("exactly eighty seconds is allowed");
    opts.ready_timeout = Duration::from_secs_f64(80.001);
    let error = session::validate_session_timing(&opts).expect_err("one millisecond over");
    assert!(error.0.contains("80.001"), "{error:?}");
    assert!(error.0.contains("80 s"), "{error:?}");
    assert!(error.0.contains("90 s"), "{error:?}");
    assert!(error.0.contains("10 s"), "{error:?}");
    let mut refused = session::SessionOptions::new("/nonexistent".to_string());
    refused.ready_timeout = Duration::from_secs_f64(80.001);
    refused.straggler_wait = Duration::ZERO;
    let error = session::run_session(refused).expect_err("startup refuses the timing");
    assert!(error.0.contains("exceeds"), "{error:?}");
}

#[test]
fn legacy_invocation_and_supervise_are_refused() {
    for argv in [
        vec![
            "--config-file".to_string(),
            "/etc/nitropie/profile-config.json".to_string(),
        ],
        vec!["supervise".to_string()],
    ] {
        let error = dispatch(&argv).expect_err("legacy invocation refused");
        assert!(error.0.contains("daemon"), "{error:?}");
        assert!(error.0.contains("session"), "{error:?}");
    }
}

#[test]
fn daemon_options_default_the_session_to_the_daemon_user_and_cgroup() {
    let opts = empty_options();
    assert_eq!(opts.session_uid, None);
    assert_eq!(opts.session_cgroup, None);
    let daemon_uid = crate::sys::geteuid();
    let trust = rpc::SessionTrust::new(daemon_uid, opts.session_uid, opts.session_cgroup);
    assert_eq!(trust.daemon_uid, daemon_uid);
    assert_eq!(trust.session_uid, daemon_uid);
    assert_eq!(trust.session_cgroup, rpc::read_own_cgroup());

    let opts = parse_daemon(&[
        "--config-file".to_string(),
        "/etc/nitropie/profile-config.json".to_string(),
        "--session-uid".to_string(),
        "1234".to_string(),
        "--session-cgroup".to_string(),
        "/system.slice/es-de.service".to_string(),
    ])
    .expect("options");
    let trust = rpc::SessionTrust::new(daemon_uid, opts.session_uid, opts.session_cgroup);
    assert_eq!(trust.session_uid, 1234);
    assert_eq!(
        trust.session_cgroup.as_deref(),
        Some("/system.slice/es-de.service")
    );
}

#[test]
fn daemon_options_validate_the_session_unit() {
    let opts = empty_options();
    assert_eq!(opts.session_unit, runner::DEFAULT_SESSION_UNIT);
    assert_eq!(opts.session_group, None);

    let opts = parse_daemon(&[
        "--config-file".to_string(),
        "/etc/nitropie/profile-config.json".to_string(),
        "--session-unit".to_string(),
        "nitropie-session.service".to_string(),
        "--session-group".to_string(),
        "1234".to_string(),
    ])
    .expect("runner options");
    assert_eq!(opts.session_unit, "nitropie-session.service");
    assert_eq!(opts.session_group, Some(1234));

    let error = match parse_daemon(&[
        "--config-file".to_string(),
        "/etc/nitropie/profile-config.json".to_string(),
        "--session-unit".to_string(),
        "es-de".to_string(),
    ]) {
        Err(error) => error,
        Ok(_) => panic!("a non-service unit must refuse"),
    };
    assert!(error.0.contains(".service"), "{error:?}");
}

#[test]
fn a_child_exit_status_equal_to_the_refusal_status_does_not_prevent_restarts() {
    assert_eq!(session_exit_status(REFUSAL_EXIT), 1);
    assert_eq!(session_exit_status(0), 0);
    assert_eq!(session_exit_status(70), 70);
    assert_eq!(session_exit_status(143), 143);
}

#[test]
fn timing_defaults_are_preserved_for_both_parsers() {
    let arguments = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
    };
    let opts = empty_options();
    assert_eq!(opts.ready_timeout, Duration::from_secs(60));
    assert_eq!(opts.straggler_wait, Duration::from_secs(3));
    assert_eq!(opts.backoff, vec![2.0, 5.0, 10.0, 15.0]);

    let session_opts = session::SessionOptions::new("/etc/nitropie/profile-config.json".into());
    assert_eq!(session_opts.ready_timeout, Duration::from_secs(60));
    assert_eq!(session_opts.straggler_wait, Duration::from_secs(3));
    assert_eq!(session_opts.backoff, vec![2.0, 5.0, 10.0, 15.0]);

    let parsed = parse_session(&arguments(&[
        "--config-file",
        "/etc/nitropie/profile-config.json",
    ]))
    .expect("defaults from session parser");
    assert_eq!(parsed.ready_timeout, Duration::from_secs(60));
    assert_eq!(parsed.straggler_wait, Duration::from_secs(3));
    assert_eq!(parsed.backoff, vec![2.0, 5.0, 10.0, 15.0]);
}

#[test]
fn session_timing_flags_refuse_non_finite_negative_and_overflowing_values() {
    let arguments = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
    };
    let invalid = ["-1", "-0.5", "NaN", "inf", "-inf", "1e400", "1e300"];
    for (flag, value) in invalid.iter().flat_map(|value| {
        [
            "--ready-timeout-secs",
            "--straggler-wait-secs",
            "--backoff-seconds",
        ]
        .into_iter()
        .map(move |flag| (flag, *value))
    }) {
        let argv = arguments(&[
            "--config-file",
            "/etc/nitropie/profile-config.json",
            flag,
            value,
        ]);
        let error = parse_session(&argv)
            .err()
            .unwrap_or_else(|| panic!("{flag} {value} must be refused"));
        assert!(error.0.contains(flag), "{flag} {value}: {error:?}");
    }

    for (flag, value) in [
        ("--ready-timeout-secs", "not-a-number"),
        ("--straggler-wait-secs", "not-a-number"),
        ("--backoff-seconds", "1,not-a-number"),
        ("--backoff-seconds", "1,NaN"),
        ("--backoff-seconds", "-1,2"),
        ("--backoff-seconds", " , "),
    ] {
        let argv = arguments(&[
            "--config-file",
            "/etc/nitropie/profile-config.json",
            flag,
            value,
        ]);
        let error = parse_session(&argv)
            .err()
            .unwrap_or_else(|| panic!("{flag} {value:?} must be refused"));
        assert!(error.0.contains(flag), "{flag} {value:?}: {error:?}");
    }
}

#[test]
fn session_timing_flags_accept_valid_values_including_straggler_clamp() {
    let arguments = |items: &[&str]| {
        items
            .iter()
            .map(|item| item.to_string())
            .collect::<Vec<_>>()
    };
    let opts = parse_session(&arguments(&[
        "--config-file",
        "/etc/nitropie/profile-config.json",
        "--ready-timeout-secs",
        "0",
        "--straggler-wait-secs",
        "2.25",
        "--backoff-seconds",
        " 0, 0.5,2.5 , 15 ",
    ]))
    .expect("valid timing values");
    assert_eq!(opts.ready_timeout, Duration::ZERO);
    assert_eq!(opts.straggler_wait, Duration::from_secs_f64(2.25));
    assert_eq!(opts.backoff, vec![0.0, 0.5, 2.5, 15.0]);

    let clamped = parse_session(&arguments(&[
        "--config-file",
        "/etc/nitropie/profile-config.json",
        "--straggler-wait-secs",
        "9",
    ]))
    .expect("straggler wait clamps to five seconds");
    assert_eq!(clamped.straggler_wait, Duration::from_secs(5));

    let common = arguments(&[
        "--ready-timeout-secs",
        "4.5",
        "--straggler-wait-secs",
        "1",
        "--backoff-seconds",
        "1,2",
    ]);
    let mut opts = empty_options();
    parse_common(&common, 0, &mut opts).expect("shared parser");
    assert_eq!(opts.ready_timeout, Duration::from_secs_f64(4.5));
    assert_eq!(opts.straggler_wait, Duration::from_secs(1));
    assert_eq!(opts.backoff, vec![1.0, 2.0]);
}
