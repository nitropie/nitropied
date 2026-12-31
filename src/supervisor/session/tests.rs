use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

type Responder = Box<dyn FnMut(&serde_json::Value) -> serde_json::Value + Send>;

struct FakeDaemon {
    log: Arc<Mutex<Vec<serde_json::Value>>>,
    handle: std::thread::JoinHandle<()>,
}

impl FakeDaemon {
    fn start(path: &Path, script: Vec<Responder>) -> Self {
        Self::start_connections(path, vec![script])
    }

    fn start_connections(path: &Path, scripts: Vec<Vec<Responder>>) -> Self {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).expect("fake daemon socket");
        let log = Arc::new(Mutex::new(Vec::new()));
        let thread_log = log.clone();
        let handle = std::thread::spawn(move || {
            for script in scripts {
                let (mut stream, _) = listener.accept().expect("accept");
                serve_script(&mut stream, script, &thread_log);
            }
        });
        Self { log, handle }
    }

    fn finish(self) -> Vec<serde_json::Value> {
        self.handle.join().expect("fake daemon thread");
        let log = self.log.lock().expect("log").clone();
        log
    }
}

fn serve_script(
    stream: &mut std::os::unix::net::UnixStream,
    script: Vec<Responder>,
    thread_log: &Arc<Mutex<Vec<serde_json::Value>>>,
) {
    {
        {
            for mut responder in script {
                let mut header = [0u8; 4];
                if stream.read_exact(&mut header).is_err() {
                    return;
                }
                let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
                if stream.read_exact(&mut body).is_err() {
                    return;
                }
                let request: serde_json::Value =
                    serde_json::from_slice(&body).expect("request json");
                thread_log.lock().expect("log").push(request.clone());
                let outcome = responder(&request);
                let reply = if let Some(error) = outcome.get("error") {
                    json!({
                        "schema": runner::RUNNER_RESPONSE_SCHEMA,
                        "version": runner::RUNNER_VERSION,
                        "requestId": request["requestId"],
                        "status": "refused",
                        "error": error,
                    })
                } else {
                    json!({
                        "schema": runner::RUNNER_RESPONSE_SCHEMA,
                        "version": runner::RUNNER_VERSION,
                        "requestId": request["requestId"],
                        "status": "ok",
                        "result": outcome,
                    })
                };
                let bytes = serde_json::to_vec(&reply).expect("reply");
                let _ = stream.write_all(&rpc::encode_frame(&bytes));
            }
        }
    }
}

fn actions(log: &[serde_json::Value]) -> Vec<String> {
    log.iter()
        .map(|request| request["action"].as_str().unwrap_or("").to_string())
        .collect()
}

const NONCE: &str = "0123456789abcdef0123456789abcdef";

struct Fixture {
    root: PathBuf,
    ctx: Context,
    socket: PathBuf,
    wake_r: i32,
    wake_w: i32,
}

impl Fixture {
    fn new(tag: &str, script: &str) -> Self {
        Self::with_migrator(tag, script, "/bin/true")
    }

    fn with_migrator(tag: &str, script: &str, migrator: &str) -> Self {
        let base = std::fs::canonicalize(std::env::temp_dir()).expect("temp dir");
        let root = base.join(format!("np-session-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for name in ["L", "P", "R", "B"] {
            std::fs::create_dir_all(root.join(name)).expect("root");
        }
        std::fs::create_dir_all(root.join("L/media")).expect("media");
        std::fs::create_dir_all(root.join("L/roms")).expect("roms");
        let script = script.replace("@ROOT@", &root.to_string_lossy());
        let migrator = migrator.replace("@ROOT@", &root.to_string_lossy());
        let fake = root.join("fake-migrator");
        std::fs::write(
            &fake,
            "#!/bin/sh\nfd=\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --staging-fd) fd=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\n[ -n \"$fd\" ] || exit 2\nprintf 'sqlite' > \"/proc/self/fd/$fd/profile.db\" || exit 2\nchmod 600 \"/proc/self/fd/$fd/profile.db\" || exit 2\nexit 0\n",
        )
        .expect("fake migrator");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
                .expect("fake migrator mode");
        }
        let migrator = if migrator == "fake" {
            fake.to_string_lossy().to_string()
        } else {
            migrator
        };
        let config = json!({
            "apiVersion": config::API_VERSION,
            "kind": config::KIND,
            "metadata": {"name": tag},
            "spec": {
                "libraryRoot": root.join("L").to_string_lossy(),
                "profilesRoot": root.join("P").to_string_lossy(),
                "sessionRoot": root.join("R").to_string_lossy(),
                "backupRoot": root.join("B").to_string_lossy(),
                "exec": ["/bin/sh", "-c", script.as_str()],
                "migratorExec": migrator.as_str(),
                "mediaRoot": root.join("L/media").to_string_lossy(),
                "romsRoot": root.join("L/roms").to_string_lossy(),
                "settingsPolicy": [],
                "seedDefaults": [],
                "templates": []
            }
        });
        let config_path = root.join("profile-config.json");
        std::fs::write(&config_path, serde_json::to_vec(&config).expect("config"))
            .expect("write config");
        let ctx = load_context(&config_path.to_string_lossy()).expect("context");
        std::fs::create_dir_all(ctx.derived.chooser_home()).expect("chooser home");
        std::fs::write(ctx.derived.settings_bundle_path(), b"{}").expect("bundle");
        let (wake_r, wake_w) = sys::pipe().expect("wake pipe");
        let socket = root.join("fake.sock");
        Self {
            root,
            ctx,
            socket,
            wake_r,
            wake_w,
        }
    }

    fn options(&self) -> SessionOptions {
        let mut opts = SessionOptions::new(String::new());
        opts.ready_timeout = Duration::from_secs(5);
        opts.straggler_wait = Duration::from_millis(200);
        opts.call_deadline = Duration::from_secs(5);
        opts
    }

    fn run(&self, opts: &SessionOptions) -> Result<i32, Refusal> {
        let mut link = DaemonLink::connect(&self.socket, opts.call_deadline)
            .map_err(|err| Refusal(err.message().to_string()))?;
        match run_connection(&self.ctx, opts, &mut link, self.wake_r, &mut 0) {
            Ok(code) => Ok(code),
            Err(SessionError::Fatal(err)) => Err(err),
            Err(SessionError::Link(err)) => Err(Refusal(err.message().to_string())),
        }
    }

    fn serve(&self, opts: &SessionOptions) -> Result<i32, Refusal> {
        serve(&self.ctx, opts, self.wake_r, &mut || {
            DaemonLink::connect(&self.socket, opts.call_deadline)
        })
    }

    fn planned_entry(&self, id: &str, role: &str) -> serde_json::Value {
        let mut derived = self.ctx.derived.clone();
        let profile = derived
            .bind_planned_profile(id, role, true)
            .expect("planned profile");
        let entry = profile.entry;
        json!({
            "id": entry.id,
            "metadata": entry.metadata,
            "home": entry.home,
            "appdata": entry.appdata,
            "saves": entry.saves,
            "xdgConfigHome": entry.xdg_config_home,
            "xdgDataHome": entry.xdg_data_home,
            "xdgStateHome": entry.xdg_state_home,
            "xdgCacheHome": entry.xdg_cache_home,
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        sys::close(self.wake_r);
        sys::close(self.wake_w);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn chooser_next() -> serde_json::Value {
    json!({
        "route": {"kind": "chooser"},
        "profileEntry": null,
        "sessionNonce": NONCE,
        "role": null,
        "mustSetPassword": null,
        "kioskGate": null,
        "guestGate": null,
        "notice": null,
        "cleanupPaths": [],
    })
}

fn quit_reply() -> serde_json::Value {
    json!({
        "phase": "stopped",
        "route": null,
        "quit": true,
        "exitCode": 0,
        "backoffSeconds": 0.0,
        "cleanupPaths": [],
    })
}

const READY_THEN_EXIT: &str = r#"eval "printf 'READY %s chooser\n' \"\$NITROPIE_SESSION_NONCE\" >&\$NITROPIE_READY_FD"; exit 0"#;

fn ok(value: serde_json::Value) -> Responder {
    Box::new(move |_| value.clone())
}

#[test]
fn runner_runs_one_chooser_session_against_a_fake_daemon() {
    let fixture = Fixture::new("one-session", READY_THEN_EXIT);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser", "lastProfile": null})),
            ok(quit_reply()),
        ],
    );
    let code = fixture.run(&fixture.options()).expect("session");
    assert_eq!(code, 0);
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
    let started = &log[2]["payload"];
    assert!(started["pid"].as_i64().unwrap_or(0) > 0);
    assert_eq!(started["nonce"], NONCE);
    assert_eq!(started["source"], "chooser");
    assert_eq!(log[3]["payload"]["pid"], started["pid"]);
    let exited = &log[4]["payload"];
    assert_eq!(exited["exitCode"], 0);
    assert_eq!(exited["signal"], 0);
    assert_eq!(exited["shutdown"], false);
    assert_eq!(exited["switchRequestRaw"], serde_json::Value::Null);
}

#[test]
fn runner_reports_ready_for_a_child_that_writes_it_and_exits_at_once() {
    let fixture = Fixture::new("ready-then-exit", READY_THEN_EXIT);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            Box::new(|_| {
                std::thread::sleep(Duration::from_millis(400));
                json!({"live": true})
            }),
            ok(json!({"phase": "chooser", "lastProfile": null})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
}

#[test]
fn runner_enforces_the_ready_deadline_and_reports_the_exit_after_reaping() {
    let fixture = Fixture::new("ready-deadline", "sleep 5");
    let mut opts = fixture.options();
    opts.ready_timeout = Duration::from_millis(300);
    let reaped = Arc::new(Mutex::new(None::<bool>));
    let pid = Arc::new(Mutex::new(0i32));
    let pid_for_exit = pid.clone();
    let (reaped_for_next, pid_for_next) = (reaped.clone(), pid.clone());
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            ok(json!({"live": true})),
            Box::new(move |request| {
                *pid_for_exit.lock().expect("pid") =
                    request["payload"]["pid"].as_i64().unwrap_or(0) as i32;
                json!({
                    "phase": "chooser",
                    "route": {"kind": "chooser"},
                    "quit": false,
                    "exitCode": null,
                    "backoffSeconds": 0.0,
                    "cleanupPaths": [],
                })
            }),
            Box::new(move |_| {
                let pid = *pid_for_next.lock().expect("pid");
                *reaped_for_next.lock().expect("reaped") = Some(sys::kill(pid, 0).is_err());
                chooser_next()
            }),
            ok(json!({"live": true})),
            ok(quit_reply()),
        ],
    );
    let started = Instant::now();
    let outcome = fixture.run(&opts);
    let elapsed = started.elapsed();
    let log = daemon.finish();
    let names = actions(&log);
    assert_eq!(
        names[..4],
        [
            "session-register",
            "session-next",
            "session-child-started",
            "session-child-exited"
        ]
    );
    assert!(!names[..4].contains(&"session-child-ready".to_string()));
    assert_eq!(log[3]["payload"]["signal"], 15);
    assert_eq!(log[3]["payload"]["shutdown"], false);
    assert_eq!(*reaped.lock().expect("reaped"), Some(true));
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    drop(outcome);
}

#[test]
fn runner_reports_the_switch_request_and_the_straggler_fact() {
    let script = format!(
        r#"{READY_THEN_EXIT_PREFIX}printf '{{"x":1}}' > "$NITROPIE_SWITCH_REQUEST"; exit 42"#,
        READY_THEN_EXIT_PREFIX = r#"eval "printf 'READY %s chooser\n' \"\$NITROPIE_SESSION_NONCE\" >&\$NITROPIE_READY_FD"; "#
    );
    for (extra_pid, quiet) in [(false, true), (true, false)] {
        let fixture = Fixture::new(&format!("switch-{extra_pid}"), &script);
        let procs = fixture.root.join("cgroup.procs");
        let mut text = format!("{}\n", std::process::id());
        if extra_pid {
            text.push_str("1\n");
        }
        std::fs::write(&procs, text).expect("procs");
        let mut opts = fixture.options();
        opts.cgroup_procs_file = Some(procs);
        let daemon = FakeDaemon::start(
            &fixture.socket,
            vec![
                ok(json!({})),
                ok(chooser_next()),
                ok(json!({"live": true})),
                ok(json!({"phase": "chooser"})),
                ok(quit_reply()),
            ],
        );
        fixture.run(&opts).expect("session");
        let log = daemon.finish();
        let exited = &log[4]["payload"];
        assert_eq!(exited["exitCode"], 42);
        assert_eq!(exited["switchRequestRaw"], r#"{"x":1}"#);
        assert_eq!(exited["stragglersQuiet"], quiet, "extra_pid={extra_pid}");
        assert!(!protocol::request_present(
            &fixture.ctx.derived.runtime_root
        ));
    }
}

#[test]
fn runner_starts_a_profile_child_from_the_wire_entry() {
    let script = r#"eval "printf 'READY %s %s\n' \"\$NITROPIE_SESSION_NONCE\" \"\$NITROPIE_PROFILE_ID\" >&\$NITROPIE_READY_FD"; printf '%s|%s|%s|%s' "$HOME" "$NITROPIE_PROFILE_ROLE" "$NITROPIE_PROFILE_ID" "$NITROPIE_MUST_SET_PASSWORD" > @ROOT@/child-env; exit 0"#;
    let fixture = Fixture::new("profile-child", script);
    let id = "aaa11111-1111-4111-8111-111111111111";
    let entry = fixture.planned_entry(id, "admin");
    let home = entry["home"].as_str().expect("home").to_string();
    let next = json!({
        "route": {"kind": "profile", "profileId": id},
        "profileEntry": entry,
        "sessionNonce": NONCE,
        "role": "admin",
        "mustSetPassword": true,
        "kioskGate": null,
        "guestGate": null,
        "notice": null,
        "cleanupPaths": [],
    });
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(next),
            ok(json!({"live": true})),
            ok(json!({"phase": "running", "lastProfile": id})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(log[2]["payload"]["source"], id);
    let env = std::fs::read_to_string(fixture.root.join("child-env")).expect("child env");
    assert_eq!(env, format!("{home}|admin|{id}|1"));
}

#[test]
fn runner_forwards_termination_to_the_child() {
    let script = r#"eval "printf 'READY %s chooser\n' \"\$NITROPIE_SESSION_NONCE\" >&\$NITROPIE_READY_FD"; sleep 20"#;
    let fixture = Fixture::new("terminate", script);
    let wake_w = fixture.wake_w;
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            ok(json!({"live": true})),
            Box::new(move |_| {
                let _ = sys::write_fd(wake_w, &[15u8]);
                json!({"phase": "chooser", "lastProfile": null})
            }),
            ok(quit_reply()),
        ],
    );
    let started = Instant::now();
    let code = fixture.run(&fixture.options()).expect("session");
    assert_eq!(code, 0);
    assert!(started.elapsed() < Duration::from_secs(10));
    let log = daemon.finish();
    assert_eq!(log[4]["payload"]["signal"], 15);
    assert_eq!(log[4]["payload"]["shutdown"], true);
}

#[test]
fn runner_refuses_a_reply_with_neither_a_route_nor_cleanup() {
    let fixture = Fixture::new("refuse-next", READY_THEN_EXIT);
    let next = json!({
        "route": null, "profileEntry": null, "sessionNonce": null, "role": null,
        "mustSetPassword": null, "kioskGate": null, "guestGate": null,
        "notice": null, "cleanupPaths": [],
    });
    let daemon = FakeDaemon::start(&fixture.socket, vec![ok(json!({})), ok(next)]);
    let error = fixture.run(&fixture.options()).expect_err("refused");
    assert_eq!(error.0, "the daemon returned neither a route nor cleanup");
    let log = daemon.finish();
    assert_eq!(actions(&log), ["session-register", "session-next"]);
}

fn route_json_for(route: &str, profile: Option<(&str, serde_json::Value)>) -> serde_json::Value {
    match profile {
        Some((id, entry)) => json!({
            "route": {"kind": route, "profileId": id},
            "profileEntry": entry,
            "sessionNonce": NONCE,
            "role": "user",
            "mustSetPassword": false,
            "kioskGate": null,
            "guestGate": null,
            "notice": null,
            "cleanupPaths": [],
        }),
        None => chooser_next(),
    }
}

#[test]
fn runner_executes_cleanup_paths_and_acknowledges_them_before_spawning() {
    let fixture = Fixture::new("cleanup-first", READY_THEN_EXIT);
    let profile_tree = fixture
        .root
        .join("P")
        .join("bbb22222-2222-4222-8222-222222222222");
    let backup = fixture.root.join("B").join("old-backup");
    std::fs::create_dir_all(profile_tree.join("home")).expect("tree");
    std::fs::create_dir_all(&backup).expect("backup");
    let (tree, bak) = (profile_tree.clone(), backup.clone());
    let (gone_at_next, gone_at_started) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
    let (next_flag, started_flag) = (gone_at_next.clone(), gone_at_started.clone());
    let (tree2, bak2) = (profile_tree.clone(), backup.clone());
    let mut cleanup_only = chooser_next();
    cleanup_only["route"] = serde_json::Value::Null;
    cleanup_only["sessionNonce"] = serde_json::Value::Null;
    cleanup_only["cleanupPaths"] = json!([tree, bak]);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(cleanup_only),
            ok(json!({"cleared": true})),
            Box::new(move |_| {
                *next_flag.lock().expect("flag") = Some(!tree2.exists() && !bak2.exists());
                chooser_next()
            }),
            Box::new(move |_| {
                *started_flag.lock().expect("flag") = Some(true);
                json!({"live": true})
            }),
            ok(json!({"phase": "chooser"})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-cleanup-done",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
    assert_eq!(*gone_at_next.lock().expect("flag"), Some(true));
    assert_eq!(*gone_at_started.lock().expect("flag"), Some(true));
    assert!(!profile_tree.exists() && !backup.exists());
}

#[test]
fn runner_executes_cleanup_returned_with_the_exit_reply() {
    let fixture = Fixture::new("cleanup-exit", READY_THEN_EXIT);
    let tree = fixture
        .root
        .join("P")
        .join("ccc33333-3333-4333-8333-333333333333");
    std::fs::create_dir_all(&tree).expect("tree");
    let mut reply = quit_reply();
    reply["cleanupPaths"] = json!([tree.clone()]);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser"})),
            ok(reply),
            ok(json!({"cleared": true})),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(
        actions(&log).last().map(String::as_str),
        Some("session-cleanup-done")
    );
    assert!(!tree.exists());
}

#[test]
fn runner_refuses_a_cleanup_path_of_an_unexpected_shape_and_acknowledges_nothing() {
    for (label, relative) in [
        ("deeper", "P/ddd44444-4444-4444-8444-444444444444/home"),
        ("session", "R/device.db"),
        ("library", "L/media"),
    ] {
        let fixture = Fixture::new(&format!("shape-{label}"), READY_THEN_EXIT);
        let victim = fixture.root.join(relative);
        std::fs::create_dir_all(victim.parent().expect("parent")).expect("parent");
        std::fs::write(&victim, b"keep").ok();
        let mut next = chooser_next();
        next["cleanupPaths"] = json!([victim.clone()]);
        let daemon = FakeDaemon::start(&fixture.socket, vec![ok(json!({})), ok(next)]);
        let error = fixture.run(&fixture.options()).expect_err("refused");
        assert_eq!(
            error.0, "the daemon asked to remove a path of an unexpected shape",
            "{label}"
        );
        let log = daemon.finish();
        assert_eq!(
            actions(&log),
            ["session-register", "session-next"],
            "{label}"
        );
        assert!(victim.exists(), "{label}");
    }
}

#[test]
fn runner_wipes_the_guest_tree_before_every_guest_spawn() {
    let script = r#"eval "printf 'READY %s %s\n' \"\$NITROPIE_SESSION_NONCE\" \"\$NITROPIE_PROFILE_ID\" >&\$NITROPIE_READY_FD"; if [ -e "$HOME/leftover" ]; then echo seen >> @ROOT@/saw-leftover; fi; touch "$HOME/leftover"; exit 0"#;
    let fixture = Fixture::new("guest-wipe", script);
    let id = domain::GUEST_PROFILE_ID;
    let entry = fixture.planned_entry(id, "guest");
    let guest_next = route_json_for("guest", Some((id, entry)));
    let mut again = quit_reply();
    again["quit"] = json!(false);
    again["route"] = json!({"kind": "guest"});
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(guest_next.clone()),
            ok(json!({"live": true})),
            ok(json!({"phase": "running"})),
            ok(again),
            ok(guest_next),
            ok(json!({"live": true})),
            ok(json!({"phase": "running"})),
            ok(quit_reply()),
        ],
    );
    let leftover = fixture
        .ctx
        .derived
        .guest_root()
        .join(id)
        .join("home")
        .join("leftover");
    std::fs::create_dir_all(leftover.parent().expect("parent")).expect("guest home");
    std::fs::write(&leftover, b"previous guest").expect("leftover");
    fixture.run(&fixture.options()).expect("session");
    daemon.finish();
    assert!(!fixture.root.join("saw-leftover").exists());
    assert!(leftover.exists(), "the second guest's own file is present");
}

#[cfg(target_os = "linux")]
#[test]
fn runner_prepares_and_migrates_the_planned_profile_before_the_child_starts() {
    let script = r#"eval "printf 'READY %s %s\n' \"\$NITROPIE_SESSION_NONCE\" \"\$NITROPIE_PROFILE_ID\" >&\$NITROPIE_READY_FD"; if [ -f "$HOME/../profile.db" ]; then echo yes > @ROOT@/db-before-start; fi; exit 0"#;
    let fixture = Fixture::with_migrator("prepare-migrate", script, "fake");
    let id = "eee55555-5555-4555-8555-555555555555";
    let entry = fixture.planned_entry(id, "user");
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(route_json_for("profile", Some((id, entry)))),
            ok(json!({"live": true})),
            ok(json!({"phase": "running"})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    daemon.finish();
    assert_eq!(
        std::fs::read_to_string(fixture.root.join("db-before-start")).expect("marker"),
        "yes\n"
    );
    assert!(fixture.root.join("P").join(id).join("home").is_dir());
}

#[test]
fn preparing_a_planned_profile_never_writes_the_session_root() {
    let fixture = Fixture::new("prepare-readonly-r", READY_THEN_EXIT);
    let id = "abc11111-1111-4111-8111-111111111111";
    let entry = fixture.planned_entry(id, "user");
    let next: NextWire = typed(route_json_for("profile", Some((id, entry)))).expect("plan json");
    let plan = plan_from_wire(next).expect("plan");
    let listing = |root: &Path| {
        let mut names: Vec<String> = std::fs::read_dir(root)
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        names.sort();
        names
    };
    let before = listing(&fixture.root.join("R"));
    prepare_planned_profile(&fixture.ctx, &plan).expect("prepare");
    assert_eq!(listing(&fixture.root.join("R")), before);
    assert!(!fixture.ctx.derived.runtime_catalog_path().exists());
    assert!(fixture.root.join("P").join(id).join("home").is_dir());
}

#[test]
fn runner_refuses_a_plan_whose_entry_differs_from_the_local_layout() {
    let fixture = Fixture::new("entry-mismatch", READY_THEN_EXIT);
    let id = "fff66666-6666-4666-8666-666666666666";
    let mut entry = fixture.planned_entry(id, "user");
    entry["home"] = json!("/tmp/elsewhere/home");
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(route_json_for("profile", Some((id, entry)))),
        ],
    );
    let error = fixture.run(&fixture.options()).expect_err("mismatch");
    assert_eq!(
        error.0,
        "the daemon's profile entry does not match the local layout"
    );
    let log = daemon.finish();
    assert_eq!(actions(&log), ["session-register", "session-next"]);
    assert!(!fixture.root.join("P").join(id).exists());
}

#[test]
fn runner_terminates_the_child_and_reconnects_when_the_daemon_disappears() {
    let script = r#"first=1; if [ -e @ROOT@/ran ]; then first=0; else touch @ROOT@/ran; fi; eval "printf 'READY %s chooser\n' \"\$NITROPIE_SESSION_NONCE\" >&\$NITROPIE_READY_FD"; if [ $first = 0 ]; then exit 0; fi; sleep 20"#;
    let fixture = Fixture::new("reconnect", script);
    let mut opts = fixture.options();
    opts.backoff = vec![0.3];
    let first_pid = Arc::new(Mutex::new(0i32));
    let first_dead = Arc::new(Mutex::new(None::<bool>));
    let (pid_for_started, pid_for_next, dead_for_next) =
        (first_pid.clone(), first_pid.clone(), first_dead.clone());
    let mut second_session = false;
    let daemon = FakeDaemon::start_connections(
        &fixture.socket,
        vec![
            vec![
                ok(json!({})),
                ok(chooser_next()),
                Box::new(move |request| {
                    *pid_for_started.lock().expect("pid") =
                        request["payload"]["pid"].as_i64().unwrap_or(0) as i32;
                    json!({"live": true})
                }),
            ],
            vec![
                ok(json!({})),
                Box::new(move |_| {
                    if !second_session {
                        second_session = true;
                        let pid = *pid_for_next.lock().expect("pid");
                        *dead_for_next.lock().expect("dead") = Some(sys::kill(pid, 0).is_err());
                    }
                    chooser_next()
                }),
                ok(json!({"live": true})),
                ok(json!({"phase": "chooser"})),
                ok(quit_reply()),
            ],
        ],
    );
    let started = Instant::now();
    let code = fixture.serve(&opts).expect("session");
    let elapsed = started.elapsed();
    assert_eq!(code, 0);
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-child-started",
            "session-register",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
    assert_eq!(*first_dead.lock().expect("dead"), Some(true));
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

#[test]
fn runner_rejects_an_unexpected_daemon_reply_shape() {
    let fixture = Fixture::new("bad-reply", READY_THEN_EXIT);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![ok(json!({})), ok(json!({"route": "nonsense"}))],
    );
    let error = fixture.run(&fixture.options()).expect_err("bad shape");
    assert_eq!(error.0, "the daemon reply has an unexpected shape");
    daemon.finish();
}

#[test]
fn runner_never_writes_the_daemon_owned_session_files() {
    let fixture = Fixture::new("daemon-files", READY_THEN_EXIT);
    let files = [
        (fixture.ctx.derived.runtime_catalog_path(), "{\"a\":1}"),
        (fixture.ctx.derived.settings_bundle_path(), "{\"b\":2}"),
        (
            fixture.ctx.session_root.join(layout::NOTICE_FILE),
            "{\"c\":3}",
        ),
    ];
    for (path, text) in &files {
        std::fs::write(path, text).expect("daemon-owned file");
    }
    let before: Vec<_> = files
        .iter()
        .map(|(path, _)| {
            std::fs::metadata(path)
                .expect("meta")
                .modified()
                .expect("mtime")
        })
        .collect();
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser"})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    daemon.finish();
    for ((path, text), mtime) in files.iter().zip(before) {
        assert_eq!(std::fs::read_to_string(path).expect("kept"), *text);
        assert_eq!(
            std::fs::metadata(path)
                .expect("meta")
                .modified()
                .expect("mtime"),
            mtime
        );
    }
}

#[test]
fn runner_acknowledges_cleanup_required_with_empty_paths_and_reaches_onboarding() {
    let fixture = Fixture::new("clreq", READY_THEN_EXIT);
    let mut cleanup_only = chooser_next();
    cleanup_only["route"] = serde_json::Value::Null;
    cleanup_only["sessionNonce"] = serde_json::Value::Null;
    cleanup_only["cleanupRequired"] = json!(true);
    let mut onboarding = chooser_next();
    onboarding["route"] = json!({"kind": "onboarding"});
    onboarding["cleanupRequired"] = json!(false);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(cleanup_only),
            ok(json!({"cleared": true})),
            ok(onboarding),
            ok(json!({"live": true})),
            ok(json!({"phase": "onboarding"})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-cleanup-done",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
    assert_eq!(log[2]["payload"], json!({}));
    assert_eq!(log[4]["payload"]["source"], protocol::ONBOARDING_SOURCE);
}

#[test]
fn runner_acknowledges_cleanup_required_with_empty_paths_after_exit() {
    let fixture = Fixture::new("clrexit", READY_THEN_EXIT);
    let mut exit_reply = quit_reply();
    exit_reply["cleanupRequired"] = json!(true);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(chooser_next()),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser"})),
            ok(exit_reply),
            ok(json!({"cleared": true})),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited",
            "session-cleanup-done"
        ]
    );
}

#[test]
fn runner_skips_cleanup_when_cleanup_required_is_false_and_paths_are_empty() {
    let fixture = Fixture::new("clrfalse", READY_THEN_EXIT);
    let mut next = chooser_next();
    next["cleanupRequired"] = json!(false);
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(next),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser"})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
}

#[test]
fn runner_refuses_explicit_false_cleanup_required_without_route_or_paths() {
    let fixture = Fixture::new("refuse-next-false", READY_THEN_EXIT);
    let next = json!({
        "route": null, "profileEntry": null, "sessionNonce": null, "role": null,
        "mustSetPassword": null, "kioskGate": null, "guestGate": null,
        "notice": null, "cleanupPaths": [], "cleanupRequired": false,
    });
    let daemon = FakeDaemon::start(&fixture.socket, vec![ok(json!({})), ok(next)]);
    let error = fixture.run(&fixture.options()).expect_err("refused");
    assert_eq!(error.0, "the daemon returned neither a route nor cleanup");
    let log = daemon.finish();
    assert_eq!(actions(&log), ["session-register", "session-next"]);
}

#[test]
fn runner_reconnects_after_interrupted_cleanup_and_reaches_onboarding() {
    let fixture = Fixture::new("cleanup-reconnect", READY_THEN_EXIT);
    let tree = fixture.root.join("P").join("interrupted-tree");
    std::fs::create_dir_all(tree.join("home")).expect("tree");
    std::fs::write(tree.join("home/leftover"), b"x").expect("file");
    let mut cleanup_only = chooser_next();
    cleanup_only["route"] = serde_json::Value::Null;
    cleanup_only["sessionNonce"] = serde_json::Value::Null;
    cleanup_only["cleanupPaths"] = json!([tree.to_string_lossy()]);
    cleanup_only["cleanupRequired"] = json!(true);
    let mut empty_cleanup = chooser_next();
    empty_cleanup["route"] = serde_json::Value::Null;
    empty_cleanup["sessionNonce"] = serde_json::Value::Null;
    empty_cleanup["cleanupRequired"] = json!(true);
    let mut onboarding = chooser_next();
    onboarding["route"] = json!({"kind": "onboarding"});
    let daemon = FakeDaemon::start_connections(
        &fixture.socket,
        vec![
            vec![ok(json!({})), ok(cleanup_only)],
            vec![
                ok(json!({})),
                ok(empty_cleanup),
                ok(json!({"cleared": true})),
                ok(onboarding),
                ok(json!({"live": true})),
                ok(json!({"phase": "onboarding"})),
                ok(quit_reply()),
            ],
        ],
    );
    let mut opts = fixture.options();
    opts.backoff = vec![0.01];
    let code = fixture.serve(&opts).expect("session reconnects");
    assert_eq!(code, 0);
    let log = daemon.finish();
    assert_eq!(
        actions(&log),
        [
            "session-register",
            "session-next",
            "session-register",
            "session-next",
            "session-cleanup-done",
            "session-next",
            "session-child-started",
            "session-child-ready",
            "session-child-exited"
        ]
    );
    assert!(!tree.exists(), "the first cleanup removed the tree");
    assert_eq!(
        log[6]["payload"]["source"],
        protocol::ONBOARDING_SOURCE,
        "the restarted daemon reaches onboarding after the cleanup ack"
    );
}

const DISPLAY_ENV: [(&str, &str); 7] = [
    ("NITROPIE_DISPLAY_CARD", "/dev/dri/card1"),
    ("NITROPIE_DISPLAY_OUTPUT", "HDMI-A-2"),
    ("NITROPIE_DISPLAY_INDEX", "1"),
    ("NITROPIE_DISPLAY_WIDTH", "1280"),
    ("NITROPIE_DISPLAY_HEIGHT", "720"),
    ("NITROPIE_DISPLAY_REFRESH_HZ", "50"),
    ("NITROPIE_DISPLAY_MODE", "1280x720@50"),
];

fn display_script() -> String {
    r#"eval "printf 'READY %s chooser\n' \"\$NITROPIE_SESSION_NONCE\" >&\$NITROPIE_READY_FD"; printf '%s|%s|%s|%s|%s|%s|%s' "$NITROPIE_DISPLAY_CARD" "$NITROPIE_DISPLAY_OUTPUT" "$NITROPIE_DISPLAY_INDEX" "$NITROPIE_DISPLAY_WIDTH" "$NITROPIE_DISPLAY_HEIGHT" "$NITROPIE_DISPLAY_REFRESH_HZ" "$NITROPIE_DISPLAY_MODE" > @ROOT@/display-env; exit 0"#.to_string()
}

#[test]
fn runner_hands_the_planned_display_to_the_child() {
    let fixture = Fixture::new("display-child", &display_script());
    let mut next = chooser_next();
    next["displayEnv"] = json!(DISPLAY_ENV
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect::<std::collections::BTreeMap<_, _>>());
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(next),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser", "lastProfile": null})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    daemon.finish();
    let seen = std::fs::read_to_string(fixture.root.join("display-env")).expect("child env");
    assert_eq!(seen, "/dev/dri/card1|HDMI-A-2|1|1280|720|50|1280x720@50");
}

#[test]
fn runner_starts_the_child_without_display_when_the_plan_has_none() {
    let fixture = Fixture::new("no-display-child", &display_script());
    let mut next = chooser_next();
    next["displayEnv"] = serde_json::Value::Null;
    let daemon = FakeDaemon::start(
        &fixture.socket,
        vec![
            ok(json!({})),
            ok(next),
            ok(json!({"live": true})),
            ok(json!({"phase": "chooser", "lastProfile": null})),
            ok(quit_reply()),
        ],
    );
    fixture.run(&fixture.options()).expect("session");
    daemon.finish();
    let seen = std::fs::read_to_string(fixture.root.join("display-env")).expect("child env");
    assert_eq!(seen, "||||||");
}

#[test]
fn runner_refuses_a_plan_whose_display_does_not_match_the_contract() {
    let fixture = Fixture::new("bad-display-child", &display_script());
    let mut next = chooser_next();
    next["displayEnv"] = json!({"NITROPIE_DISPLAY_CARD": "/dev/dri/card0"});
    let daemon = FakeDaemon::start(&fixture.socket, vec![ok(json!({})), ok(next)]);
    assert!(fixture.run(&fixture.options()).is_err());
    daemon.finish();
    assert!(!fixture.root.join("display-env").exists());
}
