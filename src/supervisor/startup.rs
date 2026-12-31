use std::collections::HashSet;
use std::path::PathBuf;

use serde_json::json;

use super::live::{HardwareSink, HardwareState, WifiSink};
use super::state::now_iso;
use super::{Options, Route, Supervisor};
use crate::config;
use crate::device;
use crate::domain;
use crate::domain::ProfileEntry;
use crate::error::Refusal;
use crate::events::log_event;
use crate::layout;
use crate::lock;
use crate::paths;
use crate::proc_source::{MainPidSource, ProcFacts};
use crate::protocol::{self, LastProfile, SessionState};
use crate::rpc;
use crate::runner;
#[cfg(not(feature = "check-fixtures"))]
use crate::runner::{SystemProcFacts, SystemdMainPid};
use crate::sys;
use crate::system_ops;

// ------------------------------------------------------------------- startup

pub(super) struct Context {
    pub(super) derived: config::Derived,
    pub(super) catalog_path: PathBuf,
    pub(super) session_root: PathBuf,
    pub(super) profiles: Vec<ProfileEntry>,
    /// Profiles whose migration failed in this preparation.
    pub(super) failed_migrations: HashSet<String>,
}

pub(super) fn load_context(config_file: &str) -> Result<Context, Refusal> {
    let path = paths::check_clean_abs(config_file, "config-file")?;
    // The config is an environment.etc symlink into the store, like the old
    // catalog; read it with the root-owned /etc follow rule.
    let raw = paths::read_env_file(&path, "profile-config")?;
    let derived = config::Derived::from_json(&raw)?;
    let catalog_path = derived.runtime_catalog_path();
    let session_root = derived.session_root.clone();
    Ok(Context {
        derived,
        catalog_path,
        session_root,
        profiles: Vec::new(),
        // Filled by the migration hook before the session starts serving.
        failed_migrations: HashSet::new(),
    })
}

fn read_boot_id() -> Result<String, Refusal> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|text| text.trim().to_string())
        .map_err(|err| Refusal(format!("cannot read boot id: {err}")))
}

impl Supervisor {
    pub(super) fn new(opts: Options) -> Result<Self, Refusal> {
        let ctx = load_context(&opts.config_file)?;
        let shared = [
            ctx.derived.library_root.clone(),
            ctx.derived.media_root.clone(),
            ctx.derived.roms_root.clone(),
        ]
        .iter()
        .map(|path| path.to_string_lossy().to_string())
        .collect::<Vec<_>>();
        paths::check_shared_roots(&shared)?;
        let lock = lock::acquire_lock(&ctx.session_root, true)?;
        // Schema migrations run only here, under the supervisor's exclusive
        // lock, before any reader (including the importer) opens the database.
        device::migrate(&ctx.derived.device_db_path())?;
        let owner = (sys::geteuid(), sys::getegid());
        let shared_gid = if opts.daemon {
            crate::prepare::check_daemon_roots(&ctx.derived, owner)?
        } else {
            crate::prepare::check_roots(&ctx.derived, owner)?;
            owner.1
        };
        // The device database is the authority for profiles. Import (once) or
        // initialise it before any derived output is published, then project the
        // committed users into the runtime layout. The SQLite import commits and
        // publishes before the legacy catalog is removed, and both happen before
        // the transitional runtime catalog below.
        if crate::device::initialize_only(
            &ctx.derived.session_root,
            &ctx.derived.seed_defaults,
            &now_iso(),
        )? {
            log_event("device-initialized", json!({"users": 0}));
        }
        let last = protocol::read_last(&ctx.session_root)?;
        let base = ctx.derived.clone();
        // The worker publishes through the same eventfd the supervision loop
        // already watches, so a snapshot update is just another wakeup.
        let hardware = HardwareState::new()?;
        let hardware_sink = HardwareSink {
            wake: hardware.wake.fd(),
            snapshots: hardware.snapshots.clone(),
        };
        let hardware_worker = crate::bluetooth::BluetoothWorker::spawn(hardware_sink);
        let bluetooth = hardware_worker
            .handle()
            .ok_or_else(|| Refusal("cannot start the Bluetooth worker".to_string()))?;
        let wifi_sink = WifiSink {
            wake: hardware.wake.fd(),
            snapshots: hardware.snapshots.clone(),
        };
        let wifi_worker = crate::wifi::WifiWorker::spawn(wifi_sink);
        let wifi = wifi_worker
            .handle()
            .ok_or_else(|| Refusal("cannot start the Wi-Fi worker".to_string()))?;
        let daemon_uid = sys::geteuid();
        let trust =
            rpc::SessionTrust::new(daemon_uid, opts.session_uid, opts.session_cgroup.clone());
        let display: Box<dyn crate::display::DisplayControl> =
            Box::new(crate::display::LiveDisplay::new(
                base.display.clone(),
                Box::new(crate::display::KernelDrm::default()),
                Box::new(crate::device::DeviceDisplayStore::new(
                    ctx.derived.device_db_path(),
                )),
                Box::new(crate::display::SystemClock),
            ));
        let mut supervisor = Supervisor {
            opts,
            base,
            ctx,
            user_count: 0,
            allow_guest: false,
            allow_self_signup: false,
            runner: Box::new(system_ops::SystemRunner::new()),
            lock,
            boot_id: String::new(),
            last,
            replay: super::replay::ReplayHistory::new(),
            pending_signal: None,
            wake_r: -1,
            wake_w: -1,
            cgroup_fallback_logged: false,
            session: super::lifecycle::SessionLifecycle::new(),
            cleanup: super::cleanup::CleanupDelivery::new(),
            trust,
            rpc: None,
            session_runner: None,
            bluetooth,
            _hardware_worker: hardware_worker,
            wifi,
            _wifi_worker: wifi_worker,
            hardware,
            display,
        };
        supervisor.refresh()?;
        // The same descriptor is downgraded in place before any child exists.
        // Linux flock EX->SH conversion is accepted as non-atomic by design.
        lock::downgrade_shared(&supervisor.lock)?;
        paths::assert_no_symlinks(&supervisor.ctx.session_root)?;
        if !supervisor.opts.daemon {
            paths::check_profile_dirs(&supervisor.ctx.profiles)?;
        }
        supervisor.boot_id = read_boot_id()?;
        if !supervisor.opts.daemon
            && protocol::request_present(&supervisor.ctx.derived.runtime_root)
        {
            protocol::remove_request(&supervisor.ctx.derived.runtime_root);
        }
        let state = protocol::read_state(&supervisor.ctx.session_root)?;
        supervisor
            .replay
            .adopt_last_request_id(state.as_ref().and_then(|s| s.last_request_id.clone()));
        // Any notice present at startup belongs to a previous run and must not
        // be shown to a child again. Recovery notices are written later.
        match std::fs::remove_file(supervisor.ctx.session_root.join(layout::NOTICE_FILE)) {
            Ok(()) => log_event("notice-cleared", json!({"when": "startup"})),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(Refusal(format!("cannot clear session notice: {err}"))),
        }
        let (wake_r, wake_w) = sys::pipe()?;
        sys::install_wakeup_handler(wake_w)?;
        supervisor.wake_r = wake_r;
        supervisor.wake_w = wake_w;
        let mut server = rpc::RpcServer::bind(&supervisor.ctx.session_root, (owner.0, shared_gid))?;
        let snapshots = supervisor.hardware.snapshots.clone();
        server.set_snapshot_source(move |topic| snapshots.get(topic));
        supervisor.rpc = Some(server);
        log_event(
            "daemon-socket",
            json!({"path": supervisor.rpc.as_ref().map(|server| server.path().to_string_lossy().to_string())}),
        );
        if supervisor.opts.daemon || supervisor.opts.runner_socket {
            let runner_gid = match supervisor.opts.session_group {
                Some(gid) if owner.0 == 0 => gid,
                _ => shared_gid,
            };
            #[cfg(feature = "check-fixtures")]
            let main_pid: Box<dyn MainPidSource> = Box::new(crate::check_fixtures::FileMainPid);
            #[cfg(not(feature = "check-fixtures"))]
            let main_pid: Box<dyn MainPidSource> = Box::new(SystemdMainPid);
            #[cfg(feature = "check-fixtures")]
            let facts: Box<dyn ProcFacts> = Box::new(crate::check_fixtures::FileProcFacts);
            #[cfg(not(feature = "check-fixtures"))]
            let facts: Box<dyn ProcFacts> = Box::new(SystemProcFacts);
            let server = runner::RunnerServer::bind(
                &supervisor.ctx.session_root,
                (owner.0, runner_gid),
                &supervisor.opts.session_unit,
                &supervisor.trust,
                main_pid,
                facts,
            )?;
            log_event(
                "runner-socket",
                json!({
                    "path": server.path().to_string_lossy().to_string(),
                    "unit": supervisor.opts.session_unit,
                }),
            );
            supervisor.session_runner = Some(server);
        }
        Ok(supervisor)
    }
}

impl Supervisor {
    pub(super) fn decide_initial(&mut self) -> Result<Route, Refusal> {
        if self.user_count == 0 {
            return Ok(Route::Onboarding);
        }
        let state = protocol::read_state(&self.ctx.session_root)?;
        let recovery = decide_initial_route(
            state.as_ref(),
            self.last.as_ref(),
            &self.boot_id,
            &self.ctx.profiles,
        );
        match recovery {
            Recovery::Resume(profile_id) => {
                let interrupted = state
                    .as_ref()
                    .map(|state| state.phase == "switching")
                    .unwrap_or(false);
                if interrupted {
                    self.notice(
                        "switch-interrupted",
                        Some(&profile_id),
                        "switch interrupted before the target acknowledged readiness",
                    )?;
                } else {
                    let phase = state
                        .as_ref()
                        .map(|state| state.phase.clone())
                        .unwrap_or_else(|| "running".to_string());
                    self.notice(
                        "session-recovered",
                        Some(&profile_id),
                        &format!("resumed after an interrupted {phase} phase"),
                    )?;
                }
                Ok(self.migration_fallback(Route::Profile(profile_id)))
            }
            Recovery::UnknownLast(profile_id) => {
                self.notice(
                    "last-profile-unknown",
                    Some(&profile_id),
                    "the last committed profile is no longer in the catalog",
                )?;
                self.cold_boot()
            }
            Recovery::Chooser => self.cold_boot(),
        }
    }

    fn cold_boot(&self) -> Result<Route, Refusal> {
        if self.user_count == 0 {
            return Ok(Route::Onboarding);
        }
        let users: Vec<&ProfileEntry> = self
            .ctx
            .profiles
            .iter()
            .filter(|entry| entry.id != domain::GUEST_PROFILE_ID)
            .collect();
        if let [only] = users.as_slice() {
            return Ok(self.migration_fallback(Route::Profile(only.id.clone())));
        }
        Ok(Route::Chooser)
    }

    /// Section 3: a profile whose migration failed in this preparation must not be auto-started
    /// into the unresolved screen when another profile could be chosen instead.
    fn migration_fallback(&self, route: Route) -> Route {
        if fallback_route(
            self.ctx.profiles.len(),
            route.clone(),
            &self.ctx.failed_migrations,
        )
        .is_some()
        {
            log_event(
                "migration-fallback-chooser",
                json!({"reason": "the auto-start profile failed migration"}),
            );
            return Route::Chooser;
        }
        route
    }
}

enum Recovery {
    Resume(String),
    Chooser,
    UnknownLast(String),
}

/// The section 3 decision, pure so it is testable without a supervisor: with more than one
/// profile, an auto-start route that points at a profile whose migration failed becomes the
/// chooser. A single profile keeps its unresolved screen, and a chooser stays a chooser.
fn fallback_route(profile_count: usize, route: Route, failed: &HashSet<String>) -> Option<Route> {
    if let Route::Profile(id) = &route {
        if profile_count > 1 && failed.contains(id) {
            return Some(Route::Chooser);
        }
    }
    None
}

pub(super) fn phase_is_recoverable(phase: &str) -> bool {
    matches!(phase, "starting" | "switching" | "running")
}

fn decide_initial_route(
    state: Option<&SessionState>,
    last: Option<&LastProfile>,
    boot_id: &str,
    profiles: &[ProfileEntry],
) -> Recovery {
    if let Some(state) = state {
        let same_boot = state.boot_id == boot_id;
        if same_boot && phase_is_recoverable(&state.phase) {
            if let Some(last) = last {
                if let Some(found) = profiles.iter().find(|entry| entry.id == last.profile_id) {
                    return Recovery::Resume(found.id.clone());
                }
                return Recovery::UnknownLast(last.profile_id.clone());
            }
        }
    }
    Recovery::Chooser
}

#[cfg(test)]
mod tests;
