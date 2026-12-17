//! nitropied: one ES-DE child at a time with a durable switch protocol and a
//! live Unix-socket RPC surface for in-session mutations.

use crate::{cgroup, config, domain, layout, lock, paths, protocol, rpc, runner, sys, system_ops};

use self::child::{decide_exit, ExitDecision};
use self::live::{live_authority_for, service_hardware_wake, HardwareState};
use self::options::{dispatch, print_refusal, Options, REFUSAL_EXIT};
use self::runner_host::{DeliveredCleanup, IssuedPlan};
use self::startup::{phase_is_recoverable, Context};
use self::state::{now_epoch, now_iso, read_session_notice, route_json, route_parts, route_source};
use crate::domain::ProfileEntry;
use crate::error::Refusal;
use crate::events::log_event;
use crate::proc_source::ProcFacts;
use crate::protocol::{LastProfile, SwitchRequest};
use serde_json::json;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

mod session;
pub use session::{run_session, SessionOptions};
mod child;
mod live;
mod options;
mod runner_host;
mod startup;
mod state;

const BACKOFF_SECONDS: [f64; 4] = [2.0, 5.0, 10.0, 15.0];
#[allow(dead_code)] // reserved by the boot-chooser slice (.5); named here for the contract
const CHOOSER_AUTOSELECT_SECONDS: Option<f64> = None;
const KILL_GRACE: Duration = Duration::from_secs(5);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(25);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const READY_BACKSTOP: Duration = Duration::from_secs(90);
const CHOOSER_ID: &str = "chooser";
/// The onboarding child reuses the chooser screen until the wizard slice lands.
const ONBOARDING_MODE: &str = "onboarding";

// ---------------------------------------------------------------- supervisor

#[derive(Debug, PartialEq, Eq)]
enum DaemonStep {
    Continue,
    Signal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Route {
    Profile(String),
    Chooser,
    Onboarding,
}

enum Outcome {
    Quit,
    Exit(i32),
    StartupFailure(String),
    Switch(SwitchRequest),
    Action(Box<protocol::ActionEnvelope>),
}

enum ActionRoute {
    Route(Route),
    Quit,
}

pub(crate) struct Supervisor {
    opts: Options,
    /// The configuration roots, seeds and templates, without any bound
    /// profile. Every refresh derives a fresh profile set from device.db.
    base: config::Derived,
    ctx: Context,
    user_count: usize,
    /// The privileged switches last published, so a spawn can tell whether an
    /// out-of-band writer changed them.
    allow_guest: bool,
    allow_self_signup: bool,
    runner: Box<dyn system_ops::CommandRunner>,
    lock: lock::LockFd,
    boot_id: String,
    last: Option<LastProfile>,
    request_history: rpc::RequestHistory,
    pending_signal: Option<i32>,
    wake_r: i32,
    wake_w: i32,
    startup_attempt: usize,
    cgroup_fallback_logged: bool,
    pending_switch: bool,
    plan: Option<IssuedPlan>,
    next_route: Option<Route>,
    deferred_cleanup: Vec<PathBuf>,
    delivered: Option<DeliveredCleanup>,
    backstop: Option<Instant>,
    ready_nonce: Option<String>,
    /// The identity of the child that is running now. Mutations over the
    /// socket are authorized only for this pid, nonce and source.
    live: rpc::LiveAuthority,
    trust: rpc::SessionTrust,
    rpc: Option<rpc::RpcServer>,
    session_runner: Option<runner::RunnerServer>,
    bluetooth: std::sync::Arc<crate::bluetooth::BluetoothHandle>,
    _hardware_worker: crate::bluetooth::BluetoothWorker,
    wifi: std::sync::Arc<crate::wifi::WifiHandle>,
    _wifi_worker: crate::wifi::WifiWorker,
    hardware: HardwareState,
}

/// A legacy switch request must never move a Guest session: selecting Guest
/// bypasses the chooser action's wipe/rebuild, and logging out of Guest with a
/// legacy request would skip the passcode gate. Both are refused.
fn is_legacy_guest_switch(target: &str, source: Option<&str>) -> bool {
    target == domain::GUEST_PROFILE_ID || source == Some(domain::GUEST_PROFILE_ID)
}

#[derive(Clone, Copy)]
struct SwitchFacts {
    stragglers_quiet: bool,
    residue: bool,
}

fn switch_abort_reason(mode: &str, stragglers_quiet: bool, residue: bool) -> Option<&'static str> {
    if !stragglers_quiet {
        Some("a process from the previous session is still running")
    } else if mode != CHOOSER_ID && residue {
        Some("temporary write residue remains in the active profile")
    } else {
        None
    }
}

impl Supervisor {
    fn apply_child_exit(&mut self, exit: runner::ChildExit) -> Result<serde_json::Value, Refusal> {
        let nonce = self.live.nonce.clone().unwrap_or_default();
        let source = self.live.source.clone().unwrap_or_default();
        let (mode, profile_id) = match source.as_str() {
            protocol::CHOOSER_SOURCE => (CHOOSER_ID, None),
            protocol::ONBOARDING_SOURCE => (ONBOARDING_MODE, None),
            id => ("profile", Some(id.to_string())),
        };
        let ready = self.ready_nonce.as_deref() == Some(nonce.as_str());
        let status = if exit.signal != 0 {
            -exit.signal
        } else {
            exit.exit_code
        };
        let present = exit.switch_request_raw.is_some();
        let raw = exit
            .switch_request_raw
            .as_deref()
            .filter(|_| status == protocol::SWITCH_EXIT)
            .map(str::as_bytes);
        let decision = if exit.shutdown {
            ExitDecision {
                outcome: Outcome::Quit,
                rejected: None,
                clear_request: false,
                crashed: None,
            }
        } else {
            self.exit_decision(
                mode,
                profile_id.as_deref(),
                &nonce,
                ready,
                status,
                present,
                raw,
                None,
            )
        };
        let mut route = None;
        let mut quit = false;
        let mut exit_code = None;
        let mut backoff = 0.0;
        let handled = (|| -> Result<(), Refusal> {
            match decision.outcome {
                Outcome::Quit => {
                    self.write_state("stopped", None, None, None)?;
                    quit = true;
                    exit_code = Some(0);
                }
                Outcome::Exit(code) => {
                    quit = true;
                    exit_code = Some(code);
                }
                Outcome::StartupFailure(reason) => {
                    let (next, attempt) =
                        self.failure_plan(mode, profile_id.as_deref(), &reason)?;
                    if let Some(attempt) = attempt {
                        backoff = self.backoff_delay(attempt);
                        self.startup_attempt = attempt + 1;
                    }
                    route = Some(next);
                }
                Outcome::Switch(request) => {
                    let facts = SwitchFacts {
                        stragglers_quiet: exit.stragglers_quiet,
                        residue: exit.residue,
                    };
                    route = Some(self.perform_switch(
                        request,
                        mode,
                        profile_id.as_deref(),
                        &nonce,
                        Some(facts),
                    )?);
                }
                Outcome::Action(envelope) => match self.perform_action(*envelope, &nonce)? {
                    ActionRoute::Route(next) => route = Some(next),
                    ActionRoute::Quit => {
                        self.write_state("stopped", None, None, None)?;
                        quit = true;
                        exit_code = Some(0);
                    }
                },
            }
            Ok(())
        })();
        self.cleanup_runner();
        handled?;
        self.next_route = route.clone();
        let phase = protocol::read_state(&self.ctx.session_root)?
            .map(|state| state.phase)
            .unwrap_or_else(|| "stopped".to_string());
        let marker = self.pending_wipe_set()?;
        let (cleanup, cleanup_required) = self.deliver_cleanup(marker)?;
        Ok(json!({
            "phase": phase,
            "route": route.as_ref().map(route_json),
            "quit": quit,
            "exitCode": exit_code,
            "backoffSeconds": backoff,
            "cleanupPaths": cleanup,
            "cleanupRequired": cleanup_required,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn exit_decision(
        &self,
        mode: &str,
        profile_id: Option<&str>,
        nonce: &str,
        ready: bool,
        status: i32,
        present: bool,
        raw: Option<&[u8]>,
        read_error: Option<String>,
    ) -> ExitDecision {
        let mut decision = decide_exit(
            mode,
            profile_id,
            nonce,
            ready,
            status,
            raw,
            &self.ctx.profiles,
            &self.request_history,
        );
        if let Some(reason) = read_error {
            decision.rejected = Some(reason);
            decision.clear_request = true;
        } else if status != protocol::SWITCH_EXIT && present {
            decision.rejected = Some(format!("request with child exit status {status}"));
            decision.clear_request = true;
        }
        if let Some(reason) = decision.rejected.take() {
            log_event("switch-rejected", json!({"reason": reason}));
        }
        if let Some(code) = decision.crashed {
            log_event(
                "child-crashed",
                json!({"mode": mode, "profileId": profile_id, "code": code}),
            );
        }
        decision
    }

    fn record_request(
        &mut self,
        nonce: &str,
        request_id: &str,
        duplicate: &str,
    ) -> Result<(), Refusal> {
        match self.request_history.accept(nonce, request_id) {
            rpc::RequestReplay::Fresh => {}
            rpc::RequestReplay::Duplicate => return Err(Refusal(duplicate.to_string())),
            rpc::RequestReplay::Full => {
                return Err(Refusal(
                    "session request history is full; restart the session to accept new requests"
                        .to_string(),
                ))
            }
        }
        self.request_history.mark_last_request_id(request_id);
        Ok(())
    }

    fn perform_action(
        &mut self,
        envelope: protocol::ActionEnvelope,
        nonce: &str,
    ) -> Result<ActionRoute, Refusal> {
        self.record_request(
            nonce,
            &envelope.request.request_id,
            "session request requestId was already consumed",
        )?;
        let live_source = envelope.source().to_string();
        let outcome = {
            let now = now_iso();
            let context = crate::actions::ActionContext {
                bluetooth: self.bluetooth.as_ref(),
                wifi: self.wifi.as_ref(),
                session_root: &self.ctx.session_root,
                runtime_root: &self.ctx.derived.runtime_root,
                profiles_root: &self.ctx.derived.profiles_root,
                backup_root: &self.ctx.derived.backup_root,
                seed_defaults: &self.ctx.derived.seed_defaults,
                settings_policy: &self.ctx.derived.settings_policy,
                runner: self.runner.as_ref(),
                now: &now,
            };
            crate::actions::perform(&envelope, &live_source, &context)
        };
        match outcome {
            Ok(outcome) => {
                log_event(
                    "action-accepted",
                    json!({"action": envelope.action.as_str(), "source": live_source}),
                );
                self.apply_action_cleanup(&outcome.cleanup)?;
                if outcome.rebuild {
                    self.refresh()?;
                }
                match outcome.route {
                    crate::actions::RouteHint::Profile(id) => {
                        Ok(ActionRoute::Route(Route::Profile(id)))
                    }
                    crate::actions::RouteHint::Chooser => {
                        self.write_state("chooser", None, None, None)?;
                        Ok(ActionRoute::Route(Route::Chooser))
                    }
                    crate::actions::RouteHint::Onboarding => {
                        self.last = None;
                        self.write_state("onboarding", None, None, None)?;
                        Ok(ActionRoute::Route(Route::Onboarding))
                    }
                    crate::actions::RouteHint::Quit => Ok(ActionRoute::Quit),
                }
            }
            Err(crate::actions::ActionError::Refused(message)) => {
                log_event(
                    "action-refused",
                    json!({"action": envelope.action.as_str(), "source": live_source, "reason": message}),
                );
                self.notice("action-refused", Some(&live_source), &message)?;
                Ok(ActionRoute::Route(match live_source.as_str() {
                    protocol::CHOOSER_SOURCE => Route::Chooser,
                    protocol::ONBOARDING_SOURCE => Route::Onboarding,
                    _ => Route::Profile(live_source),
                }))
            }
            Err(crate::actions::ActionError::Fatal(err)) => Err(err),
        }
    }

    fn perform_switch(
        &mut self,
        request: SwitchRequest,
        mode: &str,
        source: Option<&str>,
        nonce: &str,
        facts: Option<SwitchFacts>,
    ) -> Result<Route, Refusal> {
        if is_legacy_guest_switch(&request.target_profile_id, source) {
            self.notice(
                "switch-aborted",
                source,
                "Guest sessions use the action protocol; legacy switch requests are refused",
            )?;
            return Ok(match mode {
                CHOOSER_ID => Route::Chooser,
                _ => Route::Profile(source.unwrap_or_default().to_string()),
            });
        }
        let (stragglers_quiet, residue) = match facts {
            Some(facts) => (facts.stragglers_quiet, facts.residue),
            None => {
                let quiet = self.wait_service_quiet();
                let residue = quiet
                    && mode != CHOOSER_ID
                    && source.map(|id| self.residue(id)).unwrap_or(false);
                (quiet, residue)
            }
        };
        let aborted = switch_abort_reason(mode, stragglers_quiet, residue);
        if let Some(reason) = aborted {
            self.notice("switch-aborted", source, reason)?;
            return Ok(match mode {
                CHOOSER_ID => Route::Chooser,
                _ => Route::Profile(source.unwrap_or_default().to_string()),
            });
        }
        self.record_request(
            nonce,
            &request.request_id,
            "switch request requestId was already consumed",
        )?;
        // One shared authority predicate with the action protocol: the retained
        // switch request carries no passcode, so a profile that requires a login
        // passcode can only be entered through the chooser prompt (action
        // protocol). First-login (`must_set_password`) and kiosk-only hashes do
        // not gate entry.
        if request.target_profile_id != domain::GUEST_PROFILE_ID
            && request.target_profile_id != CHOOSER_ID
        {
            let device = crate::device::Device::open(&self.ctx.derived.device_db_path())?;
            let user = device
                .user_by_id(&request.target_profile_id)?
                .ok_or_else(|| Refusal("switch target is not a device profile".to_string()))?;
            if crate::actions::entry_requires_passcode(&user) {
                self.notice(
                    "switch-aborted",
                    source,
                    "this profile requires a login passcode; the chooser must collect it",
                )?;
                return Ok(match mode {
                    CHOOSER_ID => Route::Chooser,
                    _ => Route::Profile(source.unwrap_or_default().to_string()),
                });
            }
        }
        if request.target_profile_id == CHOOSER_ID {
            // The logged-out profile is not restarted. The chooser phase has no active profile,
            // no target and no live nonce, so a crash during the transition cold-boots to the
            // chooser. last-profile.json stays untouched so the chooser highlights the profile
            // that just logged out.
            self.write_state("chooser", None, None, None)?;
            log_event(
                "switch-accepted",
                json!({"source": source.unwrap_or(CHOOSER_ID), "target": CHOOSER_ID}),
            );
            // run_child writes the chooser phase again with the chooser child's own nonce.
            return Ok(Route::Chooser);
        }
        let nonce = protocol::random_hex(16)?;
        self.write_state(
            "switching",
            source,
            Some(&request.target_profile_id),
            Some(&nonce),
        )?;
        log_event(
            "switch-accepted",
            json!({"source": source.unwrap_or(CHOOSER_ID), "target": request.target_profile_id}),
        );
        self.pending_switch = true;
        Ok(Route::Profile(request.target_profile_id))
    }

    fn wait_service_quiet(&mut self) -> bool {
        let (quiet, others) = cgroup::wait_quiet_for(
            self.opts.cgroup_procs_file.as_deref(),
            self.opts.straggler_wait,
            std::process::id() as i32,
        );
        if quiet {
            return true;
        }
        if others.is_empty() && !self.cgroup_fallback_logged {
            log_event(
                "warn",
                json!({"reason": "service cgroup is unreadable; using process descendants"}),
            );
            self.cgroup_fallback_logged = true;
        }
        log_event("stragglers", json!({"pids": others}));
        false
    }

    fn failure_plan(
        &mut self,
        mode: &str,
        profile_id: Option<&str>,
        reason: &str,
    ) -> Result<(Route, Option<usize>), Refusal> {
        self.notice(
            "start-failed",
            if mode == CHOOSER_ID || mode == ONBOARDING_MODE {
                None
            } else {
                profile_id
            },
            reason,
        )?;
        if mode == "profile" && self.user_count > 1 {
            return Ok((Route::Chooser, None));
        }
        let attempt = self.startup_attempt;
        Ok((
            match mode {
                CHOOSER_ID => Route::Chooser,
                ONBOARDING_MODE => Route::Onboarding,
                _ => Route::Profile(profile_id.unwrap_or_default().to_string()),
            },
            Some(attempt),
        ))
    }

    fn backoff_delay(&self, attempt: usize) -> f64 {
        let table = &self.opts.backoff;
        table[attempt.min(table.len() - 1)].max(0.0)
    }

    fn daemon_timeout(&self, now: Instant) -> Duration {
        match self.session_runner.as_ref() {
            Some(server) => server.poll_timeout(self, now, POLL_INTERVAL),
            None => runner::RunnerServer::host_timeout(self, now, POLL_INTERVAL),
        }
    }

    fn daemon_step(&mut self, now: Instant) -> Result<DaemonStep, Refusal> {
        let mut fds = vec![
            libc::pollfd {
                fd: self.wake_r,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.hardware.wake.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let hardware_slot = 1;
        let rpc_slots = self.rpc.as_ref().map(|server| server.append_poll(&mut fds));
        let runner_slots = self
            .session_runner
            .as_ref()
            .map(|server| server.append_poll(&mut fds));
        let timeout_ms = self.daemon_timeout(now).as_millis().max(1) as i32;
        let _ = sys::poll(&mut fds, timeout_ms);
        if let Some(slots) = rpc_slots {
            if let Some(fatal) = self.service_rpc(&fds, &slots) {
                return Err(fatal);
            }
        }
        if let Some(slots) = runner_slots {
            if let Some(mut server) = self.session_runner.take() {
                server.service(&fds, &slots, now, self);
                self.session_runner = Some(server);
            }
        }
        if fds[hardware_slot].revents & libc::POLLIN != 0 {
            match self.rpc.as_mut() {
                Some(server) => service_hardware_wake(&self.hardware, server, now)?,
                None => {
                    let _ = self.hardware.wake.drain();
                }
            }
        }
        if fds[0].revents != 0 {
            let mut buffer = [0u8; 64];
            if let Ok(count) = sys::read_fd(self.wake_r, &mut buffer) {
                if count > 0 && self.pending_signal.is_none() {
                    self.pending_signal = Some(buffer[count - 1] as i32);
                }
            }
            return Ok(DaemonStep::Signal);
        }
        Ok(DaemonStep::Continue)
    }

    fn drive_daemon(&mut self) -> Result<i32, Refusal> {
        loop {
            if self.pending_signal.is_some() {
                break;
            }
            if self.daemon_step(Instant::now())? == DaemonStep::Signal {
                break;
            }
        }
        self.shutdown_daemon()?;
        Ok(0)
    }

    fn shutdown_daemon(&mut self) -> Result<(), Refusal> {
        self.cleanup_runner();
        crate::bluetooth::cleanup_child_hardware(self.bluetooth.as_ref());
        let state = protocol::read_state(&self.ctx.session_root)?;
        if state.is_none_or(|state| !phase_is_recoverable(&state.phase)) {
            self.write_state("stopped", None, None, None)?;
        }
        self.rpc = None;
        self.session_runner = None;
        Ok(())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if self
            .session_runner
            .as_ref()
            .is_some_and(runner::RunnerServer::registered)
        {
            self.cleanup_runner();
        }
        sys::close(self.wake_r);
        sys::close(self.wake_w);
        let _ = &self.lock;
    }
}

fn command_daemon(opts: Options) -> i32 {
    let mut supervisor = match Supervisor::new(opts) {
        Ok(supervisor) => supervisor,
        Err(err) => {
            print_refusal(&err);
            return REFUSAL_EXIT;
        }
    };
    match supervisor.drive_daemon() {
        Ok(code) => code,
        Err(err) => {
            print_refusal(&err);
            REFUSAL_EXIT
        }
    }
}

/// Entry point of the `nitropied` daemon binary.
pub fn run(args: Vec<String>) -> i32 {
    let code = match dispatch(&args) {
        Ok(code) => code,
        Err(err) => print_refusal(&err),
    };
    let _ = std::io::stdout().flush();
    code
}

#[cfg(test)]
pub(crate) mod tests;
