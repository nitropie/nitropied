use super::child::{child_ready_event, SessionPlan};
use super::*;

#[derive(Clone)]
pub(super) struct IssuedPlan {
    pub(super) route: Route,
    pub(super) nonce: String,
    pub(super) source: String,
    pub(super) issued_at: String,
}

pub(super) struct DeliveredCleanup {
    queued: Vec<PathBuf>,
    pending_ids: Vec<i64>,
    marker: bool,
}

fn cleanup_runner_channel(
    live: &mut rpc::LiveAuthority,
    mut close_subscribers: impl FnMut(i32),
    bluetooth: &dyn crate::bluetooth::BluetoothControl,
) {
    if let Some(pid) = live.pid.take() {
        close_subscribers(pid);
        crate::bluetooth::cleanup_child_hardware(bluetooth);
    }
    *live = rpc::LiveAuthority::default();
}

impl Supervisor {
    pub(super) fn deliver_cleanup(
        &mut self,
        marker: bool,
    ) -> Result<(Vec<PathBuf>, bool), Refusal> {
        let mut paths = if marker {
            crate::wipe::runner_paths(
                &self.ctx.derived.runtime_root,
                &self.ctx.derived.profiles_root,
                &self.ctx.derived.backup_root,
            )?
        } else {
            Vec::new()
        };
        let device = crate::device::Device::open(&self.ctx.derived.device_db_path())?;
        let pending = device.pending_profile_cleanups()?;
        let pending_ids: Vec<i64> = pending.iter().map(|cleanup| cleanup.id).collect();
        for cleanup in &pending {
            if !crate::domain::is_uuid4(&cleanup.profile_id) {
                continue;
            }
            let path = self.ctx.derived.profiles_root.join(&cleanup.profile_id);
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        for path in &self.deferred_cleanup {
            if !paths.contains(path) {
                paths.push(path.clone());
            }
        }
        let cleanup_required = marker || !pending_ids.is_empty() || !paths.is_empty();
        self.delivered = if cleanup_required {
            Some(DeliveredCleanup {
                queued: self.deferred_cleanup.clone(),
                pending_ids,
                marker,
            })
        } else {
            None
        };
        Ok((paths, cleanup_required))
    }

    pub(super) fn pending_wipe_set(&self) -> Result<bool, Refusal> {
        let device = crate::device::Device::open(&self.ctx.derived.device_db_path())?;
        Ok(device.pending_wipe()?.is_some())
    }

    pub(super) fn cleanup_runner(&mut self) {
        self.plan = None;
        self.delivered = None;
        self.backstop = None;
        self.ready_nonce = None;
        self.request_history.end_session();
        let Supervisor {
            live,
            rpc,
            bluetooth,
            ..
        } = self;
        cleanup_runner_channel(
            live,
            |pid| {
                if let Some(server) = rpc.as_mut() {
                    server.close_subscribers_for_pid(pid);
                }
            },
            bluetooth.as_ref(),
        );
    }
}

impl Supervisor {
    pub(super) fn residue(&self, profile_id: &str) -> bool {
        match self.profile(profile_id) {
            Some(entry) => profile_residue(entry),
            None => false,
        }
    }
}

impl runner::RunnerHost for Supervisor {
    fn session_next(&mut self) -> Result<serde_json::Value, Refusal> {
        if self.live.pid.is_some() {
            return Err(Refusal("a child is still running".to_string()));
        }
        if self.pending_wipe_set()? {
            self.plan = None;
            let (cleanup, cleanup_required) = self.deliver_cleanup(true)?;
            return Ok(session_result_json(None, None, cleanup, cleanup_required));
        }
        self.plan = None;
        let route = match self.next_route.clone() {
            Some(route) => route,
            None => match self.decide_initial() {
                Ok(route) => route,
                Err(err) => {
                    log_event("session-next-refused", json!({"reason": err.0}));
                    return Err(Refusal("the session plan is unavailable".to_string()));
                }
            },
        };
        let plan = match self.issue_plan(&route) {
            Ok(plan) => plan,
            Err(err) => {
                log_event("session-next-refused", json!({"reason": err.0}));
                self.next_route = None;
                self.pending_switch = false;
                return Err(Refusal("the session plan is unavailable".to_string()));
            }
        };
        let notice = match read_session_notice(&self.ctx.session_root) {
            Ok(notice) => notice,
            Err(err) => {
                log_event("session-next-refused", json!({"reason": err.0}));
                return Err(Refusal("the session plan is unavailable".to_string()));
            }
        };
        let issued = IssuedPlan {
            route: route.clone(),
            nonce: plan.nonce.clone(),
            source: route_source(&route),
            issued_at: now_iso(),
        };
        log_event(
            "session-plan-issued",
            json!({
                "route": route_json(&issued.route),
                "source": &issued.source,
                "issuedAt": &issued.issued_at,
            }),
        );
        self.plan = Some(issued);
        self.ready_nonce = None;
        self.request_history.begin_session(&plan.nonce);
        let (cleanup, cleanup_required) = self.deliver_cleanup(false)?;
        Ok(session_result_json(
            Some((&route, &plan)),
            notice,
            cleanup,
            cleanup_required,
        ))
    }

    fn session_child_started(
        &mut self,
        pid: i32,
        nonce: &str,
        source: &str,
        facts: &dyn ProcFacts,
    ) -> Result<serde_json::Value, Refusal> {
        let Some(plan) = self.plan.clone() else {
            return Err(Refusal("no session plan is outstanding".to_string()));
        };
        if pid <= 0 {
            return Err(Refusal("the runner child is invalid".to_string()));
        }
        if nonce != plan.nonce || source != plan.source {
            return Err(Refusal(
                "the runner child does not match the plan".to_string(),
            ));
        }
        let Some(session_cgroup) = self.trust.session_cgroup.as_deref() else {
            return Err(Refusal("the session cgroup is unavailable".to_string()));
        };
        let cgroup_text = facts.cgroup_text(pid)?;
        if rpc::cgroup_text_is_inside(&cgroup_text, session_cgroup) != Some(true) {
            return Err(Refusal(
                "the runner child is outside the session cgroup".to_string(),
            ));
        }
        let (_, profile_id) = route_parts(&plan.route);
        let phase = match plan.route {
            Route::Chooser => "chooser",
            Route::Onboarding => "onboarding",
            Route::Profile(_) => "starting",
        };
        self.live = live_authority_for(&plan.route, pid, nonce);
        if self.pending_switch {
            self.pending_switch = false;
        } else if let Err(err) = self.write_state(phase, profile_id.as_deref(), None, Some(nonce)) {
            self.live = rpc::LiveAuthority::default();
            log_event("session-child-started-refused", json!({"reason": err.0}));
            return Err(Refusal("the session child could not start".to_string()));
        }
        self.plan = None;
        self.ready_nonce = None;
        self.next_route = None;
        self.backstop = Some(Instant::now() + READY_BACKSTOP);
        Ok(json!({"live": true, "pid": pid, "source": source, "nonce": nonce}))
    }

    fn session_child_ready(&mut self, pid: i32, nonce: &str) -> Result<serde_json::Value, Refusal> {
        if self.live.pid != Some(pid) || self.live.nonce.as_deref() != Some(nonce) {
            return Err(Refusal(
                "the runner child does not match the live session".to_string(),
            ));
        }
        let source = self.live.source.clone().ok_or_else(|| {
            Refusal("the runner child does not match the live session".to_string())
        })?;
        let profile = if source == protocol::CHOOSER_SOURCE || source == protocol::ONBOARDING_SOURCE
        {
            None
        } else {
            Some(source.clone())
        };
        let phase = if profile.is_some() {
            "running"
        } else if source == protocol::CHOOSER_SOURCE {
            "chooser"
        } else {
            "onboarding"
        };
        if self.ready_nonce.as_deref() == Some(nonce) {
            return Ok(json!({"phase": phase, "lastProfile": profile}));
        }
        let mode = if source == protocol::CHOOSER_SOURCE {
            "chooser"
        } else if source == protocol::ONBOARDING_SOURCE {
            "onboarding"
        } else {
            "profile"
        };
        self.backstop = None;
        self.startup_attempt = 0;
        match std::fs::remove_file(self.ctx.session_root.join(layout::NOTICE_FILE)) {
            Ok(()) => log_event("notice-cleared", json!({"when": "ready"})),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                log_event(
                    "session-child-ready-refused",
                    json!({"reason": err.to_string()}),
                );
                return Err(Refusal(
                    "the session notice could not be cleared".to_string(),
                ));
            }
        }
        if let Some(id) = profile.as_deref() {
            self.commit_last(id)?;
            self.write_state("running", Some(id), None, Some(nonce))?;
        }
        self.ready_nonce = Some(nonce.to_string());
        log_event(
            "child-ready",
            child_ready_event(mode, profile.as_deref(), pid),
        );
        Ok(json!({"phase": phase, "lastProfile": profile}))
    }

    fn session_child_exited(
        &mut self,
        exit: runner::ChildExit,
    ) -> Result<serde_json::Value, Refusal> {
        if exit.pid <= 0 || self.live.pid != Some(exit.pid) {
            return Err(Refusal(
                "the runner child does not match the live session".to_string(),
            ));
        }
        if !(0..=255).contains(&exit.exit_code) || !(0..=64).contains(&exit.signal) {
            return Err(Refusal("the runner exit report is invalid".to_string()));
        }
        match self.apply_child_exit(exit) {
            Ok(value) => Ok(value),
            Err(err) => {
                log_event("session-child-exited-refused", json!({"reason": err.0}));
                Err(Refusal(
                    "the session exit could not be processed".to_string(),
                ))
            }
        }
    }

    fn session_cleanup_done(&mut self) -> Result<serde_json::Value, Refusal> {
        let Some(delivered) = self.delivered.take() else {
            return Ok(json!({"cleared": true}));
        };
        if !delivered.pending_ids.is_empty() || delivered.marker {
            let device = crate::device::Device::open(&self.ctx.derived.device_db_path())?;
            if !delivered.pending_ids.is_empty() {
                device.acknowledge_profile_cleanups(&delivered.pending_ids)?;
            }
            if delivered.marker && device.pending_wipe()?.is_some() {
                device.clear_pending_wipe()?;
                log_event("pending-wipe-cleared", json!({"when": "runner"}));
            }
        }
        self.deferred_cleanup
            .retain(|path| !delivered.queued.contains(path));
        Ok(json!({"cleared": true}))
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.backstop
    }

    fn deadline_expired(&mut self, _now: Instant) {
        if self.backstop.is_none() {
            return;
        }
        let Some(pid) = self.live.pid else {
            self.backstop = None;
            return;
        };
        let source = self.live.source.clone().unwrap_or_default();
        let (mode, profile_id) = match source.as_str() {
            protocol::CHOOSER_SOURCE => (CHOOSER_ID, None),
            protocol::ONBOARDING_SOURCE => (ONBOARDING_MODE, None),
            id => ("profile", Some(id.to_string())),
        };
        log_event(
            "ready-backstop-expired",
            json!({"pid": pid, "source": source}),
        );
        self.cleanup_runner();
        match self.failure_plan(
            mode,
            profile_id.as_deref(),
            "the child did not report readiness before the backstop",
        ) {
            Ok((route, attempt)) => {
                if let Some(attempt) = attempt {
                    self.startup_attempt = attempt + 1;
                }
                self.next_route = Some(route);
            }
            Err(err) => {
                log_event("ready-backstop-refused", json!({"reason": err.0}));
                self.next_route = None;
            }
        }
    }

    fn runner_disconnected(&mut self) {
        self.cleanup_runner();
    }
}

fn profile_entry_json(entry: &ProfileEntry) -> serde_json::Value {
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

fn session_result_json(
    route: Option<(&Route, &SessionPlan)>,
    notice: Option<String>,
    cleanup: Vec<PathBuf>,
    cleanup_required: bool,
) -> serde_json::Value {
    let Some((route, plan)) = route else {
        return json!({
            "route": null,
            "profileEntry": null,
            "sessionNonce": null,
            "role": null,
            "mustSetPassword": null,
            "kioskGate": null,
            "guestGate": null,
            "notice": notice,
            "cleanupPaths": cleanup,
            "cleanupRequired": cleanup_required,
        });
    };
    let profile = plan.profile.as_ref();
    json!({
        "route": route_json(route),
        "profileEntry": profile.map(|profile| profile_entry_json(&profile.entry)),
        "sessionNonce": plan.nonce,
        "role": profile.map(|profile| profile.role.clone()),
        "mustSetPassword": profile.map(|profile| profile.must_set_password),
        "kioskGate": plan.kiosk_gate.as_ref().map(|gate| json!({
            "requireForKiosk": gate.required,
            "passcodeHash": gate.hash,
        })),
        "guestGate": plan.guest_passcode.as_ref().map(|gate| json!({
            "requirePasscode": gate.required,
            "passcodeHash": gate.hash,
        })),
        "notice": notice,
        "cleanupPaths": cleanup,
        "cleanupRequired": cleanup_required,
    })
}

pub(super) fn profile_residue(entry: &ProfileEntry) -> bool {
    let base = Path::new(&entry.metadata)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let appdata = Path::new(&entry.appdata);
    let checks: [(PathBuf, bool); 4] = [
        (base, false),
        (appdata.join("profile-state"), true),
        (appdata.join("collections"), true),
        (appdata.join("settings"), true),
    ];
    for (directory, recursive) in checks {
        if let Some(hit) = find_residue(&directory, recursive) {
            log_event("residue", json!({"path": hit.to_string_lossy()}));
            return true;
        }
    }
    false
}

fn find_residue(directory: &Path, recursive: bool) -> Option<PathBuf> {
    if !paths::path_is_dir(directory) {
        return None;
    }
    if recursive {
        let mut stack = vec![directory.to_path_buf()];
        while let Some(current) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&current) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    stack.push(path);
                } else if name.ends_with(".tmp") || name.ends_with(".bak.tmp") {
                    return Some(path);
                }
            }
        }
        return None;
    }
    let entries = std::fs::read_dir(directory).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".tmp") || name.ends_with(".bak.tmp") {
            return Some(entry.path());
        }
    }
    None
}

#[cfg(test)]
mod tests;
