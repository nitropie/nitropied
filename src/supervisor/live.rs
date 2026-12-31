use super::*;

pub(super) struct HardwareWake {
    fd: i32,
}

impl HardwareWake {
    fn new() -> Result<Self, Refusal> {
        let fd = sys::eventfd(0)?;
        Ok(Self { fd })
    }

    pub(super) fn fd(&self) -> i32 {
        self.fd
    }

    /// Signals the loop. Called from the worker thread; never blocks because
    /// the counter saturates instead of the write failing.
    fn notify(&self) -> Result<(), Refusal> {
        let value: u64 = 1;
        let bytes = value.to_ne_bytes();
        match sys::write_fd(self.fd, &bytes) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(err) => Err(Refusal(format!("cannot signal the hardware wakeup: {err}"))),
        }
    }

    pub(super) fn drain(&self) -> Result<u64, Refusal> {
        let mut buffer = [0u8; 8];
        match sys::read_fd(self.fd, &mut buffer) {
            Ok(8) => Ok(u64::from_ne_bytes(buffer)),
            Ok(_) => Ok(0),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(Refusal(format!("cannot drain the hardware wakeup: {err}"))),
        }
    }
}

impl Drop for HardwareWake {
    fn drop(&mut self) {
        if self.fd >= 0 {
            sys::close(self.fd);
        }
    }
}

#[derive(Clone)]
struct HardwareLatest {
    bluetooth: serde_json::Value,
    wifi: serde_json::Value,
    display: serde_json::Value,
}

#[derive(Clone)]
pub(super) struct HardwareSnapshots {
    latest: std::sync::Arc<std::sync::RwLock<HardwareLatest>>,
    dirty: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

fn topic_bit(topic: rpc::Topic) -> u64 {
    match topic {
        rpc::Topic::Bluetooth => 1,
        rpc::Topic::Wifi => 2,
        rpc::Topic::Display => 4,
    }
}

impl HardwareSnapshots {
    fn new() -> Self {
        Self {
            latest: std::sync::Arc::new(std::sync::RwLock::new(HardwareLatest {
                bluetooth: rpc::unavailable_bluetooth_snapshot(),
                wifi: rpc::unavailable_wifi_snapshot(),
                display: rpc::unavailable_display_snapshot(),
            })),
            dirty: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub(super) fn get(&self, topic: rpc::Topic) -> serde_json::Value {
        match self.latest.read() {
            Ok(value) => match topic {
                rpc::Topic::Bluetooth => value.bluetooth.clone(),
                rpc::Topic::Wifi => value.wifi.clone(),
                rpc::Topic::Display => value.display.clone(),
            },
            Err(_) => match topic {
                rpc::Topic::Bluetooth => rpc::unavailable_bluetooth_snapshot(),
                rpc::Topic::Wifi => rpc::unavailable_wifi_snapshot(),
                rpc::Topic::Display => rpc::unavailable_display_snapshot(),
            },
        }
    }

    fn publish(&self, topic: rpc::Topic, snapshot: serde_json::Value) {
        if let Ok(mut value) = self.latest.write() {
            match topic {
                rpc::Topic::Bluetooth => value.bluetooth = snapshot,
                rpc::Topic::Wifi => value.wifi = snapshot,
                rpc::Topic::Display => value.display = snapshot,
            }
            self.dirty
                .fetch_or(topic_bit(topic), std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn take_dirty(&self) -> Vec<rpc::Topic> {
        let bits = self.dirty.swap(0, std::sync::atomic::Ordering::SeqCst);
        rpc::Topic::ALL
            .into_iter()
            .filter(|topic| bits & topic_bit(*topic) != 0)
            .collect()
    }
}

pub(super) struct HardwareState {
    pub(super) wake: HardwareWake,
    pub(super) snapshots: HardwareSnapshots,
}

impl HardwareState {
    pub(super) fn new() -> Result<Self, Refusal> {
        let state = Self {
            wake: HardwareWake::new()?,
            snapshots: HardwareSnapshots::new(),
        };
        state.publish(rpc::Topic::Bluetooth, rpc::unavailable_bluetooth_snapshot())?;
        state.publish(rpc::Topic::Wifi, rpc::unavailable_wifi_snapshot())?;
        state.publish(rpc::Topic::Display, rpc::unavailable_display_snapshot())?;
        Ok(state)
    }

    pub(super) fn publish(
        &self,
        topic: rpc::Topic,
        snapshot: serde_json::Value,
    ) -> Result<(), Refusal> {
        self.snapshots.publish(topic, snapshot);
        self.wake.notify()
    }
}

pub(super) struct HardwareSink {
    pub(super) wake: i32,
    pub(super) snapshots: HardwareSnapshots,
}

impl crate::bluetooth::SnapshotSink for HardwareSink {
    fn publish(&self, snapshot: crate::bluetooth::BluetoothSnapshot) {
        self.snapshots.publish(
            rpc::Topic::Bluetooth,
            serde_json::to_value(&snapshot).unwrap_or(serde_json::Value::Null),
        );
        let counter: u64 = 1;
        let _ = sys::write_fd(self.wake, &counter.to_ne_bytes());
    }
}

pub(super) struct WifiSink {
    pub(super) wake: i32,
    pub(super) snapshots: HardwareSnapshots,
}

impl crate::wifi::SnapshotSink for WifiSink {
    fn publish(&self, snapshot: crate::wifi::WifiSnapshot) {
        self.snapshots.publish(
            rpc::Topic::Wifi,
            serde_json::to_value(&snapshot).unwrap_or(serde_json::Value::Null),
        );
        let counter: u64 = 1;
        let _ = sys::write_fd(self.wake, &counter.to_ne_bytes());
    }
}

/// Drains the wakeup descriptor and pushes the current snapshot to every
/// matching subscriber. One read turns any burst of notifications into one
/// coalesced broadcast, and nothing here touches a socket synchronously beyond
/// a non-blocking write attempt.
pub(super) fn service_hardware_wake(
    state: &HardwareState,
    server: &mut rpc::RpcServer,
    now: Instant,
) -> Result<(), Refusal> {
    let _pending = state.wake.drain()?;
    for topic in state.snapshots.take_dirty() {
        server.broadcast(topic, &state.snapshots.get(topic), now);
    }
    Ok(())
}

/// Expires a pending display change whose deadline passed and returns the
/// display snapshot to publish after any apply, confirm, revert or expiry.
pub(super) fn display_update(
    display: &dyn crate::display::DisplayControl,
) -> Result<Option<serde_json::Value>, Refusal> {
    display.tick();
    let Some(change) = display.take_change() else {
        return Ok(None);
    };
    let snapshot = match display.status() {
        Ok(status) => serde_json::to_value(&status),
        Err(err) => serde_json::to_value(crate::display::DisplayStatus::unavailable(&err.0)),
    }
    .map_err(|err| Refusal(format!("cannot encode the display snapshot: {err}")))?;
    log_event("display-changed", display_event_fields(change, &snapshot));
    Ok(Some(snapshot))
}

fn display_event_fields(
    change: crate::display::DisplayChange,
    snapshot: &serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "change": change.name(),
        "pending": snapshot.get("pending"),
        "stored": snapshot.get("stored"),
        "problem": snapshot.get("problem"),
    })
}

/// The poll timeout, shortened so the loop wakes at a pending display
/// change's deadline.
pub(super) fn display_timeout(
    display: &dyn crate::display::DisplayControl,
    timeout: Duration,
    now: Instant,
) -> Duration {
    match display.next_deadline() {
        Some(deadline) => timeout.min(deadline.saturating_duration_since(now)),
        None => timeout,
    }
}

#[derive(Debug)]
pub(super) struct LiveView {
    users: Vec<crate::device::UserRow>,
    seed_defaults: Vec<domain::SettingValue>,
    admin_policy: Vec<domain::SettingValue>,
    allow_guest: bool,
    allow_self_signup: bool,
}

/// Everything a profile entry exports that the database owns. Compared exactly,
/// so a spawn can decide whether the derived view is still the committed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProfileFacts {
    pub(super) id: String,
    pub(super) display_name: String,
    pub(super) avatar: String,
    pub(super) role: String,
    pub(super) require_for_login: bool,
    pub(super) require_for_kiosk: bool,
    pub(super) must_set_password: bool,
    pub(super) has_passcode: bool,
}

/// What a spawn must do before it may start the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewPlan {
    /// The derived view matches the committed rows; publish nothing.
    Unchanged,
    /// Rebind and republish; `catalog`/`bundle` say which files depend on the
    /// changed facts. Tree preparation and migrations are not needed.
    Narrow { catalog: bool, bundle: bool },
    /// The profile set or the Guest binding changed: run the full refresh,
    /// which also prepares trees and migrates missing databases.
    Full,
}

fn live_view(device_db: &Path) -> Result<LiveView, Refusal> {
    let device = crate::device::Device::open(device_db)?;
    let (seed_defaults, admin_policy) = live_defaults(&device)?;
    Ok(LiveView {
        users: device.users()?,
        seed_defaults,
        admin_policy,
        allow_guest: device.bool_setting("global_privileged", "EnableGuestProfile")?,
        allow_self_signup: device.bool_setting("global_privileged", "AllowSelfSignup")?,
    })
}

fn facts_from_users(users: &[crate::device::UserRow]) -> Vec<ProfileFacts> {
    users
        .iter()
        .map(|user| ProfileFacts {
            id: user.id.clone(),
            display_name: user.display_name.clone(),
            avatar: user.avatar_id.clone(),
            role: user.role.clone(),
            require_for_login: user.require_for_login,
            require_for_kiosk: user.require_for_kiosk,
            must_set_password: user.must_set_password,
            has_passcode: user.passcode_hash.is_some(),
        })
        .collect()
}

fn facts_from_derived(derived: &config::Derived) -> Vec<ProfileFacts> {
    derived
        .profiles
        .iter()
        .filter(|profile| profile.id != domain::GUEST_PROFILE_ID)
        .map(|profile| ProfileFacts {
            id: profile.id.clone(),
            display_name: profile.display_name.clone(),
            avatar: profile.avatar.clone(),
            role: profile.role.clone(),
            require_for_login: profile.require_for_login,
            require_for_kiosk: profile.require_for_kiosk,
            must_set_password: profile.must_set_password,
            has_passcode: profile.has_passcode,
        })
        .collect()
}

fn plan_view(
    current: &[ProfileFacts],
    live: &[ProfileFacts],
    guest_changed: bool,
    self_signup_changed: bool,
    seed_changed: bool,
) -> ViewPlan {
    if guest_changed {
        return ViewPlan::Full;
    }
    let current_ids: Vec<&str> = current.iter().map(|fact| fact.id.as_str()).collect();
    let live_ids: Vec<&str> = live.iter().map(|fact| fact.id.as_str()).collect();
    if current_ids != live_ids {
        return ViewPlan::Full;
    }
    if current != live {
        let metadata_changed = current
            .iter()
            .zip(live.iter())
            .any(|(a, b)| a.display_name != b.display_name || a.avatar != b.avatar);
        return ViewPlan::Narrow {
            catalog: true,
            bundle: metadata_changed || seed_changed,
        };
    }
    if self_signup_changed {
        return ViewPlan::Narrow {
            catalog: true,
            bundle: seed_changed,
        };
    }
    if seed_changed {
        return ViewPlan::Narrow {
            catalog: false,
            bundle: true,
        };
    }
    ViewPlan::Unchanged
}

impl Supervisor {
    /// Rebuilds the bound profile set from the authoritative database, publishes
    /// the catalog and bundle, prepares the trees and migrates missing databases.
    /// Called at startup under the exclusive lock and again after every action
    /// that changes users or the Guest tree.
    pub(super) fn refresh(&mut self) -> Result<usize, Refusal> {
        let owner = (sys::geteuid(), sys::getegid());
        let device = crate::device::Device::open(&self.base.device_db_path())?;
        let users = device.users()?;
        let allow_guest = device.bool_setting("global_privileged", "EnableGuestProfile")?;
        let allow_self_signup = device.bool_setting("global_privileged", "AllowSelfSignup")?;
        self.allow_guest = allow_guest;
        self.allow_self_signup = allow_self_signup;
        // The device database is authoritative for the profile seed too: an
        // admin edit must reach the next created profile and the next Guest
        // bundle without restarting the supervisor.
        let mut derived = self.base.clone();
        (derived.seed_defaults, derived.admin_policy) = live_defaults(&device)?;
        derived.bind_users(&users)?;
        if !users.is_empty() && allow_guest {
            derived.bind_guest()?;
        }
        self.ctx.derived = derived;
        self.ctx.profiles = self
            .ctx
            .derived
            .profiles
            .iter()
            .map(|profile| profile.entry.clone())
            .collect();
        self.ctx.failed_migrations.clear();
        self.user_count = users.len();
        if users.is_empty() {
            // Onboarding has no catalog: a stale catalog from the previous user
            // set would make the chooser look usable.
            for name in [layout::CATALOG_FILE, layout::SETTINGS_BUNDLE_FILE] {
                let path = self.ctx.session_root.join(name);
                match std::fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(Refusal(format!(
                            "cannot clear the stale {}: {err}",
                            path.display()
                        )))
                    }
                }
            }
            if !self.opts.daemon {
                crate::prepare::run_derived(&self.ctx.derived, owner)?;
            }
            return Ok(0);
        }
        // The catalog needs a default profile: the last committed user when it
        // still exists, otherwise the first user in database order. Guest is
        // never the default.
        self.publish_catalog(&users, allow_guest, allow_self_signup)?;
        self.publish_bundle()?;
        if !self.opts.daemon {
            crate::prepare::run_derived(&self.ctx.derived, owner)?;
            let failures = crate::migrate::migrate_profiles(
                &self.ctx.derived,
                &self.ctx.derived.settings_bundle_path(),
                now_epoch(),
            )?;
            for failure in &failures {
                log_event(
                    "migration-failed",
                    json!({"profileId": failure.profile_id, "reason": failure.reason}),
                );
                self.ctx
                    .failed_migrations
                    .insert(failure.profile_id.clone());
            }
        }
        Ok(users.len())
    }

    /// Publishes the runtime catalog with the same default rule as `refresh()`.
    pub(super) fn publish_catalog(
        &self,
        users: &[crate::device::UserRow],
        allow_guest: bool,
        allow_self_signup: bool,
    ) -> Result<(), Refusal> {
        let owner = (sys::geteuid(), sys::getegid());
        let default_id = self
            .last
            .as_ref()
            .filter(|last| users.iter().any(|user| user.id == last.profile_id))
            .map(|last| last.profile_id.clone())
            .unwrap_or_else(|| users[0].id.clone());
        let data = self
            .ctx
            .derived
            .catalog_json(&default_id, allow_guest, allow_self_signup)?;
        crate::prepare::atomic_write(&self.ctx.catalog_path, &data, 0o644, owner)
    }

    fn publish_bundle(&self) -> Result<(), Refusal> {
        let owner = (sys::geteuid(), sys::getegid());
        let bundle = self.ctx.derived.settings_bundle_json()?;
        crate::prepare::atomic_write(
            &self.ctx.derived.settings_bundle_path(),
            &bundle,
            0o644,
            owner,
        )
    }

    /// Re-reads the authoritative database before a child starts and makes the
    /// derived view and the published files match it. A read failure is a
    /// refusal: a stale view can be less restrictive than the database, so it
    /// is never the fallback.
    pub(super) fn sync_view(&mut self) -> Result<(), Refusal> {
        let live = live_view(&self.base.device_db_path())?;
        let seed_changed = live.seed_defaults != self.ctx.derived.seed_defaults
            || live.admin_policy != self.ctx.derived.admin_policy;
        let plan = plan_view(
            &facts_from_derived(&self.ctx.derived),
            &facts_from_users(&live.users),
            live.allow_guest != self.allow_guest,
            live.allow_self_signup != self.allow_self_signup,
            seed_changed,
        );
        match plan {
            ViewPlan::Unchanged => Ok(()),
            ViewPlan::Full => self.refresh().map(|_| ()),
            ViewPlan::Narrow { catalog, bundle } => self.adopt(&live, catalog, bundle),
        }
    }

    /// Rebind and republish without tree preparation or migrations. Only facts
    /// that leave the profile set and the Guest binding unchanged reach here.
    fn adopt(&mut self, live: &LiveView, catalog: bool, bundle: bool) -> Result<(), Refusal> {
        let mut derived = self.base.clone();
        derived.seed_defaults = live.seed_defaults.clone();
        derived.admin_policy = live.admin_policy.clone();
        derived.bind_users(&live.users)?;
        if !live.users.is_empty() && live.allow_guest {
            derived.bind_guest()?;
        }
        self.ctx.derived = derived;
        self.ctx.profiles = self
            .ctx
            .derived
            .profiles
            .iter()
            .map(|profile| profile.entry.clone())
            .collect();
        self.user_count = live.users.len();
        self.allow_guest = live.allow_guest;
        self.allow_self_signup = live.allow_self_signup;
        if catalog {
            self.publish_catalog(&live.users, live.allow_guest, live.allow_self_signup)?;
        }
        if bundle {
            self.publish_bundle()?;
        }
        Ok(())
    }

    pub(super) fn profile(&self, id: &str) -> Option<&ProfileEntry> {
        self.ctx.profiles.iter().find(|entry| entry.id == id)
    }
}

/// Reads the Guest exit gate from the live device database. The hash is only
/// returned while it is required, and a required gate without a hash is a
/// refusal rather than an open Guest session.
fn live_defaults(
    device: &crate::device::Device,
) -> Result<(Vec<domain::SettingValue>, Vec<domain::SettingValue>), Refusal> {
    let mut defaults = Vec::new();
    let mut policy = Vec::new();
    for row in device.settings(crate::domain::SCOPE_DEFAULTS)? {
        let value = domain::SettingValue {
            name: row.key,
            kind: row.value_type,
            value: row.value_text,
        };
        if row.enforced {
            policy.push(value.clone());
        }
        defaults.push(value);
    }
    Ok((defaults, policy))
}

pub(super) fn live_authority_for(route: &Route, pid: i32, nonce: &str) -> rpc::LiveAuthority {
    rpc::LiveAuthority {
        pid: Some(pid),
        source: Some(route_source(route)),
        nonce: Some(nonce.to_string()),
    }
}

impl Supervisor {
    /// Drives the socket listener and every pending connection inside the same
    /// poll iteration that watches the child. A fatal infrastructure error is
    /// returned after the reply has been written, so the daemon can exit 78.
    pub(super) fn service_rpc(
        &mut self,
        fds: &[libc::pollfd],
        slots: &rpc::Slots,
    ) -> Option<Refusal> {
        let mut server = self.rpc.take()?;
        let live = self.session.live.clone();
        let mut fatal: Option<Refusal> = None;
        {
            let mut handler = |cred: &rpc::PeerCred, request: &rpc::RpcRequest| match self
                .handle_rpc(cred, request, &live)
            {
                Ok(handled) => handled,
                Err(err) => {
                    let message = err.0.clone();
                    fatal = Some(err);
                    rpc::Handled::Reply(rpc::RpcResponse::fatal(&request.request_id, message))
                }
            };
            server.service(fds, slots, Instant::now(), &mut handler);
        }
        self.rpc = Some(server);
        fatal
    }

    fn handle_rpc(
        &mut self,
        cred: &rpc::PeerCred,
        request: &rpc::RpcRequest,
        live: &rpc::LiveAuthority,
    ) -> Result<rpc::Handled, Refusal> {
        let device_db = self.ctx.derived.device_db_path();
        if request
            .op()
            .map(|op| op == rpc::Op::Subscribe)
            .unwrap_or(false)
        {
            return match rpc::authorize_subscribe(cred, &self.trust, live, request, &device_db) {
                Ok(topics) => {
                    let snapshots: serde_json::Map<String, serde_json::Value> = topics
                        .iter()
                        .map(|topic| {
                            (
                                topic.name().to_string(),
                                self.hardware.snapshots.get(*topic),
                            )
                        })
                        .collect();
                    let subscribed: Vec<&str> = topics.iter().map(|topic| topic.name()).collect();
                    log_event(
                        "rpc-subscribed",
                        json!({
                            "topics": subscribed,
                            "source": request.source_profile_id,
                            "pid": cred.pid,
                            "uid": cred.uid,
                        }),
                    );
                    Ok(rpc::Handled::Subscribed {
                        response: rpc::RpcResponse::ok(
                            &request.request_id,
                            serde_json::json!({
                                "subscribed": subscribed,
                                "snapshots": snapshots,
                            }),
                        ),
                        topics,
                    })
                }
                Err(err) => {
                    log_event(
                        "rpc-refused",
                        json!({
                            "action": request.action,
                            "reason": err.0,
                            "pid": cred.pid,
                            "uid": cred.uid,
                        }),
                    );
                    Ok(rpc::Handled::Reply(rpc::RpcResponse::refused(
                        &request.request_id,
                        err.0,
                    )))
                }
            };
        }
        let now = now_iso();
        let context = rpc::LiveContext {
            device_db: &device_db,
            session_root: &self.ctx.session_root,
            runtime_root: &self.ctx.derived.runtime_root,
            profiles_root: &self.ctx.derived.profiles_root,
            backup_root: &self.ctx.derived.backup_root,
            seed_defaults: &self.ctx.derived.seed_defaults,
            settings_policy: &self.ctx.derived.settings_policy,
            runner: self.runner.as_ref(),
            now: &now,
            bluetooth: self.bluetooth.as_ref(),
            wifi: self.wifi.as_ref(),
            display: self.display.as_ref(),
        };
        match rpc::dispatch(
            cred,
            request,
            &self.trust,
            live,
            self.replay.as_rpc_mut(),
            &context,
        )? {
            rpc::Dispatched::Reply { response, refresh } => {
                if refresh {
                    log_event(
                        "rpc-accepted",
                        json!({"action": request.action, "operator": true}),
                    );
                    self.sync_view()?;
                } else if response.status == rpc::Status::Refused {
                    log_event(
                        "rpc-refused",
                        json!({
                            "action": request.action,
                            "reason": response.error,
                            "pid": cred.pid,
                            "uid": cred.uid,
                        }),
                    );
                }
                Ok(rpc::Handled::Reply(response))
            }
            rpc::Dispatched::Applied {
                response,
                action,
                outcome,
            } => {
                log_event(
                    "rpc-accepted",
                    json!({
                        "action": action.as_str(),
                        "source": request.source_profile_id,
                        "rebuild": outcome.rebuild,
                    }),
                );
                self.cleanup.queue(&outcome.cleanup)?;
                // The child keeps running: rebuild the derived view in place
                // instead of routing a restart.
                self.sync_view()?;
                Ok(rpc::Handled::Reply(response))
            }
        }
    }
}

#[cfg(test)]
mod tests;
