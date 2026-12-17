use super::*;
use crate::device::NewUser;
use crate::domain::SettingValue;
use crate::protocol::{ACTION_SCHEMA, ONBOARDING_SOURCE, VERSION};
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::Mutex;

const NOW: &str = "2026-12-02T00:00:00Z";
const REQUEST_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NONCE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ADMIN_ID: &str = "11111111-1111-4111-8111-111111111111";
const USER_ID: &str = "22222222-2222-4222-8222-222222222222";
const PASSCODE: &str = "123456";

struct Fixture {
    session: PathBuf,
    runtime: PathBuf,
    profiles: PathBuf,
    backups: PathBuf,
    library: PathBuf,
    seeds: Vec<SettingValue>,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("nitropie-actions-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let session = root.join("session");
        let profiles = root.join("profiles");
        let backups = root.join("backups");
        let library = root.join("library");
        for directory in [&session, &profiles, &backups, &library] {
            std::fs::create_dir_all(directory).expect("root");
        }
        std::fs::create_dir_all(library.join("roms")).expect("library roms");
        Self {
            runtime: session.clone(),
            session,
            profiles,
            backups,
            library,
            seeds: vec![SettingValue {
                name: "Theme".to_string(),
                kind: "string".to_string(),
                value: "linear".to_string(),
            }],
        }
    }

    fn database(&self) -> PathBuf {
        Device::path_for(&self.session)
    }

    fn with_users(&self, users: &[NewUser]) {
        Device::create(&self.database(), &self.seeds, users, NOW).expect("device database");
    }

    fn profile_dir(&self, id: &str) -> PathBuf {
        let dir = self.profiles.join(id);
        std::fs::create_dir_all(dir.join("home/saves")).expect("profile dir");
        std::fs::write(dir.join("home/saves/game.srm"), b"save").expect("save");
        dir
    }

    fn guest_dir(&self) -> PathBuf {
        let dir = self
            .runtime
            .join("guest")
            .join(domain::GUEST_PROFILE_ID)
            .join("home/saves");
        std::fs::create_dir_all(&dir).expect("guest dir");
        std::fs::write(dir.join("guest.srm"), b"guest").expect("guest save");
        dir
    }

    fn context<'a>(&'a self, runner: &'a dyn CommandRunner) -> ActionContext<'a> {
        self.context_with_bluetooth(runner, &crate::bluetooth::NoBluetooth)
    }

    fn context_with_bluetooth<'a>(
        &'a self,
        runner: &'a dyn CommandRunner,
        bluetooth: &'a dyn crate::bluetooth::BluetoothControl,
    ) -> ActionContext<'a> {
        self.context_with_hardware(runner, bluetooth, &crate::wifi::NoWifi)
    }

    fn context_with_hardware<'a>(
        &'a self,
        runner: &'a dyn CommandRunner,
        bluetooth: &'a dyn crate::bluetooth::BluetoothControl,
        wifi: &'a dyn crate::wifi::WifiControl,
    ) -> ActionContext<'a> {
        ActionContext {
            bluetooth,
            wifi,
            session_root: &self.session,
            runtime_root: &self.runtime,
            profiles_root: &self.profiles,
            backup_root: &self.backups,
            seed_defaults: &self.seeds,
            settings_policy: &[],
            runner,
            now: NOW,
        }
    }

    fn apply_cleanup(&self, outcome: &ActionOutcome) {
        crate::paths::remove_confined(
            &outcome.cleanup,
            &[&self.profiles, &self.runtime, &self.backups],
        )
        .expect("cleanup paths");
    }
}

fn set_setting(fixture: &Fixture, key: &str, value: &str) {
    let connection = rusqlite::Connection::open(fixture.database()).expect("open");
    connection
        .execute(
            "UPDATE global_settings SET value_text = ?1 WHERE scope = 'global_privileged' AND key = ?2",
            params![value, key],
        )
        .expect("update setting");
}

/// Counts the BlueZ wipe the factory reset performs.
struct RecordingBluetooth {
    cleared: Mutex<Vec<std::time::Instant>>,
    result: Result<(), String>,
}

impl RecordingBluetooth {
    fn ok() -> Self {
        Self {
            cleared: Mutex::new(Vec::new()),
            result: Ok(()),
        }
    }

    fn failing(message: &str) -> Self {
        Self {
            cleared: Mutex::new(Vec::new()),
            result: Err(message.to_string()),
        }
    }

    fn clear_count(&self) -> usize {
        self.cleared.lock().expect("cleared").len()
    }
}

impl crate::bluetooth::BluetoothControl for RecordingBluetooth {
    fn snapshot(&self) -> crate::bluetooth::BluetoothSnapshot {
        crate::bluetooth::BluetoothSnapshot::default()
    }

    fn try_command(&self, _command: crate::bluetooth::BluetoothCommand) -> Result<(), String> {
        Ok(())
    }

    fn clear_all_devices(&self, deadline: std::time::Instant) -> Result<(), String> {
        self.cleared.lock().expect("cleared").push(deadline);
        self.result.clone()
    }
}

struct RecordingWifi {
    cleared: Mutex<Vec<std::time::Instant>>,
    result: Result<(), String>,
}

impl RecordingWifi {
    fn ok() -> Self {
        Self {
            cleared: Mutex::new(Vec::new()),
            result: Ok(()),
        }
    }

    fn failing(message: &str) -> Self {
        Self {
            cleared: Mutex::new(Vec::new()),
            result: Err(message.to_string()),
        }
    }

    fn clear_count(&self) -> usize {
        self.cleared.lock().expect("cleared").len()
    }
}

impl crate::wifi::WifiControl for RecordingWifi {
    fn snapshot(&self) -> crate::wifi::WifiSnapshot {
        crate::wifi::WifiSnapshot::default()
    }

    fn try_command(&self, _command: crate::wifi::WifiCommand) -> Result<(), String> {
        Ok(())
    }

    fn clear_all_networks(&self, deadline: std::time::Instant) -> Result<(), String> {
        self.cleared.lock().expect("cleared").push(deadline);
        self.result.clone()
    }
}

struct Recorder {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    replies: Mutex<VecDeque<Result<String, String>>>,
}

impl Recorder {
    fn new(replies: Vec<Result<String, String>>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            replies: Mutex::new(replies.into()),
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().expect("calls").clone()
    }
}

impl CommandRunner for Recorder {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.calls.lock().expect("calls").push((
            program.to_string(),
            args.iter().map(|a| a.to_string()).collect(),
        ));
        self.replies
            .lock()
            .expect("replies")
            .pop_front()
            .unwrap_or_else(|| Ok(String::new()))
    }
}

fn request(action: &str, source: &str) -> Value {
    json!({
        "schema": ACTION_SCHEMA,
        "version": VERSION,
        "requestId": REQUEST_ID,
        "sessionNonce": NONCE,
        "action": action,
        "sourceProfileId": source,
    })
}

fn envelope(mut value: Value) -> ActionEnvelope {
    value["schema"] = json!(ACTION_SCHEMA);
    let raw = serde_json::to_vec(&value).expect("json");
    let parsed = crate::protocol::strict_json(&raw, "test").expect("strict");
    let typed: crate::protocol::ActionRequest =
        crate::protocol::typed(parsed, "test").expect("typed");
    crate::protocol::validate_action(typed).expect("valid action")
}

fn admin() -> NewUser {
    let mut user = NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW);
    user.passcode_hash = Some(crate::passcode::hash(PASSCODE).expect("hash"));
    user.must_set_password = false;
    user
}

fn user() -> NewUser {
    NewUser::imported_user(USER_ID, "Beta", "cat", NOW)
}

fn protected_user() -> NewUser {
    let mut user = NewUser::imported_user(USER_ID, "Beta", "cat", NOW);
    user.passcode_hash = Some(crate::passcode::hash(PASSCODE).expect("hash"));
    user.require_for_login = true;
    user.require_for_kiosk = true;
    user
}

#[test]
fn select_profile_verifies_the_passcode_of_a_protected_profile() {
    let fixture = Fixture::new("select");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!(USER_ID);
    let outcome = perform(&envelope(value), "chooser", &context).expect("open profile");
    assert_eq!(outcome.route, RouteHint::Profile(USER_ID.to_string()));
    assert!(!outcome.rebuild);

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    let outcome = perform(&envelope(value), "chooser", &context).expect("admin");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!("000000");
    match perform(&envelope(value), "chooser", &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("wrong passcode")),
        other => panic!("wrong passcode must be refused: {other:?}"),
    }

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!(ADMIN_ID);
    match perform(&envelope(value), "chooser", &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("wrong passcode")),
        other => panic!("missing passcode must be refused: {other:?}"),
    }

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!("33333333-3333-4333-8333-333333333333");
    match perform(&envelope(value), "chooser", &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("no such profile")),
        other => panic!("unknown profile must be refused: {other:?}"),
    }
}

#[test]
fn the_entry_predicate_covers_every_login_shape() {
    let row = |require_for_login: bool,
               require_for_kiosk: bool,
               must_set_password: bool,
               hash: Option<&str>| UserRow {
        id: USER_ID.to_string(),
        display_name: "Beta".to_string(),
        avatar_id: "cat".to_string(),
        role: "user".to_string(),
        passcode_hash: hash.map(|value| value.to_string()),
        require_for_login,
        require_for_kiosk,
        must_set_password,
        created_at: NOW.to_string(),
        last_used_seq: 0,
        last_used_at: None,
    };
    assert!(!entry_requires_passcode(&row(false, false, false, None)));
    assert!(
        !entry_requires_passcode(&row(false, true, false, Some("kiosk-hash"))),
        "a kiosk-only hash does not gate entry"
    );
    assert!(entry_requires_passcode(&row(
        true,
        false,
        false,
        Some("hash")
    )));
    assert!(
        !entry_requires_passcode(&row(true, false, true, None)),
        "first-login profiles enter and the modal sets the passcode"
    );
}

#[test]
fn must_set_and_kiosk_only_profiles_enter_without_a_passcode() {
    let fixture = Fixture::new("entry-shapes");
    let must_set = NewUser::imported_admin(ADMIN_ID, "First", "dog", NOW);
    let mut kiosk_only = NewUser::imported_user(USER_ID, "Kiosk", "cat", NOW);
    kiosk_only.passcode_hash = Some(crate::passcode::hash("654321").expect("hash"));
    kiosk_only.require_for_kiosk = true;
    fixture.with_users(&[must_set, kiosk_only]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!(ADMIN_ID);
    let outcome = perform(&envelope(value), "chooser", &context).expect("first login");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));

    let mut value = request("select-profile", "chooser");
    value["targetUserId"] = json!(USER_ID);
    let outcome = perform(&envelope(value), "chooser", &context).expect("kiosk-only hash");
    assert_eq!(outcome.route, RouteHint::Profile(USER_ID.to_string()));
}

#[test]
fn select_guest_wipes_the_ephemeral_tree_only_when_allowed() {
    let fixture = Fixture::new("guest");
    fixture.with_users(&[admin()]);
    let guest = fixture.guest_dir();
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let outcome = perform(
        &envelope(request("select-guest", "chooser")),
        "chooser",
        &context,
    )
    .expect("guest");
    assert_eq!(
        outcome.route,
        RouteHint::Profile(domain::GUEST_PROFILE_ID.to_string())
    );
    assert!(outcome.rebuild);
    assert_eq!(outcome.cleanup, vec![fixture.session.join("guest")]);
    fixture.apply_cleanup(&outcome);
    assert!(!fixture.session.join("guest").exists());
    assert!(!guest.exists());

    fixture.guest_dir();
    set_setting(&fixture, "EnableGuestProfile", "false");
    match perform(
        &envelope(request("select-guest", "chooser")),
        "chooser",
        &context,
    ) {
        Err(ActionError::Refused(message)) => assert!(message.contains("disabled")),
        other => panic!("disabled Guest must be refused: {other:?}"),
    }
    assert!(
        fixture.session.join("guest").exists(),
        "disabled Guest keeps its tree"
    );
}

#[test]
fn create_admin_is_only_possible_on_an_empty_device() {
    let fixture = Fixture::new("create-admin");
    fixture.with_users(&[]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let mut value = request("create-admin", ONBOARDING_SOURCE);
    value["displayName"] = json!("Ada");
    value["avatar"] = json!("dog");
    value["passcode"] = json!(PASSCODE);
    let outcome = perform(&envelope(value), ONBOARDING_SOURCE, &context).expect("admin");
    let RouteHint::Profile(id) = outcome.route else {
        panic!("create-admin must route to the new profile");
    };
    let device = Device::open(&fixture.database()).expect("open");
    let created = device.user_by_id(&id).expect("read").expect("admin");
    assert!(created.is_admin());
    assert!(created.require_for_login);
    assert!(!created.must_set_password);
    assert!(crate::passcode::verify(
        created.passcode_hash.as_deref().expect("hash"),
        PASSCODE
    ));

    let mut value = request("create-admin", ONBOARDING_SOURCE);
    value["displayName"] = json!("Second");
    value["avatar"] = json!("cat");
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ONBOARDING_SOURCE, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("already has a profile")),
        other => panic!("second admin must be refused: {other:?}"),
    }
}

#[test]
fn create_user_honours_self_signup_and_the_optional_passcode() {
    let fixture = Fixture::new("create-user");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let mut value = request("create-user", "chooser");
    value["displayName"] = json!("Beta");
    value["avatar"] = json!("cat");
    let outcome = perform(&envelope(value), "chooser", &context).expect("plain user");
    let RouteHint::Profile(id) = outcome.route else {
        panic!("create-user must route to the new profile");
    };
    let device = Device::open(&fixture.database()).expect("open");
    let created = device.user_by_id(&id).expect("read").expect("user");
    assert!(!created.is_admin());
    assert!(
        !created.require_for_login,
        "no passcode means no login gate"
    );
    assert!(created.passcode_hash.is_none());

    let mut value = request("create-user", "chooser");
    value["displayName"] = json!("Gamma");
    value["avatar"] = json!("dog");
    value["passcode"] = json!(PASSCODE);
    let outcome = perform(&envelope(value), "chooser", &context).expect("protected user");
    let RouteHint::Profile(id) = outcome.route else {
        panic!("create-user must route to the new profile");
    };
    let created = device.user_by_id(&id).expect("read").expect("user");
    // The optional passcode is stored, but self-signup never enables a gate.
    assert!(
        !created.require_for_login,
        "a self-signup passcode must not require a login"
    );
    assert!(
        !created.require_for_kiosk,
        "a self-signup passcode must not require kiosk mode"
    );
    assert!(!created.must_set_password);
    assert!(created.passcode_hash.is_some());
    assert!(
        !entry_requires_passcode(&created),
        "a stored self-signup passcode must not gate the login"
    );

    set_setting(&fixture, "AllowSelfSignup", "false");
    let mut value = request("create-user", "chooser");
    value["displayName"] = json!("Delta");
    value["avatar"] = json!("dog");
    match perform(&envelope(value), "chooser", &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("self-signup")),
        other => panic!("disabled self-signup must be refused: {other:?}"),
    }
}

#[test]
fn guest_logout_verifies_the_live_passcode_before_wiping() {
    let fixture = Fixture::new("guest-logout");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);
    let guest = domain::GUEST_PROFILE_ID;
    let guest_root = fixture.session.join("guest");
    fixture.guest_dir();

    // Missing passcode: refused and the Guest tree is preserved.
    let value = request("logout", guest);
    match perform(&envelope(value), guest, &context) {
        Err(ActionError::Refused(message)) => {
            assert!(message.contains("required"), "{message}")
        }
        other => panic!("a missing Guest passcode must be refused: {other:?}"),
    }
    assert!(guest_root.join(guest).join("home/saves/guest.srm").exists());

    // Wrong passcode: refused and the Guest tree is preserved.
    let mut value = request("logout", guest);
    value["passcode"] = json!("000000");
    match perform(&envelope(value), guest, &context) {
        Err(ActionError::Refused(message)) => {
            assert!(message.contains("wrong passcode"), "{message}")
        }
        other => panic!("a wrong Guest passcode must be refused: {other:?}"),
    }
    assert!(guest_root.join(guest).join("home/saves/guest.srm").exists());

    // The factory Konami passcode verifies and wipes.
    let mut value = request("logout", guest);
    value["passcode"] = json!("1122343465");
    let outcome = perform(&envelope(value), guest, &context).expect("verified Guest logout");
    assert_eq!(outcome.route, RouteHint::Chooser);
    assert!(!outcome.rebuild, "logout must not rebind Guest");
    assert_eq!(outcome.cleanup, vec![fixture.runtime.join("guest")]);
    fixture.apply_cleanup(&outcome);
    assert!(!guest_root.exists(), "the Guest tree must be wiped");

    // With the requirement disabled, no passcode is needed.
    fixture.guest_dir();
    set_setting(&fixture, "GuestRequirePasscode", "false");
    let value = request("logout", guest);
    let outcome = perform(&envelope(value), guest, &context).expect("open Guest logout");
    assert_eq!(outcome.route, RouteHint::Chooser);
    fixture.apply_cleanup(&outcome);
    assert!(!guest_root.exists(), "the Guest tree must be wiped");

    // The protocol (not this handler) refuses a passcode on a non-Guest
    // logout; see logout_passcode_is_guest_only.
}

#[test]
fn logout_wipes_only_the_guest_tree() {
    let fixture = Fixture::new("logout");
    fixture.with_users(&[admin(), user()]);
    fixture.profile_dir(USER_ID);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    fixture.guest_dir();
    let mut value = request("logout", domain::GUEST_PROFILE_ID);
    value["passcode"] = json!("1122343465");
    let outcome =
        perform(&envelope(value), domain::GUEST_PROFILE_ID, &context).expect("guest logout");
    assert_eq!(outcome.route, RouteHint::Chooser);
    assert!(!outcome.rebuild, "logout must not rebind Guest");
    fixture.apply_cleanup(&outcome);
    assert!(!fixture.session.join("guest").exists());

    let value = request("logout", USER_ID);
    let outcome = perform(&envelope(value), USER_ID, &context).expect("user logout");
    assert_eq!(outcome.route, RouteHint::Chooser);
    assert!(!outcome.rebuild, "a user logout keeps its tree");
    assert!(fixture.profiles.join(USER_ID).exists());
}

#[test]
fn delete_user_enforces_ownership_and_the_last_admin_guard() {
    let fixture = Fixture::new("delete");
    fixture.with_users(&[admin(), user()]);
    fixture.profile_dir(USER_ID);
    fixture.profile_dir(ADMIN_ID);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    // A plain user cannot delete another profile.
    let mut value = request("delete-user", USER_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "a user may only delete their own profile")
        }
        other => panic!("cross-user delete must be refused: {other:?}"),
    }

    // An admin delete needs the admin passcode.
    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "the admin passcode is required")
        }
        other => panic!("an admin delete without a passcode must be refused: {other:?}"),
    }
    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!("000000");
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => assert_eq!(message, "wrong passcode"),
        other => panic!("an admin delete with a wrong passcode must be refused: {other:?}"),
    }

    // The only admin cannot delete itself even with the right passcode.
    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "the last admin profile cannot be deleted")
        }
        other => panic!("last admin delete must be refused: {other:?}"),
    }
    assert!(fixture.profile_dir(ADMIN_ID).exists());

    // A user cannot re-authenticate a deletion.
    let mut value = request("delete-user", USER_ID);
    value["targetUserId"] = json!(USER_ID);
    value["passcode"] = json!("123456");
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "only an admin may re-authenticate a deletion")
        }
        other => panic!("a user-supplied delete passcode must be refused: {other:?}"),
    }

    // An admin delete queues the durable cleanup and keeps the session.
    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(USER_ID);
    value["passcode"] = json!(PASSCODE);
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("delete user");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));
    assert!(outcome.rebuild);
    assert!(outcome.cleanup.is_empty());
    assert!(fixture.profiles.join(USER_ID).exists());
    let device = Device::open(&fixture.database()).expect("open");
    assert!(device.user_by_id(USER_ID).expect("read").is_none());
    let pending = device.pending_profile_cleanups().expect("pending cleanups");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].profile_id, USER_ID);

    // Re-creating the profile protects it from the stale cleanup until it is
    // deleted again; the second deletion queues its own row.
    let connection = rusqlite::Connection::open(fixture.database()).expect("open raw");
    connection
        .execute(
            "INSERT INTO users (id, display_name, avatar_id, role, passcode_hash,
                                require_for_login, require_for_kiosk, must_set_password, created_at)
             VALUES (?1, 'Beta', 'cat', 'user', NULL, 0, 0, 0, ?2)",
            params![USER_ID, NOW],
        )
        .expect("reinsert");
    assert!(device
        .pending_profile_cleanups()
        .expect("active profile protected")
        .is_empty());
    let mut value = request("delete-user", USER_ID);
    value["targetUserId"] = json!(USER_ID);
    let outcome = perform(&envelope(value), USER_ID, &context).expect("self delete");
    assert_eq!(outcome.route, RouteHint::Chooser);
    assert!(outcome.cleanup.is_empty());
    let pending = device.pending_profile_cleanups().expect("pending cleanups");
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().all(|cleanup| cleanup.profile_id == USER_ID));
    assert!(fixture.profiles.join(USER_ID).exists());
}

#[test]
fn delete_user_refusals_preserve_exact_messages_and_guest_guard() {
    let fixture = Fixture::new("delete-policy");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);
    let missing = "33333333-3333-4333-8333-333333333333";

    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(domain::GUEST_PROFILE_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "the Guest profile is not a deletable profile")
        }
        other => panic!("deleting Guest must be refused: {other:?}"),
    }

    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(missing);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => assert_eq!(message, "no such profile"),
        other => panic!("deleting an unknown target must be refused: {other:?}"),
    }

    let mut value = request("delete-user", missing);
    value["targetUserId"] = json!(USER_ID);
    match perform(&envelope(value), missing, &context) {
        Err(ActionError::Refused(message)) => assert_eq!(message, "no such profile"),
        other => panic!("an unknown actor must be refused: {other:?}"),
    }

    let mut value = request("delete-user", USER_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "a user may only delete their own profile")
        }
        other => panic!("a non-admin cross-profile delete must be refused: {other:?}"),
    }

    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "the last admin profile cannot be deleted")
        }
        other => panic!("the last admin delete must be refused: {other:?}"),
    }

    let device = Device::open(&fixture.database()).expect("open");
    assert!(device.user_by_id(ADMIN_ID).expect("admin").is_some());
    assert!(device.user_by_id(USER_ID).expect("user").is_some());
    assert!(device
        .pending_profile_cleanups()
        .expect("cleanups")
        .is_empty());
}

#[test]
fn delete_user_keeps_database_failures_fatal() {
    let fixture = Fixture::new("delete-fatal");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);
    let connection = rusqlite::Connection::open(fixture.database()).expect("raw");
    connection
        .execute_batch(
            "CREATE TRIGGER fail_cleanup_insert BEFORE INSERT ON pending_profile_cleanups
             BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END;",
        )
        .expect("trigger");
    drop(connection);

    let mut value = request("delete-user", ADMIN_ID);
    value["targetUserId"] = json!(USER_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Fatal(Refusal(message))) => {
            assert!(
                message.contains("cannot record the profile cleanup"),
                "{message}"
            );
            assert!(message.contains("injected cleanup failure"), "{message}");
        }
        other => panic!("an infrastructure failure must stay fatal: {other:?}"),
    }
    let device = Device::open(&fixture.database()).expect("open");
    assert!(device.user_by_id(USER_ID).expect("user").is_some());
    assert!(device
        .pending_profile_cleanups()
        .expect("cleanups")
        .is_empty());
}

#[test]
fn update_user_role_is_admin_only_and_guards_the_last_admin() {
    let fixture = Fixture::new("role");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    // A plain user may not change roles.
    let mut value = request("update-user-role", USER_ID);
    value["targetUserId"] = json!(USER_ID);
    value["role"] = json!("admin");
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "only an admin may change a profile role")
        }
        other => panic!("a user role change must be refused: {other:?}"),
    }

    // An admin promotes a user: the login passcode becomes mandatory and the
    // first-login flag is set because the target has no hash.
    let mut value = request("update-user-role", ADMIN_ID);
    value["targetUserId"] = json!(USER_ID);
    value["role"] = json!("admin");
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("promote");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));
    assert!(outcome.rebuild);
    let device = Device::open(&fixture.database()).expect("open");
    let promoted = device.user_by_id(USER_ID).expect("read").expect("user");
    assert_eq!(promoted.role, crate::domain::ROLE_ADMIN);
    assert!(promoted.require_for_login);
    assert!(promoted.must_set_password);

    // Repeating the same role change is a non-fatal domain refusal, never a supervisor crash.
    let mut value = request("update-user-role", ADMIN_ID);
    value["targetUserId"] = json!(USER_ID);
    value["role"] = json!("admin");
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "the profile already has that role")
        }
        other => panic!("a no-op role change must be refused, not fatal: {other:?}"),
    }

    // Demoting the second admin is allowed.
    let mut value = request("update-user-role", ADMIN_ID);
    value["targetUserId"] = json!(USER_ID);
    value["role"] = json!("user");
    perform(&envelope(value), ADMIN_ID, &context).expect("demote");
    let device = Device::open(&fixture.database()).expect("open");
    assert_eq!(
        device
            .user_by_id(USER_ID)
            .expect("read")
            .expect("user")
            .role,
        crate::domain::ROLE_USER
    );

    // The last admin can never demote itself.
    let mut value = request("update-user-role", ADMIN_ID);
    value["targetUserId"] = json!(ADMIN_ID);
    value["role"] = json!("user");
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert_eq!(message, "the last admin profile cannot be demoted")
        }
        other => panic!("last admin demotion must be refused: {other:?}"),
    }
}

#[test]
fn set_passcode_controls_update_the_state_for_a_user() {
    let fixture = Fixture::new("set-passcode-user");
    fixture.with_users(&[admin(), protected_user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    // New digits keep both flags, and the first-login flag stays clear.
    let mut value = request("set-passcode", USER_ID);
    value["passcode"] = json!("998877");
    let outcome = perform(&envelope(value), USER_ID, &context).expect("replace the passcode");
    assert_eq!(outcome.route, RouteHint::Profile(USER_ID.to_string()));
    assert!(outcome.rebuild);
    let device = Device::open(&fixture.database()).expect("open");
    let row = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(!row.must_set_password);
    assert!(row.require_for_login);
    assert!(row.require_for_kiosk);
    assert!(crate::passcode::verify(
        row.passcode_hash.as_deref().expect("hash"),
        "998877"
    ));

    // A flag-only change keeps the hash.
    let mut value = request("set-passcode", USER_ID);
    value["requireForKiosk"] = json!(false);
    perform(&envelope(value), USER_ID, &context).expect("turn the kiosk gate off");
    let row = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(!row.require_for_kiosk);
    assert!(row.require_for_login);
    assert!(row.passcode_hash.is_some());

    // Replaying a committed flag is refused, not silently rebuilt.
    let mut value = request("set-passcode", USER_ID);
    value["requireForKiosk"] = json!(false);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert!(message.contains("would not change"), "{message}")
        }
        other => panic!("a no-op passcode change must be refused: {other:?}"),
    }

    // Clearing resets the hash and both flags.
    let mut value = request("set-passcode", USER_ID);
    value["clearPasscode"] = json!(true);
    perform(&envelope(value), USER_ID, &context).expect("clear the passcode");
    let row = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(row.passcode_hash.is_none());
    assert!(!row.require_for_login);
    assert!(!row.require_for_kiosk);
    assert!(!row.must_set_password);
}

#[test]
fn set_passcode_controls_refuse_contradictions_and_missing_hashes() {
    let fixture = Fixture::new("set-passcode-refusals");
    fixture.with_users(&[admin(), protected_user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);
    let device = Device::open(&fixture.database()).expect("open");

    // Digits and a clear in one request.
    let mut value = request("set-passcode", USER_ID);
    value["passcode"] = json!("112233");
    value["clearPasscode"] = json!(true);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert!(message.contains("set and cleared"), "{message}")
        }
        other => panic!("digits plus clear must be refused: {other:?}"),
    }

    // No controls and no digits.
    let value = request("set-passcode", USER_ID);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert!(message.contains("no passcode change"), "{message}")
        }
        other => panic!("an empty passcode change must be refused: {other:?}"),
    }

    // Clear, then a requirement cannot be enabled without a new hash.
    let mut value = request("set-passcode", USER_ID);
    value["clearPasscode"] = json!(true);
    perform(&envelope(value), USER_ID, &context).expect("clear");
    let mut value = request("set-passcode", USER_ID);
    value["requireForKiosk"] = json!(true);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("kiosk"), "{message}"),
        other => panic!("a kiosk requirement without a hash must be refused: {other:?}"),
    }
    let mut value = request("set-passcode", USER_ID);
    value["requireForLogin"] = json!(true);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("login"), "{message}"),
        other => panic!("a login requirement without a hash must be refused: {other:?}"),
    }

    // The cleared state is intact after the refusals.
    let row = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(row.passcode_hash.is_none());
    assert!(!row.require_for_login);
    assert!(!row.require_for_kiosk);
}

#[test]
fn a_user_can_toggle_login_without_losing_the_hash_or_kiosk_requirement() {
    let fixture = Fixture::new("set-passcode-login-toggle");
    fixture.with_users(&[admin(), protected_user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    // Turning login off is a normal user control: the hash and the kiosk
    // requirement stay committed.
    let mut value = request("set-passcode", USER_ID);
    value["requireForLogin"] = json!(false);
    let outcome = perform(&envelope(value), USER_ID, &context).expect("turn login off");
    assert_eq!(outcome.route, RouteHint::Profile(USER_ID.to_string()));
    assert!(outcome.rebuild);

    let device = Device::open(&fixture.database()).expect("open");
    let row = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(!row.require_for_login);
    assert!(row.require_for_kiosk, "the kiosk requirement is preserved");
    assert!(row.passcode_hash.is_some(), "the hash is preserved");
    assert!(!row.must_set_password);

    // Turning it back on keeps the same hash and kiosk flag.
    let mut value = request("set-passcode", USER_ID);
    value["requireForLogin"] = json!(true);
    perform(&envelope(value), USER_ID, &context).expect("turn login on");
    let row = device.user_by_id(USER_ID).expect("read").expect("user");
    assert!(row.require_for_login);
    assert!(row.require_for_kiosk);
    assert!(row.passcode_hash.is_some());
}

#[test]
fn set_passcode_cannot_weaken_an_admin_login() {
    let fixture = Fixture::new("set-passcode-admin");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);
    let device = Device::open(&fixture.database()).expect("open");

    let mut value = request("set-passcode", ADMIN_ID);
    value["clearPasscode"] = json!(true);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("admin"), "{message}"),
        other => panic!("an admin clear must be refused: {other:?}"),
    }
    let mut value = request("set-passcode", ADMIN_ID);
    value["requireForLogin"] = json!(false);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("login"), "{message}"),
        other => panic!("an admin login-off must be refused: {other:?}"),
    }
    let row = device.user_by_id(ADMIN_ID).expect("read").expect("admin");
    assert!(row.require_for_login);
    assert!(row.passcode_hash.is_some());
}

#[test]
fn update_profile_commits_the_name_and_avatar_for_the_live_profile() {
    let fixture = Fixture::new("update-profile");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let mut value = request("update-profile", ADMIN_ID);
    value["displayName"] = json!("Renamed");
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("rename");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));
    assert!(
        outcome.rebuild,
        "the catalog must refresh before the relaunch"
    );
    let device = Device::open(&fixture.database()).expect("open");
    let row = device.user_by_id(ADMIN_ID).expect("read").expect("admin");
    assert_eq!(row.display_name, "Renamed");
    assert_eq!(row.avatar_id, "dog");
    assert!(row.require_for_login, "the security state is untouched");
    assert!(row.passcode_hash.is_some());

    let mut value = request("update-profile", ADMIN_ID);
    value["avatar"] = json!("fox");
    perform(&envelope(value), ADMIN_ID, &context).expect("change the avatar");
    let row = device.user_by_id(ADMIN_ID).expect("read").expect("admin");
    assert_eq!(row.display_name, "Renamed");
    assert_eq!(row.avatar_id, "fox");

    // Replaying the committed values is refused.
    let mut value = request("update-profile", ADMIN_ID);
    value["displayName"] = json!("Renamed");
    value["avatar"] = json!("fox");
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => {
            assert!(message.contains("would not change"), "{message}")
        }
        other => panic!("a no-op profile change must be refused: {other:?}"),
    }
}

#[test]
fn device_settings_are_authorized_per_scope_and_guest_passcodes_are_hashed() {
    let fixture = Fixture::new("device-settings");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    // A user may change the unprivileged scope.
    let mut value = request("update-device-settings", USER_ID);
    value["scope"] = json!("global_unprivileged");
    value["summary"] = json!("Set brightness");
    value["settings"] = json!([{"name": "DisplayBrightness", "type": "int", "value": "50"}]);
    let outcome = perform(&envelope(value), USER_ID, &context).expect("user unprivileged update");
    assert_eq!(outcome.route, RouteHint::Profile(USER_ID.to_string()));
    assert!(outcome.rebuild);
    let device = Device::open(&fixture.database()).expect("open");
    let rows = device.settings("global_unprivileged").expect("read");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].value_text, "50");
    let first_revision = device
        .head_revision("global_unprivileged")
        .expect("head")
        .id;

    // The user may not touch the privileged or seed scopes.
    for (scope, settings) in [
        (
            "global_privileged",
            json!([{"name": "EnableGuestProfile", "type": "bool", "value": "false"}]),
        ),
        (
            "defaults",
            json!([{"name": "Theme", "type": "string", "value": "dark"}]),
        ),
    ] {
        let mut value = request("update-device-settings", USER_ID);
        value["scope"] = json!(scope);
        value["summary"] = json!("Forbidden");
        value["settings"] = settings;
        match perform(&envelope(value), USER_ID, &context) {
            Err(ActionError::Refused(message)) => assert!(message.contains("admin"), "{message}"),
            other => panic!("a user {scope} update must be refused: {other:?}"),
        }
    }

    // An admin may change the privileged scope and the supervisor hashes the
    // Guest passcode digits; the raw hash never enters the request.
    let mut value = request("update-device-settings", ADMIN_ID);
    value["scope"] = json!("global_privileged");
    value["summary"] = json!("Rotate the Guest passcode");
    value["guestPasscode"] = json!("654321");
    perform(&envelope(value), ADMIN_ID, &context).expect("admin privileged update");
    let rows = device.settings("global_privileged").expect("read");
    let guest_hash = rows
        .iter()
        .find(|row| row.key == "GuestPasscodeHash")
        .expect("hash")
        .value_text
        .clone();
    assert!(crate::passcode::verify(&guest_hash, "654321"));
    assert!(!crate::passcode::verify(&guest_hash, "1122343465"));

    // A user cannot roll back the privileged scope; an admin can roll back the
    // unprivileged scope forward-only.
    let mut value = request("rollback-device-settings", USER_ID);
    value["scope"] = json!("global_privileged");
    value["targetRevisionId"] = json!(1);
    match perform(&envelope(value), USER_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("admin"), "{message}"),
        other => panic!("a user privileged rollback must be refused: {other:?}"),
    }

    let mut value = request("rollback-device-settings", ADMIN_ID);
    value["scope"] = json!("global_unprivileged");
    value["targetRevisionId"] = json!(first_revision);
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("rollback");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));
    assert!(outcome.rebuild);

    // A target from another scope is refused by the store.
    let mut value = request("rollback-device-settings", ADMIN_ID);
    value["scope"] = json!("global_privileged");
    value["targetRevisionId"] = json!(first_revision);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("belongs to"), "{message}"),
        other => panic!("a cross-scope rollback must be refused: {other:?}"),
    }
}

#[test]
fn policy_enforcement_rejects_non_admins_and_configured_immutable_keys() {
    let fixture = Fixture::new("device-policy");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![]);
    let mut context = fixture.context(&runner);
    let immutable = [SettingValue {
        name: "Theme".into(),
        kind: "string".into(),
        value: "linear".into(),
    }];
    let mut before_policy = request("update-device-settings", ADMIN_ID);
    before_policy["scope"] = json!("defaults");
    before_policy["summary"] = json!("Set policy before immutable config");
    before_policy["settings"] = json!([{"name": "Theme", "type": "string", "value": "dark"}]);
    before_policy["enforced"] = json!(true);
    perform(&envelope(before_policy), ADMIN_ID, &context).expect("allowed before immutable config");
    let enforced_revision = Device::open(&fixture.database())
        .expect("open")
        .head_revision("defaults")
        .expect("defaults head")
        .id;
    let mut reset = request("update-device-settings", ADMIN_ID);
    reset["scope"] = json!("defaults");
    reset["summary"] = json!("Delete prior override");
    reset["unsetKeys"] = json!(["Theme"]);
    perform(&envelope(reset), ADMIN_ID, &context).expect("allowed reset before immutable config");
    context.settings_policy = &immutable;

    for (actor, key, reason) in [
        (ADMIN_ID, "Theme", "managed by system configuration"),
        (USER_ID, "ThemeColorScheme", "admin"),
    ] {
        let mut value = request("update-device-settings", actor);
        value["scope"] = json!("defaults");
        value["summary"] = json!("Set policy");
        value["settings"] = json!([{"name": key, "type": "string", "value": "dark"}]);
        value["enforced"] = json!(true);
        let result = perform(&envelope(value), actor, &context);
        assert!(matches!(result, Err(ActionError::Refused(message)) if message.contains(reason)));
    }
    let mut rollback = request("rollback-device-settings", ADMIN_ID);
    rollback["scope"] = json!("defaults");
    rollback["targetRevisionId"] = json!(enforced_revision);
    assert!(matches!(
        perform(&envelope(rollback), ADMIN_ID, &context),
        Err(ActionError::Refused(message)) if message.contains("managed by system configuration")
    ));
    assert!(Device::open(&fixture.database())
        .expect("open")
        .settings("defaults")
        .expect("defaults")
        .iter()
        .all(|row| !row.enforced));
}

#[test]
fn the_runtime_root_owns_the_guest_tree_and_the_switch_request() {
    let mut fixture = Fixture::new("runtime-split");
    fixture.runtime = fixture.session.with_file_name("runtime");
    std::fs::create_dir_all(&fixture.runtime).expect("runtime root");
    fixture.with_users(&[admin()]);
    fixture.guest_dir();
    std::fs::create_dir_all(fixture.session.join("guest")).expect("stale session guest");
    std::fs::write(fixture.session.join("guest/keep"), b"keep").expect("stale file");
    std::fs::write(fixture.runtime.join("switch-request.json"), b"{}").expect("switch request");

    let runner = Recorder::new(Vec::new());
    let bluetooth = RecordingBluetooth::ok();
    let wifi = RecordingWifi::ok();
    let context = fixture.context_with_hardware(&runner, &bluetooth, &wifi);

    let outcome = perform(
        &envelope(request("select-guest", "chooser")),
        "chooser",
        &context,
    )
    .expect("guest");
    assert_eq!(outcome.cleanup, vec![fixture.runtime.join("guest")]);
    fixture.apply_cleanup(&outcome);
    assert!(!fixture.runtime.join("guest").exists());
    assert!(
        fixture.session.join("guest/keep").exists(),
        "a split runtime root must leave R/guest untouched"
    );

    fixture.guest_dir();
    std::fs::write(fixture.runtime.join("switch-request.json"), b"{}").expect("switch request");
    let mut value = request("factory-reset", ADMIN_ID);
    value["actorUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("factory reset");
    assert!(outcome.cleanup.contains(&fixture.runtime.join("guest")));
    assert!(outcome
        .cleanup
        .contains(&fixture.runtime.join("switch-request.json")));
    fixture.apply_cleanup(&outcome);
    assert!(!fixture.runtime.join("guest").exists());
    assert!(!fixture.runtime.join("switch-request.json").exists());
}

#[test]
fn factory_reset_requires_an_admin_passcode_and_wipes_everything_but_the_library() {
    let fixture = Fixture::new("factory");
    fixture.with_users(&[admin(), user()]);
    fixture.profile_dir(USER_ID);
    fixture.profile_dir(ADMIN_ID);
    fixture.guest_dir();
    let symlink_target = fixture.session.with_file_name("outside-profile-target");
    std::fs::write(&symlink_target, b"keep").expect("target");
    std::fs::create_dir_all(fixture.profiles.join("planted")).expect("planted parent");
    std::os::unix::fs::symlink(&symlink_target, fixture.profiles.join("planted/evil"))
        .expect("planted profile symlink");
    std::fs::write(fixture.session.join("last-profile.json"), b"{}").expect("last");
    std::fs::write(fixture.session.join("profiles.json"), b"{}").expect("catalog");
    std::fs::create_dir_all(fixture.backups.join("baseline")).expect("backup");
    std::fs::write(fixture.backups.join("baseline/snapshot"), b"x").expect("backup file");
    std::fs::write(fixture.library.join("roms/game.nes"), b"rom").expect("library");

    let runner = Recorder::new(Vec::new());
    let bluetooth = RecordingBluetooth::ok();
    let wifi = RecordingWifi::ok();
    let context = fixture.context_with_hardware(&runner, &bluetooth, &wifi);

    let mut value = request("factory-reset", ADMIN_ID);
    value["actorUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!("000000");
    match perform(&envelope(value.clone()), ADMIN_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("wrong passcode")),
        other => panic!("wrong passcode must be refused: {other:?}"),
    }
    assert!(
        fixture.profiles.join(USER_ID).exists(),
        "nothing removed without auth"
    );
    assert!(runner.calls().is_empty(), "no bus call before auth");

    value["passcode"] = json!(PASSCODE);
    let started = std::time::Instant::now();
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("factory reset");
    let finished = std::time::Instant::now();
    assert_eq!(outcome.route, RouteHint::Onboarding);
    assert!(outcome.rebuild);
    let reset = Device::open(&fixture.database()).expect("reset database");
    assert_eq!(reset.pending_wipe().expect("marker"), Some(NOW.to_string()));
    assert!(fixture.profiles.join(USER_ID).exists());
    assert!(fixture.session.join("guest").exists());
    assert!(fixture.backups.join("baseline").exists());
    assert!(!fixture.session.join("last-profile.json").exists());
    assert!(!fixture.session.join("profiles.json").exists());
    fixture.apply_cleanup(&outcome);
    assert!(
        std::fs::read_dir(&fixture.profiles)
            .expect("list")
            .next()
            .is_none(),
        "every profile directory is gone"
    );
    assert!(symlink_target.exists(), "the symlink target is untouched");
    assert!(!fixture.session.join("guest").exists());
    assert!(!fixture.session.join("last-profile.json").exists());
    assert!(!fixture.session.join("profiles.json").exists());
    assert!(
        std::fs::read_dir(&fixture.backups)
            .expect("list")
            .next()
            .is_none(),
        "backups are wiped"
    );
    assert!(
        fixture.library.join("roms/game.nes").exists(),
        "L is preserved"
    );
    let device = Device::open(&fixture.database()).expect("reinitialised");
    assert_eq!(device.user_count().expect("count"), 0);
    assert_eq!(
        device.settings("defaults").expect("seeds"),
        vec![crate::device::SettingRow {
            key: "Theme".to_string(),
            value_type: "string".to_string(),
            value_text: "linear".to_string(),
            enforced: false,
        }]
    );

    assert!(
        runner.calls().is_empty(),
        "the factory reset makes no busctl calls: {:?}",
        runner.calls()
    );
    assert_eq!(
        wifi.clear_count(),
        1,
        "the Wi-Fi wipe goes through the daemon channel"
    );
    assert_eq!(
        bluetooth.clear_count(),
        1,
        "the BlueZ wipe goes through the daemon channel"
    );
    let wifi_deadline = wifi.cleared.lock().expect("cleared")[0];
    let bluetooth_deadline = bluetooth.cleared.lock().expect("cleared")[0];
    assert_eq!(
        wifi_deadline, bluetooth_deadline,
        "both hardware wipes must share one absolute deadline"
    );
    assert_eq!(
        crate::system_ops::FACTORY_RESET_CLEANUP_BUDGET
            + crate::system_ops::FACTORY_RESET_REPLY_MARGIN,
        crate::protocol::RUNNER_CALL_DEADLINE,
        "cleanup and its margin must fit the runner call deadline"
    );
    assert!(
        wifi_deadline >= started + crate::system_ops::FACTORY_RESET_CLEANUP_BUDGET
            && wifi_deadline <= finished + crate::system_ops::FACTORY_RESET_CLEANUP_BUDGET,
        "the reset cleanup budget must leave room inside the runner deadline"
    );
    assert!(
        wifi_deadline + crate::system_ops::FACTORY_RESET_REPLY_MARGIN
            <= finished + crate::protocol::RUNNER_CALL_DEADLINE,
        "the deadline plus its margin must fit inside the runner call deadline"
    );
}

#[test]
fn factory_reset_aborts_before_wiping_when_the_bus_fails() {
    let fixture = Fixture::new("factory-bus");
    fixture.with_users(&[admin()]);
    fixture.profile_dir(ADMIN_ID);
    fixture.guest_dir();
    let runner = Recorder::new(Vec::new());
    let bluetooth = RecordingBluetooth::ok();
    let wifi = RecordingWifi::failing("the system bus is unreachable");
    let context = fixture.context_with_hardware(&runner, &bluetooth, &wifi);

    let mut value = request("factory-reset", ADMIN_ID);
    value["actorUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Fatal(error)) => assert!(error.0.contains("unreachable"), "{}", error.0),
        other => panic!("a bus failure must abort: {other:?}"),
    }
    assert!(fixture.profiles.join(ADMIN_ID).exists());
    assert!(fixture.session.join("guest").exists());
    assert!(fixture.database().exists());
    let device = Device::open(&fixture.database()).expect("database");
    assert_eq!(device.pending_wipe().expect("marker"), None);
    assert_eq!(device.user_count().expect("users"), 1);
    assert_eq!(wifi.clear_count(), 1, "the Wi-Fi wipe was attempted once");
    assert_eq!(bluetooth.clear_count(), 0, "Bluetooth is not reached");
}

#[test]
fn factory_reset_aborts_untouched_when_bluetooth_fails() {
    let fixture = Fixture::new("factory-bluetooth");
    fixture.with_users(&[admin()]);
    fixture.profile_dir(ADMIN_ID);
    fixture.guest_dir();
    std::fs::write(fixture.session.join("last-profile.json"), b"{}").expect("last");
    let runner = Recorder::new(Vec::new());
    let bluetooth = RecordingBluetooth::failing("BlueZ is unavailable");
    let wifi = RecordingWifi::ok();
    let context = fixture.context_with_hardware(&runner, &bluetooth, &wifi);

    let mut value = request("factory-reset", ADMIN_ID);
    value["actorUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Fatal(error)) => assert!(error.0.contains("unavailable"), "{}", error.0),
        other => panic!("a Bluetooth failure must abort: {other:?}"),
    }
    assert!(fixture.profiles.join(ADMIN_ID).exists());
    assert!(fixture.session.join("guest").exists());
    assert!(fixture.session.join("last-profile.json").exists());
    assert!(fixture.database().exists());
    let device = Device::open(&fixture.database()).expect("database");
    assert_eq!(device.pending_wipe().expect("marker"), None);
    assert_eq!(device.user_count().expect("users"), 1);
    assert_eq!(wifi.clear_count(), 1, "Wi-Fi was cleared first");
    assert_eq!(bluetooth.clear_count(), 1, "Bluetooth was attempted");
}

#[test]
fn factory_reset_stops_before_reset_when_a_daemon_path_cannot_be_removed() {
    let fixture = Fixture::new("factory-daemon-fail");
    fixture.with_users(&[admin()]);
    fixture.profile_dir(ADMIN_ID);
    fixture.guest_dir();
    use std::os::unix::fs::PermissionsExt;
    let daemon_path = fixture.session.join("last-profile.json");
    std::fs::create_dir(&daemon_path).expect("daemon directory");
    std::fs::write(daemon_path.join("keep"), b"keep").expect("daemon file");
    std::fs::set_permissions(&daemon_path, std::fs::Permissions::from_mode(0o555))
        .expect("read-only daemon path");
    let runner = Recorder::new(Vec::new());
    let bluetooth = RecordingBluetooth::ok();
    let wifi = RecordingWifi::ok();
    let context = fixture.context_with_hardware(&runner, &bluetooth, &wifi);

    let mut value = request("factory-reset", ADMIN_ID);
    value["actorUserId"] = json!(ADMIN_ID);
    value["passcode"] = json!(PASSCODE);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Fatal(error)) => {
            assert!(error.0.contains("cannot remove"), "{}", error.0)
        }
        other => panic!("a daemon-path failure must abort: {other:?}"),
    }
    assert!(fixture.profiles.join(ADMIN_ID).exists());
    assert!(fixture.session.join("guest").exists());
    assert!(fixture.database().exists());
    let device = Device::open(&fixture.database()).expect("database");
    assert_eq!(device.pending_wipe().expect("marker"), None);
    assert_eq!(device.user_count().expect("users"), 1);
    assert!(daemon_path.join("keep").exists());
    std::fs::set_permissions(&daemon_path, std::fs::Permissions::from_mode(0o755))
        .expect("restore daemon path");
}

#[test]
fn poweroff_power_quits_the_session() {
    let fixture = Fixture::new("power");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![Ok(String::new())]);
    let context = fixture.context(&runner);

    // The chooser Start menu always offers the power actions; the removed
    // ShowChooserPowerMenu setting no longer gates it.
    let mut value = request("power", "chooser");
    value["powerAction"] = json!("poweroff");
    let outcome = perform(&envelope(value), "chooser", &context).expect("power off");
    assert_eq!(outcome.route, RouteHint::Quit);
    assert_eq!(
        runner.calls(),
        vec![("systemctl".to_string(), vec!["poweroff".to_string()])]
    );
}

#[test]
fn reboot_power_quits_the_session() {
    let fixture = Fixture::new("power-reboot");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![Ok(String::new())]);
    let context = fixture.context(&runner);

    let mut value = request("power", "chooser");
    value["powerAction"] = json!("reboot");
    let outcome = perform(&envelope(value), "chooser", &context).expect("reboot");
    assert_eq!(outcome.route, RouteHint::Quit);
    assert_eq!(
        runner.calls(),
        vec![("systemctl".to_string(), vec!["reboot".to_string()])]
    );
}

#[test]
fn suspend_power_routes_back_to_the_source() {
    let fixture = Fixture::new("power-suspend");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![
        Ok(String::new()),
        Ok(String::new()),
        Ok(String::new()),
    ]);
    let context = fixture.context(&runner);

    for (source, route) in [
        (ADMIN_ID, RouteHint::Profile(ADMIN_ID.to_string())),
        ("chooser", RouteHint::Chooser),
        ("onboarding", RouteHint::Onboarding),
    ] {
        let before = runner.calls().len();
        let mut value = request("power", source);
        value["powerAction"] = json!("suspend");
        let outcome = perform(&envelope(value), source, &context).expect("suspend");
        assert_eq!(outcome.route, route);
        let calls = runner.calls();
        assert_eq!(calls.len(), before + 1, "one systemctl call per source");
        assert_eq!(
            calls.last(),
            Some(&("systemctl".to_string(), vec!["suspend".to_string()]))
        );
    }
    assert_eq!(
        runner.calls(),
        vec![
            ("systemctl".to_string(), vec!["suspend".to_string()]),
            ("systemctl".to_string(), vec!["suspend".to_string()]),
            ("systemctl".to_string(), vec!["suspend".to_string()]),
        ]
    );
}

#[test]
fn power_is_allowed_for_users_and_admins_but_never_guest() {
    let fixture = Fixture::new("power-roles");
    fixture.with_users(&[admin(), user()]);
    let runner = Recorder::new(vec![
        Ok(String::new()),
        Ok(String::new()),
        Ok(String::new()),
        Ok(String::new()),
    ]);
    let context = fixture.context(&runner);

    for source in [ADMIN_ID, USER_ID] {
        let mut value = request("power", source);
        value["powerAction"] = json!("reboot");
        let outcome = perform(&envelope(value), source, &context).expect("profile power");
        assert_eq!(outcome.route, RouteHint::Quit);
    }
    assert_eq!(
        runner.calls(),
        vec![
            ("systemctl".to_string(), vec!["reboot".to_string()]),
            ("systemctl".to_string(), vec!["reboot".to_string()]),
        ]
    );

    // Guest is always denied, and nothing is executed.
    let mut value = request("power", domain::GUEST_PROFILE_ID);
    value["powerAction"] = json!("poweroff");
    match perform(&envelope(value), domain::GUEST_PROFILE_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("Guest")),
        other => panic!("Guest power must be refused: {other:?}"),
    }
    assert_eq!(runner.calls().len(), 2, "Guest must not reach systemctl");

    // An unknown profile source is refused as well.
    let unknown = "44444444-4444-4444-8444-444444444444";
    let mut value = request("power", unknown);
    value["powerAction"] = json!("reboot");
    match perform(&envelope(value), unknown, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("no such profile")),
        other => panic!("unknown power source must be refused: {other:?}"),
    }
    assert_eq!(runner.calls().len(), 2);
}

#[test]
fn a_request_from_another_child_is_fatal() {
    let fixture = Fixture::new("source");
    fixture.with_users(&[admin()]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);
    let mut value = request("logout", USER_ID);
    value["sourceProfileId"] = json!(USER_ID);
    match perform(&envelope(value), ADMIN_ID, &context) {
        Err(ActionError::Fatal(error)) => assert!(error.0.contains("live child"), "{}", error.0),
        other => panic!("a stale source must be fatal: {other:?}"),
    }
}

#[test]
fn set_passcode_commits_the_first_login_passcode_for_the_live_profile() {
    let fixture = Fixture::new("set-passcode");
    // The imported admin shape: login required, no passcode, first login pending.
    let mut imported = NewUser::imported_admin(ADMIN_ID, "Alpha", "dog", NOW);
    imported.passcode_hash = None;
    imported.must_set_password = true;
    fixture.with_users(&[imported]);
    let runner = Recorder::new(vec![]);
    let context = fixture.context(&runner);

    let mut value = request("set-passcode", ADMIN_ID);
    value["passcode"] = json!("1122343465");
    let outcome = perform(&envelope(value), ADMIN_ID, &context).expect("commit the passcode");
    assert_eq!(outcome.route, RouteHint::Profile(ADMIN_ID.to_string()));
    assert!(
        outcome.rebuild,
        "the catalog must refresh before the relaunch"
    );

    let device = Device::open(&fixture.database()).expect("open");
    let row = device
        .user_by_id(ADMIN_ID)
        .expect("read the profile")
        .expect("the profile exists");
    assert!(!row.must_set_password, "the first-login flag is cleared");
    assert!(
        row.require_for_login,
        "an admin keeps the login requirement"
    );
    let hash = row.passcode_hash.expect("the passcode hash is committed");
    assert!(crate::passcode::verify(&hash, "1122343465"));
    assert!(!crate::passcode::verify(&hash, "1122343464"));
    assert!(hash.starts_with("pbkdf2_sha256$100000$"));

    // A UUID that has no row is refused rather than created.
    let mut missing = request("set-passcode", USER_ID);
    missing["passcode"] = json!("123456");
    match perform(&envelope(missing), USER_ID, &context) {
        Err(ActionError::Refused(message)) => assert!(message.contains("no such profile")),
        other => panic!("a missing profile must be refused, got {other:?}"),
    }
}
