use super::*;
use crate::layout::{CATALOG_FILE, SETTINGS_BUNDLE_FILE};
use serde_json::{json, Value};

const ID_A: &str = "11111111-1111-4111-8111-111111111111";
const ID_B: &str = "22222222-2222-4222-8222-222222222222";

fn user(id: &str, name: &str) -> UserRow {
    user_with(id, name, "dog")
}

fn user_with(id: &str, name: &str, avatar: &str) -> UserRow {
    UserRow {
        id: id.to_string(),
        display_name: name.to_string(),
        avatar_id: avatar.to_string(),
        role: "user".to_string(),
        passcode_hash: None,
        require_for_login: false,
        require_for_kiosk: false,
        must_set_password: false,
        created_at: "2026-12-01T00:00:00Z".to_string(),
        last_used_seq: 0,
        last_used_at: None,
    }
}

fn config() -> Value {
    json!({
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": { "name": "fixture-device" },
        "spec": {
            "libraryRoot": "/var/lib/nitropie/library",
            "profilesRoot": "/var/lib/nitropie/profiles",
            "sessionRoot": "/var/lib/nitropie/session",
            "backupRoot": "/var/lib/nitropie/backups",
            "exec": ["/opt/nitropie/launcher"],
            "migratorExec": "/opt/nitropie/migrator/bin/es-de-migration",
            "splashScreen": "/opt/nitropie/splash.svg",
            "settingsPolicy": [
                { "name": "ROMDirectory", "type": "string", "value": "/ignored" },
                { "name": "ShowQuitMenu", "type": "bool", "value": "false" }
            ],
            "seedDefaults": [
                { "name": "Theme", "type": "string", "value": "linear" }
            ],
            "templates": [
                {
                    "source": "/opt/nitropie/source",
                    "root": "appdata",
                    "path": "custom_systems/es_systems.xml",
                    "mode": 420
                }
            ]
        }
    })
}

fn parse(value: &Value) -> Result<Derived, Refusal> {
    Derived::from_json(serde_json::to_string(value).unwrap().as_bytes())
}

fn bound() -> Derived {
    let mut derived = parse(&config()).expect("valid config");
    derived
        .bind_users(&[user(ID_A, "David"), user(ID_B, "Second")])
        .expect("bind users");
    derived
}

#[test]
fn derives_paths_catalog_and_splash() {
    let derived = bound();
    assert_eq!(derived.profiles.len(), 2);
    assert_eq!(
        derived.profiles[0].entry.home,
        "/var/lib/nitropie/profiles/11111111-1111-4111-8111-111111111111/home"
    );
    assert_eq!(
        derived.profiles[0].entry.appdata,
        "/var/lib/nitropie/profiles/11111111-1111-4111-8111-111111111111/home/ES-DE"
    );
    let catalog: Value =
        serde_json::from_slice(&derived.catalog_json(ID_A, true, true).expect("catalog"))
            .expect("json");
    assert_eq!(catalog["default"], ID_A);
    assert_eq!(catalog["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(derived.splash_links().expect("splash").len(), 3);
    assert_eq!(
        derived.runtime_catalog_path(),
        Path::new("/var/lib/nitropie/session/profiles.json")
    );
    assert_eq!(
        derived.device_db_path(),
        Path::new("/var/lib/nitropie/session/device.db")
    );
}

#[test]
fn the_removed_declarative_profiles_key_is_refused() {
    let mut value = config();
    value["spec"]["profiles"] = json!([{ "id": ID_A, "displayName": "David", "avatar": "dog" }]);
    value["spec"]["defaultProfileId"] = json!(ID_A);
    let error = parse(&value).expect_err("declarative profiles must be refused");
    assert!(
        error.0.contains("unknown field") || error.0.contains("profiles"),
        "{}",
        error.0
    );
    assert!(!error.0.contains("no profiles"), "{}", error.0);
}

#[test]
fn the_removed_avatar_manifest_is_refused() {
    // The avatar set lives in the frontend now. A stale config that still
    // names a manifest is a producer bug, not a silent fallback.
    let mut value = config();
    value["spec"]["avatarManifest"] = json!("/opt/nitropie/avatars.json");
    let error = parse(&value).expect_err("the avatar manifest is not a config field");
    assert!(error.0.contains("unknown field"), "{}", error.0);
}

#[test]
fn appliance_invariants_override_the_declared_policy() {
    let derived = parse(&config()).expect("valid config");
    assert_eq!(
        derived.media_root,
        Path::new("/var/lib/nitropie/library/media")
    );
    assert_eq!(
        derived.roms_root,
        Path::new("/var/lib/nitropie/library/roms")
    );
    let policy = derived.effective_policy();
    let value = |name: &str| {
        policy
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| (entry.kind.as_str(), entry.value.as_str()))
    };
    assert_eq!(
        value("ROMDirectory"),
        Some(("string", "/var/lib/nitropie/library/roms"))
    );
    assert_eq!(
        value("MediaDirectory"),
        Some(("string", "/var/lib/nitropie/library/media"))
    );
    assert_eq!(
        value("SplashScreenProgressBarColor"),
        Some(("string", "c56b1f"))
    );
    assert_eq!(value("ShowQuitMenu"), Some(("bool", "true")));
}

#[test]
fn binding_copies_the_factory_seed_into_every_profile() {
    let derived = bound();
    for profile in &derived.profiles {
        assert_eq!(
            profile.settings_seed,
            vec![SettingValue {
                name: "Theme".to_string(),
                kind: "string".to_string(),
                value: "linear".to_string(),
            }]
        );
    }
}

#[test]
fn binding_refuses_a_malformed_device_profile() {
    let mut derived = parse(&config()).expect("valid config");
    let mut bad = user(ID_A, "David");
    bad.display_name = "  padded".to_string();
    let error = derived.bind_users(&[bad]).expect_err("must refuse");
    assert!(error.0.contains("display name"), "{}", error.0);

    let mut derived = parse(&config()).expect("valid config");
    let mut bad = user(ID_A, "David");
    bad.avatar_id = "Dog!".to_string();
    let error = derived.bind_users(&[bad]).expect_err("must refuse");
    assert!(error.0.contains("avatar"), "{}", error.0);

    let mut derived = parse(&config()).expect("valid config");
    let mut bad = user("not-a-uuid", "David");
    bad.id = "not-a-uuid".to_string();
    let error = derived.bind_users(&[bad]).expect_err("must refuse");
    assert!(error.0.contains("UUIDv4"), "{}", error.0);
}

#[test]
fn guest_is_bound_under_the_session_root_and_never_the_default() {
    let mut derived = parse(&config()).expect("valid config");
    derived.bind_users(&[user(ID_A, "David")]).expect("users");
    derived.bind_guest().expect("guest");
    assert_eq!(derived.profiles.len(), 2);
    let guest = &derived.profiles[1];
    assert_eq!(guest.id, GUEST_PROFILE_ID);
    assert_eq!(guest.display_name, GUEST_DISPLAY_NAME);
    assert_eq!(
        guest.root,
        Path::new("/var/lib/nitropie/session/guest/00000000-0000-4000-8000-000000000000")
    );
    assert_eq!(
        guest.entry.home,
        "/var/lib/nitropie/session/guest/00000000-0000-4000-8000-000000000000/home"
    );
    let catalog: Value =
        serde_json::from_slice(&derived.catalog_json(ID_A, true, true).expect("catalog"))
            .expect("json");
    assert_eq!(catalog["default"], ID_A, "Guest is never the default");
    // Guest is bound for switching but never listed as a chooser entry: the
    // frontend renders it from allowGuestProfile and selects it with
    // select-guest.
    let entries = catalog["profiles"].as_array().expect("profiles");
    assert_eq!(entries.len(), 1);
    assert!(entries.iter().all(|entry| entry["id"] != GUEST_PROFILE_ID));
    let bundle: Value =
        serde_json::from_slice(&derived.settings_bundle_json().expect("bundle")).expect("json");
    assert_eq!(
        bundle["profiles"][1]["metadataSeed"]["displayName"],
        GUEST_DISPLAY_NAME
    );
    let guest_root = derived.guest_root();
    assert!(derived
        .planned_artifacts()
        .expect("templates")
        .iter()
        .any(|artifact| artifact.destination.starts_with(&guest_root)));
    // Guest needs a permanent profile to sit beside.
    let mut empty = parse(&config()).expect("valid config");
    assert!(empty.bind_guest().is_err());
}

#[test]
fn runtime_root_defaults_to_session_root_and_a_split_moves_only_the_three_paths() {
    let mut value = config();
    value["spec"]["runtimeRoot"] = json!("/var/lib/nitropie/runtime");
    let mut split = parse(&value).expect("valid split config");
    split
        .bind_users(&[user(ID_A, "David")])
        .expect("bind users");
    split.bind_guest().expect("guest");
    assert_eq!(split.runtime_root, Path::new("/var/lib/nitropie/runtime"));
    assert_eq!(
        split.guest_root(),
        Path::new("/var/lib/nitropie/runtime/guest")
    );
    assert_eq!(
        split.chooser_home(),
        Path::new("/var/lib/nitropie/runtime/chooser-home")
    );
    assert_eq!(
        split.switch_request_path(),
        Path::new("/var/lib/nitropie/runtime/switch-request.json")
    );
    let guest = split
        .profiles
        .iter()
        .find(|profile| profile.id == GUEST_PROFILE_ID)
        .expect("guest");
    assert_eq!(guest.root, split.guest_root().join(GUEST_PROFILE_ID));
    assert!(guest
        .entry
        .home
        .starts_with("/var/lib/nitropie/runtime/guest"));
    let permanent = split
        .profiles
        .iter()
        .find(|profile| profile.id != GUEST_PROFILE_ID)
        .expect("permanent");
    assert!(permanent.root.starts_with("/var/lib/nitropie/profiles"));
    assert!(split
        .runtime_catalog_path()
        .starts_with("/var/lib/nitropie/session"));
    assert!(split
        .settings_bundle_path()
        .starts_with("/var/lib/nitropie/session"));
    assert!(split
        .device_db_path()
        .starts_with("/var/lib/nitropie/session"));
    let directories = split.directories();
    assert!(directories
        .iter()
        .any(|(path, _)| path == &split.chooser_home()));
    assert!(!directories
        .iter()
        .any(|(path, _)| path == &split.session_root.join("chooser-home")));
    assert!(directories
        .iter()
        .all(|(path, _)| !path.starts_with("/var/lib/nitropie/runtime")
            || path == &split.chooser_home()
            || path.starts_with(split.guest_root())));

    let default = bound();
    assert_eq!(default.runtime_root, default.session_root);
    assert_eq!(
        default.guest_root(),
        Path::new("/var/lib/nitropie/session/guest")
    );
    assert_eq!(
        default.chooser_home(),
        Path::new("/var/lib/nitropie/session/chooser-home")
    );
    assert_eq!(
        default.switch_request_path(),
        Path::new("/var/lib/nitropie/session/switch-request.json")
    );
}

#[test]
fn runtime_root_may_equal_session_root_but_not_overlap_the_other_roots() {
    let mut equal = config();
    equal["spec"]["runtimeRoot"] = json!("/var/lib/nitropie/session");
    parse(&equal).expect("the runtime root may equal the session root");
    for runtime in [
        "/var/lib/nitropie/profiles/runtime",
        "/var/lib/nitropie/library/runtime",
        "/var/lib/nitropie/backups/runtime",
        "/var/lib/nitropie/backups",
        "/var/lib/nitropie",
    ] {
        let mut value = config();
        value["spec"]["runtimeRoot"] = json!(runtime);
        let error = parse(&value).expect_err("an overlapping runtime root must refuse");
        assert!(error.0.contains("must not overlap"), "{runtime}: {error:?}");
    }
    let mut empty = config();
    empty["spec"]["runtimeRoot"] = json!("");
    let error = parse(&empty).expect_err("an empty runtime root must refuse");
    assert!(error.0.contains("runtimeRoot"), "{error:?}");
}

#[test]
fn binding_twice_is_refused() {
    let mut derived = bound();
    let error = derived.bind_users(&[]).expect_err("must refuse");
    assert!(error.0.contains("already bound"), "{}", error.0);
}

#[test]
fn templates_expand_per_profile_and_refuse_escapes() {
    let derived = bound();
    let planned = derived.planned_artifacts().expect("planned");
    assert_eq!(planned.len(), 2);
    assert_eq!(
        planned[0].destination,
        Path::new("/var/lib/nitropie/profiles/11111111-1111-4111-8111-111111111111/home/ES-DE/custom_systems/es_systems.xml")
    );

    let mut value = config();
    value["spec"]["templates"][0]["path"] = json!("../outside");
    let error = parse(&value).expect_err("escape must refuse");
    assert!(error.0.contains("template path"), "{}", error.0);

    let mut value = config();
    value["spec"]["templates"][0]["root"] = json!("retroarch");
    let mut derived = parse(&value).expect("valid config");
    let error = derived
        .bind_users(&[user(ID_A, "David")])
        .expect_err("unknown root must refuse");
    assert!(error.0.contains("unknown template root"), "{}", error.0);
}

#[test]
fn a_template_cannot_replace_supervisor_owned_files() {
    let mut value = config();
    value["spec"]["templates"][0]["root"] = json!("appdata");
    value["spec"]["templates"][0]["path"] = json!("settings/es_settings.xml");
    let mut derived = parse(&value).expect("valid config");
    let error = derived
        .bind_users(&[user(ID_A, "David")])
        .expect_err("must refuse");
    assert!(error.0.contains("supervisor-owned"), "{}", error.0);
}

#[test]
fn rejects_wrong_api_version() {
    let mut value = config();
    value["apiVersion"] = json!("nitropie.sh/v1");
    let error = parse(&value).expect_err("must refuse");
    assert!(error.0.contains("apiVersion"));
}

#[test]
fn rejects_overlapping_roots() {
    let mut value = config();
    value["spec"]["sessionRoot"] = json!("/var/lib/nitropie/profiles/session");
    let error = parse(&value).expect_err("must refuse");
    assert!(error.0.contains("must not overlap"));
}

#[test]
fn rejects_duplicate_seed_and_policy_names() {
    let mut value = config();
    value["spec"]["seedDefaults"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "name": "Theme", "type": "string", "value": "other" }));
    let error = parse(&value).expect_err("duplicate seed must be refused");
    assert!(error.0.contains("seedDefaults"), "{}", error.0);

    let mut value = config();
    value["spec"]["settingsPolicy"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "name": "ShowQuitMenu", "type": "bool", "value": "false" }));
    let error = parse(&value).expect_err("duplicate policy must be refused");
    assert!(error.0.contains("settingsPolicy"), "{}", error.0);

    let mut value = config();
    value["spec"]["templates"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "source": "/opt/nitropie/other",
            "root": "appdata",
            "path": "custom_systems/es_systems.xml",
            "mode": 420
        }));
    let error = parse(&value).expect_err("duplicate template must be refused");
    assert!(error.0.contains("duplicate template"), "{}", error.0);
}

fn bundle_config() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/data/profile-config.bundle-fixture.json"
    ))
    .expect("fixture")
}

fn bundle_users() -> Vec<UserRow> {
    vec![
        user_with(ID_A, "David", "dog"),
        user_with(ID_B, "Second", "cat"),
    ]
}

fn bundle_derived() -> Derived {
    let mut derived = parse(&bundle_config()).expect("valid config");
    derived.bind_users(&bundle_users()).expect("bind users");
    derived
}

#[test]
fn settings_bundle_bytes_match_golden() {
    let derived = bundle_derived();
    let bytes = derived.settings_bundle_json().expect("bundle");
    let golden = include_bytes!("../../tests/data/profile-settings.golden.json");
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        String::from_utf8(golden.to_vec()).expect("utf-8")
    );
}

#[test]
fn catalog_carries_the_chooser_login_facts() {
    let mut derived = bundle_derived();
    derived.bind_guest().expect("guest");
    let bytes = derived.catalog_json(ID_A, true, false).expect("catalog");
    let value: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["allowGuestProfile"], json!(true));
    assert_eq!(value["allowSelfSignup"], json!(false));
    let profiles = value["profiles"].as_array().expect("profiles");
    assert_eq!(profiles.len(), 2, "Guest is never a catalog entry");
    for entry in profiles {
        assert_eq!(entry["role"], json!("user"));
        assert_eq!(entry["hasPasscode"], json!(false));
        assert_eq!(entry["requireForLogin"], json!(false));
        assert_eq!(entry["requireForKiosk"], json!(false));
        assert_eq!(entry["passcodeRequired"], json!(false));
        assert_eq!(entry["mustSetPassword"], json!(false));
        assert!(entry.get("passcode_hash").is_none());
    }
    assert_eq!(profiles[0]["displayName"], json!("David"));
    assert_eq!(profiles[0]["avatar"], json!("dog"));
    assert_eq!(profiles[1]["displayName"], json!("Second"));
    assert_eq!(profiles[1]["avatar"], json!("cat"));
}

#[test]
fn catalog_orders_by_recent_use_then_created_at() {
    let mut derived = bundle_derived();
    derived.bind_guest().expect("guest");
    let set = |derived: &mut Derived, id: &str, created: &str, seq: i64, used: Option<&str>| {
        let profile = derived
            .profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .expect("profile");
        profile.created_at = created.to_string();
        profile.last_used_seq = seq;
        profile.last_used_at = used.map(|value| value.to_string());
    };
    let order = |derived: &Derived| {
        let bytes = derived.catalog_json(ID_A, true, false).expect("catalog");
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        value["profiles"]
            .as_array()
            .expect("profiles")
            .iter()
            .map(|entry| entry["id"].as_str().expect("id").to_string())
            .collect::<Vec<_>>()
    };
    // Used profile sorts ahead of never-used profile.
    set(
        &mut derived,
        ID_A,
        "2026-01-01T00:00:00Z",
        1,
        Some("2026-02-01T00:00:00Z"),
    );
    set(&mut derived, ID_B, "2026-01-02T00:00:00Z", 0, None);
    assert_eq!(order(&derived), vec![ID_A.to_string(), ID_B.to_string()]);
    // Higher last_used_seq wins even within the same second (or across clock skew).
    set(
        &mut derived,
        ID_A,
        "2026-01-01T00:00:00Z",
        1,
        Some("2026-03-01T00:00:00Z"),
    );
    set(
        &mut derived,
        ID_B,
        "2026-01-02T00:00:00Z",
        2,
        Some("2026-03-01T00:00:00Z"),
    );
    assert_eq!(order(&derived), vec![ID_B.to_string(), ID_A.to_string()]);
    // Unused profiles (last_used_seq == 0) tie-break by oldest created_at first;
    // A is newer here, so created_at must reverse the catalog's input order.
    set(&mut derived, ID_A, "2026-01-03T00:00:00Z", 0, None);
    set(&mut derived, ID_B, "2026-01-02T00:00:00Z", 0, None);
    assert_eq!(order(&derived), vec![ID_B.to_string(), ID_A.to_string()]);
    assert!(
        !order(&derived).contains(&crate::domain::GUEST_PROFILE_ID.to_string()),
        "Guest is never a catalog entry"
    );
}

#[test]
fn catalog_reports_the_login_gate_per_user() {
    let mut users = bundle_users();
    users[0].role = "admin".to_string();
    users[0].require_for_login = true;
    users[0].must_set_password = true;
    users[1].require_for_login = true;
    users[1].require_for_kiosk = true;
    users[1].passcode_hash = Some("pbkdf2_sha256$100000$c2FsdA==$key".to_string());
    let mut derived = parse(&bundle_config()).expect("valid config");
    derived.bind_users(&users).expect("bind users");
    let value: Value =
        serde_json::from_slice(&derived.catalog_json(ID_A, true, true).expect("catalog"))
            .expect("json");
    // A first-login admin is not gated: the wizard runs after the launch.
    assert_eq!(value["profiles"][0]["role"], json!("admin"));
    assert_eq!(value["profiles"][0]["passcodeRequired"], json!(false));
    assert_eq!(value["profiles"][0]["mustSetPassword"], json!(true));
    // A user who must type the passcode at the chooser is gated.
    assert_eq!(value["profiles"][1]["role"], json!("user"));
    assert_eq!(value["profiles"][1]["passcodeRequired"], json!(true));
    assert_eq!(value["profiles"][1]["mustSetPassword"], json!(false));
    assert_eq!(value["profiles"][1]["hasPasscode"], json!(true));
    assert_eq!(value["profiles"][1]["requireForLogin"], json!(true));
    assert_eq!(value["profiles"][1]["requireForKiosk"], json!(true));
    assert_eq!(value["profiles"][0]["hasPasscode"], json!(false));
    // The catalog never carries the hash or a field derived from it.
    let bytes = serde_json::to_string(&value).expect("json");
    assert!(!bytes.contains("pbkdf2_sha256"), "{bytes}");
    assert!(!bytes.contains("c2FsdA"), "{bytes}");
}

#[test]
fn chooser_resources_exist_with_a_single_profile() {
    let mut config = bundle_config();
    config["spec"]["splashScreen"] = json!("/opt/nitropie/splash.svg");
    let mut derived = parse(&config).expect("valid config");
    derived
        .bind_users(&[user_with(ID_A, "David", "dog")])
        .expect("bind users");
    assert!(derived
        .directories()
        .iter()
        .any(|(path, _)| path.ends_with("chooser-home")));
    let links = derived.splash_links().expect("splash links");
    assert!(
        links
            .iter()
            .any(|(destination, _)| destination.to_string_lossy().contains("chooser-home")),
        "the chooser splash link must exist with one profile"
    );
}

#[test]
fn catalog_bytes_match_golden() {
    let derived = bundle_derived();
    let bytes = derived.catalog_json(ID_A, true, true).expect("catalog");
    let golden = include_bytes!("../../tests/data/catalog.golden.json");
    assert_eq!(
        String::from_utf8(bytes).expect("utf-8"),
        String::from_utf8(golden.to_vec()).expect("utf-8")
    );
}

#[test]
fn the_bundle_carries_the_invariants_and_drops_shadowed_seeds() {
    let derived = bundle_derived();
    let bytes = derived.settings_bundle_json().expect("bundle");
    let bundle: Value = serde_json::from_slice(&bytes).expect("json");
    let policy: Vec<&str> = bundle["policy"]
        .as_array()
        .expect("policy")
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        policy,
        vec![
            "UIMode",
            "ShowQuitMenu",
            "ROMDirectory",
            "MediaDirectory",
            "SplashScreenProgressBarColor"
        ]
    );
    assert_eq!(bundle["policy"][1]["value"], "true");
    let seed: Vec<&str> = bundle["profiles"][0]["settingsSeed"]
        .as_array()
        .expect("seed")
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert_eq!(seed, vec!["Theme", "ThemeVariant"]);
    assert_eq!(
        bundle["profiles"][0]["metadataSeed"]["displayName"],
        "David"
    );
    assert_eq!(
        bundle["profiles"][1]["metadataSeed"]["displayName"],
        "Second"
    );
}

#[test]
fn settings_bundle_path_is_under_session_root_and_outside_profiles() {
    let derived = bundle_derived();
    let path = derived.settings_bundle_path();
    assert!(path.starts_with(&derived.session_root));
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some(SETTINGS_BUNDLE_FILE)
    );
    for profile in &derived.profiles {
        assert!(!path.starts_with(&profile.entry.home), "{}", path.display());
        assert!(
            !path.starts_with(&profile.entry.appdata),
            "{}",
            path.display()
        );
    }
}

#[test]
#[ignore]
fn real_config_bundle() {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FixtureUser {
        id: String,
        display_name: String,
        avatar: String,
    }

    let config_path = std::env::var("NITROPIE_REAL_CONFIG").expect("NITROPIE_REAL_CONFIG");
    let out = std::env::var("NITROPIE_REAL_OUT").expect("NITROPIE_REAL_OUT");
    let raw = std::fs::read(&config_path).expect("read the real config");
    let mut derived = Derived::from_json(&raw).expect("the real config must be valid");
    // The ignored test exercises the real configuration with a
    // seeded fixture user set, because the real device owns its users.
    let raw_users = std::env::var("NITROPIE_REAL_USERS_JSON")
        .expect("NITROPIE_REAL_USERS_JSON must carry the fixture users");
    let users: Vec<FixtureUser> =
        serde_json::from_str(&raw_users).expect("the fixture users must be valid");
    assert!(
        !users.is_empty(),
        "the fixture must carry at least one user"
    );
    let rows: Vec<UserRow> = users
        .iter()
        .map(|user| UserRow {
            id: user.id.clone(),
            display_name: user.display_name.clone(),
            avatar_id: user.avatar.clone(),
            role: "user".to_string(),
            passcode_hash: None,
            require_for_login: false,
            require_for_kiosk: false,
            must_set_password: false,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            last_used_seq: 0,
            last_used_at: None,
        })
        .collect();
    derived.bind_users(&rows).expect("bind fixture users");
    let bundle = derived.settings_bundle_json().expect("bundle");
    let catalog = derived
        .catalog_json(&rows[0].id, true, true)
        .expect("catalog");
    std::fs::create_dir_all(&out).expect("create the output directory");
    std::fs::write(
        std::path::Path::new(&out).join(SETTINGS_BUNDLE_FILE),
        &bundle,
    )
    .expect("write the bundle");
    std::fs::write(std::path::Path::new(&out).join(CATALOG_FILE), &catalog)
        .expect("write the catalog");
}

#[test]
fn a_planned_profile_is_bound_from_the_local_layout_only() {
    let mut derived = parse(&config()).expect("valid config");
    let id = "aaa11111-1111-4111-8111-111111111111";
    let profile = derived
        .bind_planned_profile(id, "user", true)
        .expect("planned profile");
    assert_eq!(profile.root, derived.profiles_root.join(id));
    assert_eq!(
        profile.entry.home,
        derived
            .profiles_root
            .join(id)
            .join("home")
            .to_string_lossy()
    );
    assert!(profile.must_set_password);
    assert_eq!(derived.profiles.len(), 1);
    assert!(derived.bind_planned_profile(id, "user", false).is_err());

    let mut guest = parse(&config()).expect("valid config");
    let profile = guest
        .bind_planned_profile(GUEST_PROFILE_ID, "guest", false)
        .expect("guest");
    assert_eq!(profile.root, guest.guest_root().join(GUEST_PROFILE_ID));

    let mut bad = parse(&config()).expect("valid config");
    assert!(bad
        .bind_planned_profile("../escape", "user", false)
        .is_err());
    assert!(bad
        .bind_planned_profile("not-a-uuid", "user", false)
        .is_err());
}

#[test]
fn a_profile_config_without_display_has_no_cap_and_no_default_mode() {
    let derived = parse(&config()).expect("parse");
    assert_eq!(derived.display, crate::display::DisplayConfig::default());
}

#[test]
fn spec_display_carries_the_cap_and_the_default_mode_into_the_layout() {
    let mut value = config();
    value["spec"]["display"] = json!({
        "maxMode": { "width": 1920, "height": 1080 },
        "defaultMode": "1920x1080@59.94"
    });
    let derived = parse(&value).expect("parse");
    let cap = derived.display.max_mode.expect("cap");
    assert_eq!((cap.width, cap.height), (1920, 1080));
    assert_eq!(
        derived.display.default_mode.expect("default").to_string(),
        "1920x1080@59.94"
    );
    value["spec"]["display"] = json!({ "maxMode": null, "defaultMode": null });
    assert_eq!(
        parse(&value).expect("nulls").display,
        crate::display::DisplayConfig::default()
    );
}

#[test]
fn invalid_spec_display_is_rejected_at_parse_time() {
    let cases = [
        json!({ "maxMode": { "width": 0, "height": 1080 } }),
        json!({ "maxMode": { "width": 1920, "height": 0 } }),
        json!({ "maxMode": { "width": 1920 } }),
        json!({ "defaultMode": "1920x1080" }),
        json!({ "defaultMode": "preferred" }),
        json!({ "colorDepth": 24 }),
        json!("1920x1080"),
    ];
    for case in cases {
        let mut value = config();
        value["spec"]["display"] = case.clone();
        assert!(parse(&value).is_err(), "{case} must be rejected");
    }
}
