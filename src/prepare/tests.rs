use super::*;

#[test]
fn daemon_roots_accept_the_shared_session_group() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .expect("temp dir")
        .join(format!("nitropied-shared-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let session = root.join("session");
    let library = root.join("library");
    let profiles = root.join("profiles");
    for directory in [&session, &library, &profiles] {
        std::fs::create_dir_all(directory).expect("root");
    }
    let config = serde_json::json!({
        "apiVersion": "nitropie.sh/v1alpha1",
        "kind": "ProfileConfig",
        "metadata": {"name": "fixture-device"},
        "spec": {
            "libraryRoot": library,
            "profilesRoot": profiles,
            "sessionRoot": session,
            "backupRoot": root.join("backups"),
            "exec": ["/opt/nitropie/launcher"],
            "migratorExec": "/opt/nitropie/migrator/bin/es-de-migration",
            "settingsPolicy": [],
            "seedDefaults": [],
            "templates": []
        }
    });
    let derived = crate::config::Derived::from_json(&serde_json::to_vec(&config).expect("json"))
        .expect("valid config");
    let euid = sys::geteuid();
    let primary = sys::getegid();
    let shared = primary.wrapping_add(1);
    sys::SESSION_ROOT_GID.with(|slot| *slot.borrow_mut() = Some(shared));
    assert_eq!(
        check_daemon_roots(&derived, (euid, primary)).expect("shared group accepted"),
        shared
    );
    sys::SESSION_ROOT_GID.with(|slot| *slot.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn writable_containment_is_strict() {
    let root = Path::new("/profiles");
    assert!(strictly_within(root, Path::new("/profiles/a")));
    assert!(!strictly_within(root, root));
    assert!(!strictly_within(root, Path::new("/other/a")));
    assert!(containing_root(Path::new("/profiles/a"), &[root]).is_ok());
    assert!(containing_root(root, &[root]).is_err());
}

#[test]
fn run_derived_creates_no_phase1_files() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .expect("temp dir")
        .join(format!("zp212-nowrite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let profiles = root.join("profiles");
    let session = root.join("session");
    let library = root.join("library");
    for directory in [&profiles, &session, &library] {
        std::fs::create_dir_all(directory).expect("root");
    }
    let id = "aaa11111-1111-4111-8111-111111111111";
    let config = serde_json::json!({
        "apiVersion": "nitropie.sh/v1alpha1",
        "kind": "ProfileConfig",
        "metadata": {"name": "fixture-device"},
        "spec": {
            "libraryRoot": library,
            "profilesRoot": profiles,
            "sessionRoot": session,
            "backupRoot": root.join("backups"),
            "exec": ["/opt/nitropie/launcher"],
            "migratorExec": "/opt/nitropie/migrator/bin/es-de-migration",
            "settingsPolicy": [],
            "seedDefaults": [{"name": "Theme", "type": "string", "value": "linear"}],
            "templates": []
        }
    });
    let mut derived =
        crate::config::Derived::from_json(&serde_json::to_vec(&config).expect("json"))
            .expect("valid config");
    derived
        .bind_users(&[crate::device::UserRow {
            id: id.to_string(),
            display_name: "Profile".to_string(),
            avatar_id: "dog".to_string(),
            role: "user".to_string(),
            passcode_hash: None,
            require_for_login: false,
            require_for_kiosk: false,
            must_set_password: false,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            last_used_seq: 0,
            last_used_at: None,
        }])
        .expect("bind");
    let owner = (sys::geteuid(), sys::getegid());
    run_derived(&derived, owner).expect("prepare");
    let profile_dir = profiles.join(id);
    assert!(!profile_dir.join("profile.json").exists());
    assert!(!profile_dir
        .join("home/ES-DE/settings/es_settings.xml")
        .exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_template_token_is_materialized_with_the_profile_root() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .expect("temp dir")
        .join(format!("nitropie-template-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let profiles = root.join("profiles");
    let session = root.join("session");
    let library = root.join("library");
    let sources = root.join("sources");
    for directory in [&profiles, &session, &library, &sources] {
        std::fs::create_dir_all(directory).expect("root");
    }
    let id = "aaa11111-1111-4111-8111-111111111111";
    let template = sources.join("retroarch.cfg");
    std::fs::write(
        &template,
        b"screenshot_directory = \"@NITROPIE_PROFILE_ROOT@/home/saves/screenshots\"\n",
    )
    .expect("template");
    let static_source = sources.join("es_systems.xml");
    std::fs::write(&static_source, b"<systemList/>\n").expect("static");
    let config = serde_json::json!({
        "apiVersion": "nitropie.sh/v1alpha1",
        "kind": "ProfileConfig",
        "metadata": {"name": "fixture-device"},
        "spec": {
            "libraryRoot": library,
            "profilesRoot": profiles,
            "sessionRoot": session,
            "backupRoot": root.join("backups"),
            "exec": ["/opt/nitropie/launcher"],
            "migratorExec": "/opt/nitropie/migrator/bin/es-de-migration",
            "settingsPolicy": [],
            "seedDefaults": [],
            "templates": [
                {
                    "source": template,
                    "root": "xdgConfigHome",
                    "path": "retroarch/retroarch.cfg",
                    "mode": 420
                },
                {
                    "source": static_source,
                    "root": "appdata",
                    "path": "custom_systems/es_systems.xml",
                    "mode": 420
                }
            ]
        }
    });
    let mut derived =
        crate::config::Derived::from_json(&serde_json::to_vec(&config).expect("json"))
            .expect("valid config");
    derived
        .bind_users(&[crate::device::UserRow {
            id: id.to_string(),
            display_name: "Profile".to_string(),
            avatar_id: "dog".to_string(),
            role: "user".to_string(),
            passcode_hash: None,
            require_for_login: false,
            require_for_kiosk: false,
            must_set_password: false,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            last_used_seq: 0,
            last_used_at: None,
        }])
        .expect("bind");
    run_derived(&derived, (sys::geteuid(), sys::getegid())).expect("prepare");
    let materialized = profiles
        .join(id)
        .join("home/config/retroarch/retroarch.cfg");
    let text = std::fs::read_to_string(&materialized).expect("materialized template");
    let expected_root = profiles.join(id).to_string_lossy().to_string();
    assert!(
        text.contains(&format!("{expected_root}/home/saves/screenshots")),
        "{text}"
    );
    assert!(!text.contains("@NITROPIE_PROFILE_ROOT@"), "{text}");
    // A template without the token stays a link to the immutable store path.
    let linked = profiles
        .join(id)
        .join("home/ES-DE/custom_systems/es_systems.xml");
    let metadata = std::fs::symlink_metadata(&linked).expect("link metadata");
    assert!(metadata.file_type().is_symlink());
    assert_eq!(std::fs::read_link(&linked).expect("link"), static_source);
    let _ = std::fs::remove_dir_all(&root);
}
