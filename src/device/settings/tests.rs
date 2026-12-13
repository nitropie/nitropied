use super::*;
use crate::device::tests::{create_empty, passcode_users, scratch, seed, ADMIN_ID, NOW};
use serde_json::Value;

#[test]
fn factory_settings_and_revisions_are_seeded_consistently() {
    let root = scratch("seeds");
    let path = create_empty(&root);
    let device = Device::open(&path).expect("open");

    let privileged = device
        .settings(SCOPE_GLOBAL_PRIVILEGED)
        .expect("privileged settings");
    let names: Vec<&str> = privileged.iter().map(|row| row.key.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "AllowSelfSignup",
            "EnableGuestProfile",
            "GuestPasscodeHash",
            "GuestRequirePasscode"
        ]
    );
    let guest = privileged
        .iter()
        .find(|row| row.key == "GuestPasscodeHash")
        .expect("Guest hash");
    assert_eq!(guest.value_type, "string");
    assert!(passcode::verify(
        &guest.value_text,
        passcode::DEFAULT_GUEST_PASSCODE
    ));
    assert_eq!(guest.value_text, passcode::factory_guest_hash());

    let seeds = device.settings(SCOPE_DEFAULTS).expect("seed defaults");
    assert_eq!(seeds.len(), 1);
    assert_eq!(seeds[0].key, "Theme");
    assert_eq!(seeds[0].value_text, "linear");

    for scope in SCOPES {
        let head = device.head_revision(scope).expect("head");
        assert_eq!(head.scope, scope);
        assert_eq!(head.parent_id, None);
        assert_eq!(head.actor_id.as_deref(), Some("system"));
        assert_eq!(head.created_at, NOW);
        let snapshot: Value = serde_json::from_str(&head.snapshot).expect("snapshot json");
        let expected: BTreeMap<String, Value> = device
            .settings(scope)
            .expect("settings")
            .into_iter()
            .map(|row| {
                let mut entry =
                    serde_json::json!({"type": row.value_type, "value": row.value_text});
                if scope == SCOPE_DEFAULTS {
                    entry["enforced"] = serde_json::json!(row.enforced);
                }
                (row.key, entry)
            })
            .collect();
        let actual: BTreeMap<String, Value> =
            serde_json::from_value(snapshot).expect("snapshot map");
        assert_eq!(
            actual, expected,
            "the {scope} head snapshot must match its rows"
        );
    }
    assert_eq!(device.all_revisions().expect("revisions").len(), 3);
}

#[test]
fn device_settings_revisions_and_rollbacks_cover_all_scopes() {
    let root = scratch("device-settings");
    let path = Device::path_for(&root);
    Device::create(
        &path,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    )
    .expect("create");
    let mut device = Device::open(&path).expect("open");

    let unprivileged = [SettingValue {
        name: "DisplayBrightness".to_string(),
        kind: "int".to_string(),
        value: "50".to_string(),
    }];
    let first = device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_UNPRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &unprivileged,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Set brightness",
            },
            NOW,
        )
        .expect("update unprivileged")
        .expect("revision");
    assert_eq!(first.scope, SCOPE_GLOBAL_UNPRIVILEGED);
    assert_eq!(first.actor_id.as_deref(), Some(ADMIN_ID));
    assert!(first.snapshot.contains("DisplayBrightness"));

    // A replay of the same state creates no revision.
    assert!(device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_UNPRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &unprivileged,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Set brightness again",
            },
            NOW,
        )
        .expect("no-op")
        .is_none());

    let brighter = [SettingValue {
        name: "DisplayBrightness".to_string(),
        kind: "int".to_string(),
        value: "80".to_string(),
    }];
    let second = device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_UNPRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &brighter,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Raise brightness",
            },
            NOW,
        )
        .expect("update again")
        .expect("revision");
    let rollback = device
        .rollback_device_settings(ADMIN_ID, SCOPE_GLOBAL_UNPRIVILEGED, first.id, None, NOW)
        .expect("rollback unprivileged");
    assert_eq!(rollback.parent_id, Some(second.id));
    assert_eq!(
        rollback.summary,
        format!("rollback to revision {}", first.id)
    );
    let settings = device.settings(SCOPE_GLOBAL_UNPRIVILEGED).expect("read");
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0].value_text, "50");

    // Privileged settings include the hashed Guest passcode.
    let privileged = [SettingValue {
        name: "EnableGuestProfile".to_string(),
        kind: "bool".to_string(),
        value: "false".to_string(),
    }];
    let privileged_head = device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &privileged,
                unset_keys: &[],
                guest_passcode: Some("654321"),
                summary: "Lock Guest",
            },
            NOW,
        )
        .expect("privileged update")
        .expect("revision");
    let rows = device.settings(SCOPE_GLOBAL_PRIVILEGED).expect("read");
    let guest_hash = rows
        .iter()
        .find(|row| row.key == "GuestPasscodeHash")
        .expect("guest hash")
        .value_text
        .clone();
    assert!(passcode::verify(&guest_hash, "654321"));
    assert!(!passcode::verify(&guest_hash, "1122343465"));
    assert_eq!(
        rows.iter()
            .find(|row| row.key == "EnableGuestProfile")
            .expect("allow guest")
            .value_text,
        "false"
    );

    // Rollback to the factory privileged head restores the defaults.
    let factory = device.head_revision(SCOPE_GLOBAL_PRIVILEGED).expect("head");
    let _ = factory;
    let initial = device
        .all_revisions()
        .expect("revisions")
        .into_iter()
        .find(|revision| revision.scope == SCOPE_GLOBAL_PRIVILEGED && revision.parent_id.is_none())
        .expect("factory revision");
    let restored = device
        .rollback_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            initial.id,
            Some("Restore factory"),
            NOW,
        )
        .expect("rollback privileged");
    assert_eq!(restored.summary, "Restore factory");
    let rows = device.settings(SCOPE_GLOBAL_PRIVILEGED).expect("read");
    assert_eq!(
        rows.iter()
            .find(|row| row.key == "EnableGuestProfile")
            .expect("allow guest")
            .value_text,
        "true"
    );
    assert!(passcode::verify(
        &rows
            .iter()
            .find(|row| row.key == "GuestPasscodeHash")
            .expect("guest hash")
            .value_text,
        "1122343465"
    ));

    // Seed defaults are versioned individually and roll back.
    let seed_update = [seed("Theme", "string", "dark")];
    let seed_revision = device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_DEFAULTS,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &seed_update,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Dark profile seed",
            },
            NOW,
        )
        .expect("seed update")
        .expect("revision");
    assert_eq!(seed_revision.scope, SCOPE_DEFAULTS);
    let seed_head = device
        .all_revisions()
        .expect("revisions")
        .into_iter()
        .find(|revision| revision.scope == SCOPE_DEFAULTS && revision.parent_id.is_none())
        .expect("factory seed");
    device
        .rollback_device_settings(ADMIN_ID, SCOPE_DEFAULTS, seed_head.id, None, NOW)
        .expect("rollback seed");
    assert_eq!(
        device
            .settings(SCOPE_DEFAULTS)
            .expect("read")
            .into_iter()
            .find(|row| row.key == "Theme")
            .expect("theme")
            .value_text,
        "linear"
    );

    // Cross-scope and missing targets are refused.
    let cross = device.rollback_device_settings(
        ADMIN_ID,
        SCOPE_GLOBAL_UNPRIVILEGED,
        seed_head.id,
        None,
        NOW,
    );
    assert!(cross.expect_err("cross-scope").0.contains("belongs to"));
    assert!(device
        .rollback_device_settings(ADMIN_ID, SCOPE_GLOBAL_UNPRIVILEGED, 999999, None, NOW)
        .is_err());
    assert!(privileged_head.parent_id.is_some());
}

#[test]
fn device_settings_refuse_invariants_privileged_misuse_and_required_unsets() {
    let root = scratch("device-settings-refusals");
    let path = Device::path_for(&root);
    Device::create(
        &path,
        &[seed("Theme", "string", "linear")],
        &passcode_users(),
        NOW,
    )
    .expect("create");
    let mut device = Device::open(&path).expect("open");

    let invariant = [seed("ROMDirectory", "string", "/roms")];
    assert!(device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_UNPRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &invariant,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Policy override",
            },
            NOW,
        )
        .expect_err("invariant")
        .0
        .contains("invariant"));

    let privileged_in_unprivileged = [seed("EnableGuestProfile", "bool", "false")];
    assert!(device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_UNPRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &privileged_in_unprivileged,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Cross scope",
            },
            NOW,
        )
        .expect_err("privileged key")
        .0
        .contains("not valid for global_unprivileged"));

    let raw_hash = [seed(
        "GuestPasscodeHash",
        "string",
        "pbkdf2_sha256$100000$c2FsdA==$key",
    )];
    assert!(device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &raw_hash,
                unset_keys: &[],
                guest_passcode: None,
                summary: "Raw hash",
            },
            NOW,
        )
        .expect_err("raw hash")
        .0
        .contains("not a writable privileged key"));

    assert!(device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &[],
                unset_keys: &["GuestRequirePasscode".to_string()],
                guest_passcode: None,
                summary: "Unset required",
            },
            NOW,
        )
        .expect_err("required unset")
        .0
        .contains("cannot be unset"));

    assert!(device
        .update_device_settings(
            ADMIN_ID,
            SCOPE_GLOBAL_PRIVILEGED,
            &DeviceSettingsUpdate {
                enforced: None,
                settings: &[],
                unset_keys: &[],
                guest_passcode: Some("12345"),
                summary: "Short guest passcode",
            },
            NOW,
        )
        .expect_err("short passcode")
        .0
        .contains("6..=64"));
}
