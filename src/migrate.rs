//! The per-profile migration hook.
//!
//! Under the session's exclusive lock, after the runtime catalog and the
//! settings bundle are written, every declared profile without a profile.db is
//! migrated by the configured migration tool. The tool prepares; this hook
//! publishes with a no-replace rename. Every function here is safe Rust except
//! the syscall wrappers in `sys`.

use crate::config::{Derived, DerivedProfile};
use crate::error::Refusal;
use crate::sys;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The migration tool must finish within this budget; a timeout is killed and
/// treated exactly like a crash.
pub const MIGRATION_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
pub const EVIDENCE_RETENTION_DAYS: u64 = 30;
pub const EVIDENCE_KEEP: usize = 3;
pub const STAGING_NAME: &str = ".profile-db-staging";
pub const REQUEST_NAME: &str = "request.json";
const DATABASE_NAME: &str = "profile.db";
const EVIDENCE_PREFIX: &str = ".profile-db-failed-";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationFailure {
    pub profile_id: String,
    pub reason: String,
}

/// The request document the CLI reads from its staging directory.
pub fn request_json(
    derived: &Derived,
    profile: &DerivedProfile,
    bundle: &Path,
    created_at: &str,
) -> Vec<u8> {
    let database = profile.root.join(DATABASE_NAME);
    let profiles_root = profile
        .root
        .parent()
        .unwrap_or(&derived.profiles_root)
        .to_string_lossy()
        .to_string();
    let value = serde_json::json!({
        "schema": "nitropie.profile-db-request",
        "version": 1,
        "profileId": profile.id,
        "profilesRoot": profiles_root,
        "metadataPath": profile.entry.metadata,
        "appdataPath": profile.entry.appdata,
        "databasePath": database.to_string_lossy(),
        "bundlePath": bundle.to_string_lossy(),
        "createdAt": created_at,
    });
    let mut bytes = serde_json::to_vec(&value).expect("a request of strings cannot fail");
    bytes.push(b'\n');
    bytes
}

/// `YYYYMMDDTHHMMSSZ` from the stored `YYYY-MM-DDTHH:MM:SSZ` form.
pub fn compact_timestamp(iso: &str) -> String {
    iso.chars().filter(|c| *c != '-' && *c != ':').collect()
}

pub fn evidence_name(iso: &str, interrupted: bool) -> String {
    format!(
        "{EVIDENCE_PREFIX}{}{}",
        compact_timestamp(iso),
        if interrupted { "-interrupted" } else { "" }
    )
}

/// The UTC timestamp the session uses, in the CLI's accepted form.
pub fn iso_from_epoch(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// The timestamp part of an evidence directory name, as a sortable string.
fn evidence_timestamp(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(EVIDENCE_PREFIX)?;
    let stamp = rest.get(..16)?;
    if !stamp
        .chars()
        .enumerate()
        .all(|(index, character)| match index {
            8 => character == 'T',
            15 => character == 'Z',
            _ => character.is_ascii_digit(),
        })
    {
        return None;
    }
    let suffix = &rest[16..];
    if suffix.is_empty() || suffix == "-interrupted" {
        Some(stamp)
    } else {
        None
    }
}

/// Evidence cleanup owned by the caller, at every preparation (zp2.4a §1.8):
/// a leftover staging directory becomes an `-interrupted` evidence directory,
/// evidence older than 30 days is removed, then all but the newest three.
pub fn cleanup_evidence(profile_dir: &Path, now_epoch: u64) -> Result<(), Refusal> {
    let staging = profile_dir.join(STAGING_NAME);
    if sys::lstat(&staging).is_ok() {
        let interrupted = profile_dir.join(evidence_name(&iso_from_epoch(now_epoch), true));
        fs::rename(&staging, &interrupted).map_err(|err| {
            Refusal(format!(
                "cannot preserve the interrupted staging directory {}: {err}",
                staging.display()
            ))
        })?;
    }

    let cutoff = compact_timestamp(&iso_from_epoch(
        now_epoch.saturating_sub(EVIDENCE_RETENTION_DAYS * 86_400),
    ));
    let entries = match fs::read_dir(profile_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(Refusal(format!(
                "cannot list {}: {err}",
                profile_dir.display()
            )))
        }
    };
    let mut evidence: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| Refusal(format!("cannot list evidence: {err}")))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(stamp) = evidence_timestamp(name) else {
            continue;
        };
        evidence.push((stamp.to_string(), entry.path()));
    }
    evidence.sort();

    // Older than the retention window.
    let mut kept: Vec<(String, PathBuf)> = Vec::new();
    for (stamp, path) in evidence {
        if stamp.as_str() < cutoff.as_str() {
            remove_evidence(&path)?;
        } else {
            kept.push((stamp, path));
        }
    }
    // Beyond the newest three.
    while kept.len() > EVIDENCE_KEEP {
        let (_, path) = kept.remove(0);
        remove_evidence(&path)?;
    }
    Ok(())
}

fn remove_evidence(path: &Path) -> Result<(), Refusal> {
    fs::remove_dir_all(path)
        .map_err(|err| Refusal(format!("cannot remove evidence {}: {err}", path.display())))
}

/// Migrates every declared profile that has no profile.db yet. A failure is
/// isolated to its profile and returned; a missing bundle fails closed for the
/// whole preparation (no migration runs).
pub fn migrate_profiles(
    derived: &Derived,
    bundle: &Path,
    now_epoch: u64,
) -> Result<Vec<MigrationFailure>, Refusal> {
    match sys::lstat(bundle) {
        Ok(stat) if sys::is_regular(stat.st_mode) => {}
        Ok(_) => {
            return Err(Refusal(
                "the runtime settings bundle is not a regular file; no profile migration runs"
                    .into(),
            ))
        }
        Err(_) => {
            return Err(Refusal(
                "the runtime settings bundle is missing; no profile migration runs".into(),
            ))
        }
    }

    let created_at = iso_from_epoch(now_epoch);
    let mut failures = Vec::new();
    for profile in &derived.profiles {
        let profile_dir = derived.profile_root(profile);
        if sys::lstat(&profile_dir.join(DATABASE_NAME)).is_ok() {
            // Idempotent: a present database is never migrated again.
            continue;
        }
        cleanup_evidence(&profile_dir, now_epoch)?;
        if let Err(reason) = migrate_one(derived, profile, bundle, &created_at, now_epoch) {
            failures.push(MigrationFailure {
                profile_id: profile.id.clone(),
                reason,
            });
        }
    }
    Ok(failures)
}

fn migrate_one(
    derived: &Derived,
    profile: &DerivedProfile,
    bundle: &Path,
    created_at: &str,
    now_epoch: u64,
) -> Result<(), String> {
    let profile_dir = derived.profile_root(profile);
    let staging = profile_dir.join(STAGING_NAME);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|err| format!("cannot create the staging directory: {err}"))?;
    let staging_fd = sys::open_dir_no_follow(&staging)
        .map_err(|err| format!("cannot open the staging directory: {err}"))?;
    let profile_fd = match sys::open_dir_no_follow(&profile_dir) {
        Ok(fd) => fd,
        Err(err) => {
            close(staging_fd);
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("cannot open the profile directory: {err}"));
        }
    };

    let request = request_json(derived, profile, bundle, created_at);
    if let Err(err) = write_request(&staging, &request) {
        close(staging_fd);
        close(profile_fd);
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    let outcome = run_migrator(&derived.migrator_exec, staging_fd);
    // The descriptor is close-on-exec again for every later child.
    let _ = sys::set_cloexec(staging_fd, true);
    let result = outcome.and_then(|()| publish(&staging, staging_fd, profile_fd));
    close(staging_fd);
    close(profile_fd);

    match result {
        Ok(()) => {
            let _ = fs::remove_dir_all(&staging);
            let _ = remove_profile_evidence(&profile_dir);
            Ok(())
        }
        Err(reason) => {
            let evidence = profile_dir.join(evidence_name(&iso_from_epoch(now_epoch), false));
            let preserved = if staging.exists() {
                match fs::rename(&staging, &evidence) {
                    Ok(()) => format!("; staging preserved as {}", evidence.display()),
                    Err(err) => format!("; the staging directory could not be preserved: {err}"),
                }
            } else {
                String::new()
            };
            Err(format!("{reason}{preserved}"))
        }
    }
}

fn close(fd: RawFd) {
    sys::close(fd);
}

fn write_request(staging: &Path, request: &[u8]) -> Result<(), String> {
    let path = staging.join(REQUEST_NAME);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options
        .open(&path)
        .map_err(|err| format!("cannot create the request: {err}"))?;
    io::Write::write_all(&mut file, request)
        .map_err(|err| format!("cannot write the request: {err}"))?;
    file.sync_all()
        .map_err(|err| format!("cannot sync the request: {err}"))
}

fn run_migrator(exec: &str, staging_fd: RawFd) -> Result<(), String> {
    sys::set_cloexec(staging_fd, false)
        .map_err(|err| format!("cannot pass the staging descriptor: {err}"))?;
    let mut child = match Command::new(exec)
        .arg("profile-db")
        .arg("--staging-fd")
        .arg(staging_fd.to_string())
        .arg("--request")
        .arg(REQUEST_NAME)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            let _ = sys::set_cloexec(staging_fd, true);
            return Err(format!("cannot start the migration tool: {err}"));
        }
    };
    let deadline = Instant::now() + MIGRATION_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!(
                        "the migration tool exited with {}",
                        status
                            .code()
                            .map(|code| code.to_string())
                            .unwrap_or_else(|| "a signal".to_string())
                    ))
                }
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            Ok(None) => {
                let _ = sys::kill(child.id() as i32, libc::SIGKILL);
                let _ = child.wait();
                return Err(format!(
                    "the migration tool timed out after {}s",
                    MIGRATION_TIMEOUT.as_secs()
                ));
            }
            Err(err) => {
                let _ = sys::kill(child.id() as i32, libc::SIGKILL);
                let _ = child.wait();
                return Err(format!("cannot wait for the migration tool: {err}"));
            }
        }
    }
}

fn publish(staging: &Path, staging_fd: RawFd, profile_fd: RawFd) -> Result<(), String> {
    let database = staging.join(DATABASE_NAME);
    let fd = sys::open_read_no_follow(&database)
        .map_err(|err| format!("the migration tool wrote no profile.db: {err}"))?;
    let stat = sys::fstat(fd);
    close(fd);
    let stat = stat.map_err(|err| format!("cannot inspect profile.db: {err}"))?;
    if !sys::is_regular(stat.st_mode) {
        return Err("the staged profile.db is not a regular file".into());
    }
    if stat.st_mode & 0o777 != 0o600 {
        return Err(format!(
            "the staged profile.db has mode {:o}, expected 600",
            stat.st_mode & 0o777
        ));
    }
    if stat.st_uid != sys::geteuid() {
        return Err("the staged profile.db is not owned by the session user".into());
    }
    for sidecar in ["profile.db-wal", "profile.db-shm", "profile.db-journal"] {
        if sys::lstat(&staging.join(sidecar)).is_ok() {
            return Err(format!("the staged profile.db has a {sidecar} sidecar"));
        }
    }
    sys::rename_noreplace(staging_fd, DATABASE_NAME, profile_fd, DATABASE_NAME)
        .map_err(|err| format!("cannot publish profile.db without replacing: {err}"))?;
    sys::fsync(profile_fd).map_err(|err| format!("cannot sync the profile directory: {err}"))
}

fn remove_profile_evidence(profile_dir: &Path) -> Result<(), Refusal> {
    let entries = match fs::read_dir(profile_dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name) = name.to_str() {
            if evidence_timestamp(name).is_some() {
                fs::remove_dir_all(entry.path()).map_err(|err| {
                    Refusal(format!(
                        "cannot remove evidence {}: {err}",
                        entry.path().display()
                    ))
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Derived;
    use std::path::PathBuf;

    fn config_json(migrator: &str, root: &Path) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "apiVersion": "nitropie.sh/v1alpha1",
            "kind": "ProfileConfig",
            "metadata": {"name": "fixture-device"},
            "spec": {
                "libraryRoot": root.join("library").to_string_lossy(),
                "profilesRoot": root.join("profiles").to_string_lossy(),
                "sessionRoot": root.join("session").to_string_lossy(),
                "backupRoot": root.join("backups").to_string_lossy(),
                "exec": ["/opt/nitropie/launcher"],
                "migratorExec": migrator,
                "settingsPolicy": [],
                "seedDefaults": [],
                "templates": []
            }
        }))
        .expect("json")
    }

    fn derived(profile_ids: &[&str], migrator: &str, root: &Path) -> Derived {
        let mut derived = Derived::from_json(&config_json(migrator, root)).expect("valid config");
        let users: Vec<crate::device::UserRow> = profile_ids
            .iter()
            .map(|id| crate::device::UserRow {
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
            })
            .collect();
        derived.bind_users(&users).expect("bind users");
        derived
    }

    fn temp_dir(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("zp212-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("temp dir");
        root
    }

    #[test]
    fn request_bytes_are_exact() {
        let root = temp_dir("request");
        let derived = derived(
            &["aaa11111-1111-4111-8111-111111111111"],
            "/opt/nitropie/mig",
            &root,
        );
        let profile = &derived.profiles[0];
        let bundle = root.join("session/profile-settings.json");
        let bytes = request_json(&derived, profile, &bundle, "2026-12-01T08:00:00Z");
        let text = String::from_utf8(bytes).expect("utf-8");
        let profile_dir = root.join("profiles/aaa11111-1111-4111-8111-111111111111");
        let expected = format!(
            concat!(
                "{{\"appdataPath\":\"{}\",",
                "\"bundlePath\":\"{}\",",
                "\"createdAt\":\"2026-12-01T08:00:00Z\",",
                "\"databasePath\":\"{}\",",
                "\"metadataPath\":\"{}\",",
                "\"profileId\":\"aaa11111-1111-4111-8111-111111111111\",",
                "\"profilesRoot\":\"{}\",",
                "\"schema\":\"nitropie.profile-db-request\",",
                "\"version\":1}}\n"
            ),
            root.join("profiles/aaa11111-1111-4111-8111-111111111111/home/ES-DE")
                .display(),
            bundle.display(),
            profile_dir.join("profile.db").display(),
            profile_dir.join("profile.json").display(),
            root.join("profiles").display()
        );
        assert_eq!(text, expected);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn evidence_names_are_compact_and_sortable() {
        assert_eq!(
            compact_timestamp("2026-12-01T08:09:10Z"),
            "20261201T080910Z"
        );
        assert_eq!(
            evidence_name("2026-12-01T08:09:10Z", false),
            ".profile-db-failed-20261201T080910Z"
        );
        assert_eq!(
            evidence_name("2026-12-01T08:09:10Z", true),
            ".profile-db-failed-20261201T080910Z-interrupted"
        );
        assert!(evidence_timestamp(".profile-db-failed-20261201T080910Z").is_some());
        assert!(evidence_timestamp(".profile-db-failed-20261201T080910Z-interrupted").is_some());
        assert!(evidence_timestamp(".profile-db-staging").is_none());
    }

    #[test]
    fn cleanup_preserves_staging_and_keeps_the_newest_three() {
        let root = temp_dir("cleanup");
        let now = 1_790_000_000u64;
        let staging = root.join(STAGING_NAME);
        fs::create_dir(&staging).expect("staging");
        // Three recent evidence directories and one old one.
        for name in [
            evidence_name(&iso_from_epoch(now - 10), false),
            evidence_name(&iso_from_epoch(now - 20), false),
            evidence_name(&iso_from_epoch(now - 30), false),
            evidence_name(&iso_from_epoch(now - 40), true),
        ] {
            fs::create_dir(root.join(name)).expect("evidence");
        }
        let old = evidence_name(&iso_from_epoch(now - 31 * 86_400), false);
        fs::create_dir(root.join(&old)).expect("old evidence");
        cleanup_evidence(&root, now).expect("cleanup");
        let names: Vec<String> = fs::read_dir(&root)
            .expect("list")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert!(!names.iter().any(|name| name == STAGING_NAME));
        assert!(names.iter().any(|name| name.ends_with("-interrupted")));
        assert!(!names.contains(&old));
        let evidence = names
            .iter()
            .filter(|name| evidence_timestamp(name).is_some())
            .count();
        assert_eq!(evidence, EVIDENCE_KEEP);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_bundle_fails_closed() {
        let root = temp_dir("bundle");
        let derived = derived(
            &["aaa11111-1111-4111-8111-111111111111"],
            "/opt/nitropie/mig",
            &root,
        );
        let error = migrate_profiles(&derived, &root.join("absent.json"), 1_790_000_000)
            .expect_err("missing bundle must fail closed");
        assert!(format!("{error}").contains("bundle"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_existing_database_is_never_migrated_again() {
        let root = temp_dir("idempotent");
        let id = "aaa11111-1111-4111-8111-111111111111";
        let derived = derived(&[id], "/nonexistent/migrator", &root);
        let profile_dir = root.join("profiles").join(id);
        fs::create_dir_all(&profile_dir).expect("profile dir");
        fs::write(profile_dir.join(DATABASE_NAME), b"existing").expect("db");
        let bundle = root.join("bundle.json");
        fs::write(&bundle, b"{}").expect("bundle");
        let failures = migrate_profiles(&derived, &bundle, 1_790_000_000).expect("hook");
        assert!(failures.is_empty());
        assert_eq!(
            fs::read(profile_dir.join(DATABASE_NAME)).expect("db"),
            b"existing"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    fn fake_migrator(root: &Path, body: &str) -> String {
        let path = root.join("fake-migrator");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("script");
        let mut permissions = fs::metadata(&path).expect("meta").permissions();
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).expect("chmod");
        path.to_string_lossy().to_string()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publish_refuses_to_replace_an_existing_database() {
        let root = temp_dir("noreplace");
        let id = "aaa11111-1111-4111-8111-111111111111";
        let profile_dir = root.join("profiles").join(id);
        fs::create_dir_all(&profile_dir).expect("profile dir");
        fs::write(profile_dir.join(DATABASE_NAME), b"old").expect("old db");
        // The hook never calls publish when the target exists (idempotent skip), so this unit
        // test exercises the publish rule directly: a staged database must not replace one.
        let staging = profile_dir.join(STAGING_NAME);
        fs::create_dir(&staging).expect("staging");
        fs::write(staging.join(DATABASE_NAME), b"new").expect("new db");
        let mut permissions = fs::metadata(staging.join(DATABASE_NAME))
            .expect("meta")
            .permissions();
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o600);
        fs::set_permissions(staging.join(DATABASE_NAME), permissions).expect("chmod");
        let staging_fd = sys::open_dir_no_follow(&staging).expect("staging fd");
        let profile_fd = sys::open_dir_no_follow(&profile_dir).expect("profile fd");
        let error = publish(&staging, staging_fd, profile_fd).expect_err("must refuse");
        close(staging_fd);
        close(profile_fd);
        assert!(error.contains("without replacing"), "{error}");
        assert_eq!(
            fs::read(profile_dir.join(DATABASE_NAME)).expect("db"),
            b"old"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_failed_profile_does_not_stop_another() {
        let root = temp_dir("isolation");
        let first = "aaa11111-1111-4111-8111-111111111111";
        let second = "bbb35f7a-a579-4721-8510-2f777c27225a";
        // The script refuses the first profile and writes a database for the second.
        let script = "if grep -q \"aaa11111-1111-4111-8111-111111111111\" /proc/self/fd/$3/request.json; then exit 2; fi\nprintf 'sqlite' > /proc/self/fd/$3/profile.db\nchmod 600 /proc/self/fd/$3/profile.db\nexit 0";
        let migrator = fake_migrator(&root, script);
        let derived = derived(&[first, second], &migrator, &root);
        // prepare::run_derived creates the profile directories before the hook runs.
        for id in [first, second] {
            fs::create_dir_all(root.join("profiles").join(id)).expect("profile dir");
        }
        let bundle = root.join("bundle.json");
        fs::write(&bundle, b"{}").expect("bundle");
        let failures = migrate_profiles(&derived, &bundle, 1_790_000_000).expect("hook");
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].profile_id, first);
        assert!(root
            .join("profiles")
            .join(second)
            .join(DATABASE_NAME)
            .is_file());
        assert!(!root
            .join("profiles")
            .join(first)
            .join(DATABASE_NAME)
            .exists());
        assert!(root
            .join("profiles")
            .join(first)
            .read_dir()
            .expect("dir")
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(EVIDENCE_PREFIX)));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_bundle_fails_closed() {
        let root = temp_dir("bundle-dir");
        let derived = derived(
            &["aaa11111-1111-4111-8111-111111111111"],
            "/opt/nitropie/mig",
            &root,
        );
        let bundle = root.join("bundle-dir");
        fs::create_dir(&bundle).expect("dir");
        let error = migrate_profiles(&derived, &bundle, 1_790_000_000).expect_err("closed");
        assert!(format!("{error}").contains("bundle"));
        let _ = fs::remove_dir_all(&root);
    }
}
