//! Factory-wipe ownership and confined removal.

use crate::error::Refusal;
use crate::layout::{CATALOG_FILE, LAST_FILE, NOTICE_FILE, SETTINGS_BUNDLE_FILE};
use crate::protocol;
use std::path::{Path, PathBuf};

pub struct WipePlan {
    pub daemon: Vec<PathBuf>,
    pub runner: Vec<PathBuf>,
}

pub fn factory_plan(
    session_root: &Path,
    runtime_root: &Path,
    profiles_root: &Path,
    backup_root: &Path,
) -> Result<WipePlan, Refusal> {
    Ok(WipePlan {
        daemon: daemon_paths(session_root)?,
        runner: runner_paths(runtime_root, profiles_root, backup_root)?,
    })
}

pub fn daemon_paths(session_root: &Path) -> Result<Vec<PathBuf>, Refusal> {
    let mut paths = Vec::new();
    for entry in read_entries(session_root)? {
        let name = entry
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.starts_with("device.db.v") && name.ends_with("-backup") {
            paths.push(entry);
        }
    }
    for name in [LAST_FILE, NOTICE_FILE, CATALOG_FILE, SETTINGS_BUNDLE_FILE] {
        let path = session_root.join(name);
        if path.exists() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

pub fn runner_paths(
    runtime_root: &Path,
    profiles_root: &Path,
    backup_root: &Path,
) -> Result<Vec<PathBuf>, Refusal> {
    let mut paths = read_entries(profiles_root)?;
    for path in [
        runtime_root.join("guest"),
        protocol::request_path(runtime_root),
    ] {
        if path.exists() {
            paths.push(path);
        }
    }
    paths.extend(read_entries(backup_root)?);
    paths.sort();
    Ok(paths)
}

fn read_entries(root: &Path) -> Result<Vec<PathBuf>, Refusal> {
    match std::fs::read_dir(root) {
        Ok(entries) => {
            let mut paths = Vec::new();
            for entry in entries {
                let entry = entry
                    .map_err(|err| Refusal(format!("cannot list {}: {err}", root.display())))?;
                paths.push(entry.path());
            }
            paths.sort();
            Ok(paths)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(Refusal(format!("cannot list {}: {err}", root.display()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("nitropied-wipe-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        root
    }

    #[test]
    fn runner_and_daemon_paths_follow_ownership() {
        let root = scratch("plan");
        let session = root.join("session");
        let profiles = root.join("profiles");
        let runtime = root.join("runtime");
        let backups = root.join("backups");
        for path in [&session, &profiles, &runtime, &backups] {
            std::fs::create_dir_all(path).expect("root");
        }
        std::fs::create_dir_all(profiles.join("p1")).expect("profile");
        std::fs::create_dir_all(runtime.join("guest")).expect("guest");
        std::fs::write(runtime.join("switch-request.json"), b"{}").expect("request");
        std::fs::create_dir_all(backups.join("b1")).expect("backup");
        std::fs::write(session.join("device.db.v3-backup"), b"backup").expect("db backup");
        std::fs::write(session.join("last-profile.json"), b"{}").expect("last");
        std::fs::write(session.join("profiles.json"), b"{}").expect("catalog");
        std::fs::write(session.join("device.db"), b"db").expect("db");

        let plan = factory_plan(&session, &runtime, &profiles, &backups).expect("factory plan");
        assert!(plan.runner.contains(&profiles.join("p1")));
        assert!(plan.runner.contains(&runtime.join("guest")));
        assert!(plan.runner.contains(&runtime.join("switch-request.json")));
        assert!(plan.runner.contains(&backups.join("b1")));
        assert!(plan.daemon.contains(&session.join("device.db.v3-backup")));
        assert!(plan.daemon.contains(&session.join("last-profile.json")));
        assert!(plan.daemon.contains(&session.join("profiles.json")));
        assert!(!plan.daemon.contains(&session.join("device.db")));
        assert!(!plan.runner.contains(&session.join("device.db")));
        assert!(plan.daemon.iter().all(|path| path.starts_with(&session)));
        assert!(plan.runner.iter().all(|path| {
            path.starts_with(&profiles) || path.starts_with(&runtime) || path.starts_with(&backups)
        }));
        for path in &plan.daemon {
            assert!(
                !plan.runner.contains(path),
                "{} is in both lists",
                path.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
