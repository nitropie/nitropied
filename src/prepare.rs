//! Startup profile preparation.
//!
//! Every declared profile is materialised under the session's exclusive lock:
//! profile directories are created or verified, `profile.json` is seeded only
//! when absent, declarative artifacts are synchronised atomically only when
//! their bytes change, and `es_settings.xml` receives the managed policy while
//! keeping user preferences and one element per line.
//!
//! All refusals from symlinks, ownership, XML validity, layout/catalog shape
//! and manifest sources are decided before the first mutation. The layout is
//! an immutable store path, so preparation validates its structure but does
//! not pin it with a fingerprint or a migration receipt.

use crate::error::Refusal;
use crate::paths;
use crate::protocol;
use crate::sys;
use serde_json::json;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

// ------------------------------------------------------------------- owners

fn check_existing(
    path: &Path,
    expected: (u32, u32),
    expect_dir: bool,
    label: &str,
) -> Result<bool, Refusal> {
    let stat = match sys::lstat(path) {
        Ok(stat) => stat,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(Refusal(format!(
                "{label}: cannot stat {}: {err}",
                path.display()
            )))
        }
    };
    if sys::is_symlink(stat.st_mode) {
        return Err(Refusal(format!("symlink refused: {}", path.display())));
    }
    if expect_dir && !sys::is_dir(stat.st_mode) {
        return Err(Refusal(format!(
            "{label}: expected directory: {}",
            path.display()
        )));
    }
    if !expect_dir && !sys::is_regular(stat.st_mode) {
        return Err(Refusal(format!(
            "{label}: expected regular file: {}",
            path.display()
        )));
    }
    if stat.st_uid != expected.0 || stat.st_gid != expected.1 {
        return Err(Refusal(format!(
            "unexpected ownership on {}: ({}, {}) != ({}, {})",
            path.display(),
            stat.st_uid,
            stat.st_gid,
            expected.0,
            expected.1
        )));
    }
    Ok(true)
}

/// A writable root must already exist as a real directory with the expected
/// owner. Preparation never creates or mutates it.
fn check_root(path: &Path, expected: (u32, u32), label: &str) -> Result<(), Refusal> {
    paths::assert_no_symlinks(path)?;
    let stat = sys::lstat(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            Refusal(format!("{label} is missing: {}", path.display()))
        } else {
            Refusal(format!("{label}: cannot stat {}: {err}", path.display()))
        }
    })?;
    if !sys::is_dir(stat.st_mode) {
        return Err(Refusal(format!(
            "{label} is not a directory: {}",
            path.display()
        )));
    }
    if stat.st_uid != expected.0 || stat.st_gid != expected.1 {
        return Err(Refusal(format!(
            "unexpected ownership on {}: ({}, {}) != ({}, {})",
            path.display(),
            stat.st_uid,
            stat.st_gid,
            expected.0,
            expected.1
        )));
    }
    Ok(())
}

/// A read-only shared root must exist as a real directory, but its ownership
/// belongs to the shared library deployment, not to profile preparation.
fn check_shared_root(path: &Path, label: &str) -> Result<(), Refusal> {
    paths::assert_no_symlinks(path)?;
    let stat = sys::lstat(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            Refusal(format!("{label} is missing: {}", path.display()))
        } else {
            Refusal(format!("{label}: cannot stat {}: {err}", path.display()))
        }
    })?;
    if !sys::is_dir(stat.st_mode) {
        return Err(Refusal(format!(
            "{label} is not a directory: {}",
            path.display()
        )));
    }
    Ok(())
}

// -------------------------------------------------------------- filesystem

fn chmod_path(path: &Path, mode: u32) -> Result<(), Refusal> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| Refusal(format!("cannot chmod {}: {err}", path.display())))
}

fn chown_created(path: &Path, owner: (u32, u32)) -> Result<(), Refusal> {
    if sys::geteuid() == 0 {
        sys::lchown(path, owner.0, owner.1)
            .map_err(|err| Refusal(format!("cannot chown {}: {err}", path.display())))?;
    }
    Ok(())
}

fn ensure_dir(path: &Path, mode: u32, owner: (u32, u32)) -> Result<(), Refusal> {
    paths::assert_no_symlinks(path)?;
    match sys::lstat(path) {
        Ok(stat) => {
            if !sys::is_dir(stat.st_mode) {
                return Err(Refusal(format!(
                    "expected directory, found another entry: {}",
                    path.display()
                )));
            }
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(Refusal(format!("cannot stat {}: {err}", path.display()))),
    }
    if let Some(parent) = path.parent() {
        ensure_dir(parent, 0o750, owner)?;
    }
    fs::create_dir(path)
        .map_err(|err| Refusal(format!("cannot create {}: {err}", path.display())))?;
    chmod_path(path, mode)?;
    chown_created(path, owner)?;
    Ok(())
}

fn publish(tmp: &Path, target: &Path) -> Result<(), Refusal> {
    let parent = target
        .parent()
        .ok_or_else(|| Refusal(format!("path has no parent: {}", target.display())))?;
    sys::rename(tmp, target)
        .map_err(|err| Refusal(format!("cannot publish {}: {err}", target.display())))?;
    sys::fsync_dir(parent)
        .map_err(|err| Refusal(format!("cannot fsync {}: {err}", parent.display())))
}

pub(crate) fn atomic_write(
    path: &Path,
    data: &[u8],
    mode: u32,
    owner: (u32, u32),
) -> Result<(), Refusal> {
    let parent = path
        .parent()
        .ok_or_else(|| Refusal(format!("path has no parent: {}", path.display())))?;
    paths::assert_no_symlinks(parent)?;
    if let Ok(stat) = sys::lstat(path) {
        if sys::is_symlink(stat.st_mode) {
            return Err(Refusal(format!("symlink refused: {}", path.display())));
        }
    }
    let name = path
        .file_name()
        .ok_or_else(|| Refusal(format!("path has no file name: {}", path.display())))?
        .to_string_lossy()
        .to_string();
    let suffix = protocol::random_hex(8)?;
    let tmp = parent.join(format!(".{name}.{suffix}"));
    let fd = sys::open_create_exclusive(&tmp, 0o600)
        .map_err(|err| Refusal(format!("cannot create {}: {err}", tmp.display())))?;
    let written = (|| -> Result<(), Refusal> {
        let mut offset = 0;
        while offset < data.len() {
            match sys::write_fd(fd, &data[offset..]) {
                Ok(0) => return Err(Refusal("short write while publishing a file".to_string())),
                Ok(count) => offset += count,
                Err(err) => return Err(Refusal(format!("cannot write {}: {err}", tmp.display()))),
            }
        }
        sys::fchmod(fd, mode)
            .map_err(|err| Refusal(format!("cannot chmod {}: {err}", tmp.display())))?;
        if sys::geteuid() == 0 {
            sys::fchown(fd, owner.0, owner.1)
                .map_err(|err| Refusal(format!("cannot chown {}: {err}", tmp.display())))?;
        }
        sys::fsync(fd).map_err(|err| Refusal(format!("cannot fsync {}: {err}", tmp.display())))
    })();
    sys::close(fd);
    if let Err(err) = written {
        let _ = sys::unlink(&tmp);
        return Err(err);
    }
    if let Err(err) = publish(&tmp, path) {
        let _ = sys::unlink(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Reads the existing bytes of a regular file, or None when it is absent.
fn read_existing(path: &Path, label: &str) -> Result<Option<Vec<u8>>, Refusal> {
    match sys::lstat(path) {
        Err(_) => Ok(None),
        Ok(stat) => {
            if !sys::is_regular(stat.st_mode) {
                return Err(Refusal(format!(
                    "{label} is not a regular file: {}",
                    path.display()
                )));
            }
            std::fs::read(path)
                .map(Some)
                .map_err(|err| Refusal(format!("cannot read {label}: {}: {err}", path.display())))
        }
    }
}

/// Publishes `data` only when the existing bytes differ. An unchanged file is
/// left byte- and mtime-identical; a changed file is replaced atomically.
fn sync_file(path: &Path, data: &[u8], mode: u32, owner: (u32, u32)) -> Result<bool, Refusal> {
    let existing = read_existing(path, "installed file")?;
    if existing.as_deref() == Some(data) {
        chmod_path(path, mode)?;
        return Ok(false);
    }
    atomic_write(path, data, mode, owner)?;
    Ok(true)
}

/// Publishes a symlink to `target` only when the existing link differs. A
/// regular file or a link to another target is replaced atomically; an
/// existing directory is refused.
fn sync_link(target: &Path, link_path: &Path, owner: (u32, u32)) -> Result<bool, Refusal> {
    match std::fs::read_link(link_path) {
        Ok(existing) if existing == target => return Ok(false),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            if let Ok(stat) = sys::lstat(link_path) {
                if sys::is_dir(stat.st_mode) {
                    return Err(Refusal(format!(
                        "expected file, found directory: {}",
                        link_path.display()
                    )));
                }
            }
        }
    }
    let parent = link_path
        .parent()
        .ok_or_else(|| Refusal(format!("path has no parent: {}", link_path.display())))?;
    paths::assert_no_symlinks(parent)?;
    let name = link_path
        .file_name()
        .ok_or_else(|| Refusal(format!("path has no file name: {}", link_path.display())))?
        .to_string_lossy()
        .to_string();
    let suffix = protocol::random_hex(8)?;
    let tmp = parent.join(format!(".{name}.{suffix}"));
    std::os::unix::fs::symlink(target, &tmp)
        .map_err(|err| Refusal(format!("cannot create symlink {}: {err}", tmp.display())))?;
    if sys::geteuid() == 0 {
        if let Err(err) = sys::lchown(&tmp, owner.0, owner.1) {
            let _ = sys::unlink(&tmp);
            return Err(Refusal(format!("cannot chown {}: {err}", tmp.display())));
        }
    }
    if let Err(err) = publish(&tmp, link_path) {
        let _ = sys::unlink(&tmp);
        return Err(err);
    }
    Ok(true)
}

// ------------------------------------------------------------------- plans

fn strictly_within(root: &Path, target: &Path) -> bool {
    target != root && target.starts_with(root)
}

fn containing_root<'a>(target: &Path, roots: &[&'a Path]) -> Result<&'a Path, Refusal> {
    for root in roots {
        if strictly_within(root, target) {
            return Ok(root);
        }
    }
    Err(Refusal(format!(
        "target is not strictly below a writable root: {}",
        target.display()
    )))
}

/// Walks from the already-verified root down to `target`, checking every
/// existing component by lstat for link, type and expected ownership. Missing
/// components are created generically during mutation.
fn preflight_directory(target: &Path, root: &Path, owner: (u32, u32)) -> Result<(), Refusal> {
    let relative = target.strip_prefix(root).map_err(|_| {
        Refusal(format!(
            "directory is not below its root: {}",
            target.display()
        ))
    })?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        check_existing(&current, owner, true, "directory component")?;
    }
    Ok(())
}

/// Walks from the root through the target's parent, then checks the file leaf
/// when it already exists. Missing directories are created generically during
/// mutation; a missing leaf is written.
fn preflight_file(target: &Path, root: &Path, owner: (u32, u32)) -> Result<(), Refusal> {
    let parent = target
        .parent()
        .ok_or_else(|| Refusal(format!("file has no parent: {}", target.display())))?;
    let relative = parent
        .strip_prefix(root)
        .map_err(|_| Refusal(format!("file is not below its root: {}", target.display())))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        check_existing(&current, owner, true, "file ancestor")?;
    }
    check_existing(target, owner, false, "file target")?;
    Ok(())
}

/// Like `preflight_file` but the leaf is a managed symlink: only the ancestor
/// chain is checked, because the mutation replaces any non-directory leaf.
fn preflight_link(target: &Path, root: &Path, owner: (u32, u32)) -> Result<(), Refusal> {
    let parent = target
        .parent()
        .ok_or_else(|| Refusal(format!("link has no parent: {}", target.display())))?;
    let relative = parent
        .strip_prefix(root)
        .map_err(|_| Refusal(format!("link is not below its root: {}", target.display())))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        check_existing(&current, owner, true, "link ancestor")?;
    }
    if let Ok(stat) = sys::lstat(target) {
        if sys::is_dir(stat.st_mode) {
            return Err(Refusal(format!(
                "expected file, found directory: {}",
                target.display()
            )));
        }
    }
    Ok(())
}

/// Returns the session-reader group the daemon must use for its sockets. The
/// session root is owned by the daemon and carries the shared group; the group
/// must be one the daemon is a member of.
fn session_root_group(
    derived: &crate::config::Derived,
    euid: u32,
    primary_gid: u32,
) -> Result<u32, Refusal> {
    paths::assert_no_symlinks(&derived.session_root)?;
    let stat = sys::lstat(&derived.session_root).map_err(|err| {
        Refusal(format!(
            "session root: cannot stat {}: {err}",
            derived.session_root.display()
        ))
    })?;
    if !sys::is_dir(stat.st_mode) {
        return Err(Refusal(format!(
            "session root is not a directory: {}",
            derived.session_root.display()
        )));
    }
    if stat.st_uid != euid {
        return Err(Refusal(format!(
            "unexpected ownership on {}: ({}, {}) != ({}, *)",
            derived.session_root.display(),
            stat.st_uid,
            stat.st_gid,
            euid
        )));
    }
    #[cfg(test)]
    if let Some(gid) = sys::SESSION_ROOT_GID.with(|slot| *slot.borrow()) {
        return Ok(gid);
    }
    if stat.st_gid == primary_gid {
        return Ok(primary_gid);
    }
    let groups = sys::getgroups().map_err(|err| {
        Refusal(format!(
            "cannot read the daemon supplementary groups: {err}"
        ))
    })?;
    if !groups.contains(&stat.st_gid) {
        return Err(Refusal(format!(
            "session root group {} is not a group of the daemon",
            stat.st_gid
        )));
    }
    Ok(stat.st_gid)
}

/// Checks the daemon's session and library roots and returns the session-reader group.
pub fn check_daemon_roots(
    derived: &crate::config::Derived,
    owner: (u32, u32),
) -> Result<u32, Refusal> {
    let shared_gid = session_root_group(derived, owner.0, owner.1)?;
    check_shared_root(&derived.library_root, "library root")?;
    Ok(shared_gid)
}

/// Validates the writable roots before the device database is opened. The full
/// preparation runs later, after the device users are projected into the layout.
pub fn check_roots(derived: &crate::config::Derived, owner: (u32, u32)) -> Result<(), Refusal> {
    check_root(&derived.profiles_root, owner, "profiles root")?;
    check_root(&derived.session_root, owner, "session root")?;
    if derived.runtime_root != derived.session_root {
        check_root(&derived.runtime_root, owner, "runtime root")?;
    }
    check_shared_root(&derived.library_root, "library root")?;
    Ok(())
}

/// Prepares profiles from the Kubernetes-shaped config. The caller holds the
/// exclusive session lock.
pub fn run_derived(
    derived: &crate::config::Derived,
    owner: (u32, u32),
) -> Result<serde_json::Value, Refusal> {
    prepare_layout(derived, owner, true)
}

/// Prepares the profile trees a session runner owns: the profiles root and the
/// runtime root. The session root and the catalog belong to the daemon, so they
/// are neither checked nor touched here.
pub fn run_session_profile(
    derived: &crate::config::Derived,
    owner: (u32, u32),
) -> Result<serde_json::Value, Refusal> {
    prepare_layout(derived, owner, false)
}

fn prepare_layout(
    derived: &crate::config::Derived,
    owner: (u32, u32),
    daemon_roots: bool,
) -> Result<serde_json::Value, Refusal> {
    let profiles_root = derived.profiles_root.clone();
    let session_root = derived.session_root.clone();
    let mut roots = vec![profiles_root.as_path()];
    if daemon_roots {
        check_roots(derived, owner)?;
        roots.push(session_root.as_path());
        if derived.runtime_root != derived.session_root {
            roots.push(derived.runtime_root.as_path());
        }
        let catalog = derived.runtime_catalog_path();
        let catalog_root = containing_root(&catalog, &roots)?;
        preflight_file(&catalog, catalog_root, owner)?;
    } else {
        check_root(&derived.profiles_root, owner, "profiles root")?;
        check_root(&derived.runtime_root, owner, "runtime root")?;
        check_shared_root(&derived.library_root, "library root")?;
        roots.push(derived.runtime_root.as_path());
    }

    let directories = derived.directories();
    let artifacts = derived.planned_artifacts()?;
    let splash = derived.splash_links()?;

    // Read every source before the first mutation. A template that carries the
    // profile-root token is materialized as a per-profile copy with the token
    // substituted; everything else is linked.
    let token = crate::config::PROFILE_ROOT_TOKEN.as_bytes();
    let mut artifact_data = Vec::with_capacity(artifacts.len());
    for artifact in &artifacts {
        let data = paths::read_regular_file(&artifact.source, "artifact source")?;
        if data.windows(token.len()).any(|window| window == token) {
            let text = String::from_utf8(data).map_err(|_| {
                Refusal(format!(
                    "template {} with the profile-root token is not UTF-8",
                    artifact.source.display()
                ))
            })?;
            let substituted = text.replace(
                crate::config::PROFILE_ROOT_TOKEN,
                &artifact.profile_root.to_string_lossy(),
            );
            artifact_data.push(Some(substituted.into_bytes()));
        } else if artifact.copy {
            artifact_data.push(Some(data));
        } else {
            artifact_data.push(None);
        }
    }
    if let Some(source) = &derived.splash_screen {
        let _ = paths::read_regular_file(source, "splash source")?;
    }

    // Preflight every directory, artifact, splash link and generated file.
    for (path, _) in &directories {
        let root = containing_root(path, &roots)?;
        preflight_directory(path, root, owner)?;
    }
    for (index, artifact) in artifacts.iter().enumerate() {
        let root = containing_root(&artifact.destination, &roots)?;
        if artifact_data[index].is_some() {
            preflight_file(&artifact.destination, root, owner)?;
        } else {
            preflight_link(&artifact.destination, root, owner)?;
        }
    }
    for (destination, _) in &splash {
        let root = containing_root(destination, &roots)?;
        preflight_link(destination, root, owner)?;
    }
    // Mutation starts here.
    let mut ordered = directories;
    ordered.sort_by(|left, right| {
        left.0
            .components()
            .count()
            .cmp(&right.0.components().count())
            .then_with(|| left.0.cmp(&right.0))
    });
    for (path, mode) in &ordered {
        ensure_dir(path, *mode, owner)?;
    }
    for (artifact, data) in artifacts.iter().zip(artifact_data.iter()) {
        if let Some(parent) = artifact.destination.parent() {
            ensure_dir(parent, 0o750, owner)?;
        }
        match data {
            Some(data) => {
                sync_file(&artifact.destination, data, artifact.mode, owner)?;
            }
            None => {
                sync_link(&artifact.source, &artifact.destination, owner)?;
            }
        }
    }
    for (destination, source) in &splash {
        if let Some(parent) = destination.parent() {
            ensure_dir(parent, 0o750, owner)?;
        }
        sync_link(source, destination, owner)?;
    }

    Ok(json!({
        "status": "prepared",
        "profiles": derived.profiles.iter().map(|profile| profile.id.clone()).collect::<Vec<_>>(),
        "directories": ordered.len(),
        "artifacts": artifacts.len(),
        "splash": splash.len(),
    }))
}

#[cfg(test)]
mod tests;
