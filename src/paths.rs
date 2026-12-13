//! Confined path checks and file reads: absolute-path rules, symlink refusal
//! and size-limited regular-file reads.

use crate::domain::ProfileEntry;
use crate::error::{refuse, Refusal};
use crate::sys;
use std::io;
use std::path::{Component, Path, PathBuf};

// --------------------------------------------------------------------- paths

pub(crate) const READ_LIMIT: u64 = 16 * 1024 * 1024;

pub(crate) fn lexical_normalize(value: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

pub(crate) fn check_clean_abs(value: &str, label: &str) -> Result<PathBuf, Refusal> {
    if !value.starts_with('/') || value.contains('\0') {
        return refuse(format!("{label}: must be a clean absolute path"));
    }
    if lexical_normalize(value) != value {
        return refuse(format!("{label}: path is not normalized: {value:?}"));
    }
    Ok(PathBuf::from(value))
}

pub(crate) fn assert_no_symlinks(path: &Path) -> Result<(), Refusal> {
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => {
                current.push(name);
                if let Ok(st) = sys::lstat(&current) {
                    if sys::is_symlink(st.st_mode) {
                        return refuse(format!("symlink refused: {}", current.display()));
                    }
                }
            }
            Component::ParentDir | Component::CurDir => {
                return refuse(format!("unexpected path component in {}", path.display()));
            }
            Component::Prefix(_) => {
                return refuse(format!("unexpected path prefix in {}", path.display()));
            }
        }
    }
    Ok(())
}

/// Opens with O_NOFOLLOW | O_NONBLOCK and validates the descriptor, so an
/// lstat/read race cannot turn into a blocking open on a FIFO or a device.
pub(crate) fn read_regular_file(path: &Path, label: &str) -> Result<Vec<u8>, Refusal> {
    assert_no_symlinks(path)?;
    let fd = match sys::open_read_no_follow(path) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return refuse(format!("{label}: missing file {}", path.display()));
        }
        Err(err) => return refuse(format!("{label}: {err}")),
    };
    let st = match sys::fstat(fd) {
        Ok(st) => st,
        Err(err) => {
            sys::close(fd);
            return refuse(format!("{label}: {err}"));
        }
    };
    if !sys::is_regular(st.st_mode) {
        sys::close(fd);
        return refuse(format!("{label}: not a regular file: {}", path.display()));
    }
    if st.st_size as u64 > READ_LIMIT {
        sys::close(fd);
        return refuse(format!(
            "{label}: file exceeds size limit: {}",
            path.display()
        ));
    }
    let mut data = Vec::with_capacity(st.st_size as usize);
    let mut buffer = [0u8; 65536];
    loop {
        match sys::read_fd(fd, &mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                data.extend_from_slice(&buffer[..count]);
                if data.len() as u64 > READ_LIMIT {
                    sys::close(fd);
                    return refuse(format!(
                        "{label}: file exceeds size limit: {}",
                        path.display()
                    ));
                }
            }
            Err(err) => {
                sys::close(fd);
                return refuse(format!("{label}: {err}"));
            }
        }
    }
    sys::close(fd);
    Ok(data)
}

pub(crate) fn path_is_dir(path: &Path) -> bool {
    sys::lstat(path)
        .map(|st| sys::is_dir(st.st_mode))
        .unwrap_or(false)
}

/// Reads a declarative file with normal symlink following for the root-owned
/// `/etc` path only. Every other path retains the no-follow rules.
pub(crate) fn read_env_file(path: &Path, label: &str) -> Result<Vec<u8>, Refusal> {
    let allow_follow = path.starts_with("/etc/");
    if !allow_follow {
        return read_regular_file(path, label);
    }
    let fd = match sys::open_read_follow(path) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return refuse(format!("{label}: missing file {}", path.display()));
        }
        Err(err) => return refuse(format!("{label}: {err}")),
    };
    let st = match sys::fstat(fd) {
        Ok(st) => st,
        Err(err) => {
            sys::close(fd);
            return refuse(format!("{label}: {err}"));
        }
    };
    if !sys::is_regular(st.st_mode) {
        sys::close(fd);
        return refuse(format!("{label}: not a regular file: {}", path.display()));
    }
    if st.st_size as u64 > READ_LIMIT {
        sys::close(fd);
        return refuse(format!(
            "{label}: file exceeds size limit: {}",
            path.display()
        ));
    }
    let mut data = Vec::with_capacity(st.st_size as usize);
    let mut buffer = [0u8; 65536];
    loop {
        match sys::read_fd(fd, &mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                data.extend_from_slice(&buffer[..count]);
                if data.len() as u64 > READ_LIMIT {
                    sys::close(fd);
                    return refuse(format!(
                        "{label}: file exceeds size limit: {}",
                        path.display()
                    ));
                }
            }
            Err(err) => {
                sys::close(fd);
                return refuse(format!("{label}: {err}"));
            }
        }
    }
    sys::close(fd);
    Ok(data)
}

pub(crate) fn check_profile_dirs(profiles: &[ProfileEntry]) -> Result<(), Refusal> {
    for entry in profiles {
        for value in entry.writable_paths() {
            let path = PathBuf::from(value);
            assert_no_symlinks(&path)?;
            if !path_is_dir(&path) {
                return refuse(format!("profile directory is missing: {}", path.display()));
            }
        }
    }
    Ok(())
}

pub(crate) fn check_shared_roots(roots: &[String]) -> Result<(), Refusal> {
    for raw in roots {
        let path = check_clean_abs(raw, "shared-root")?;
        assert_no_symlinks(&path)?;
        if !path_is_dir(&path) {
            return refuse(format!("shared root is missing: {}", path.display()));
        }
    }
    Ok(())
}

pub(crate) fn remove_confined(paths: &[PathBuf], roots: &[&Path]) -> Result<(), Refusal> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .map(|root| clean_absolute(root, "cleanup root"))
        .collect::<Result<_, _>>()?;
    for path in paths {
        let clean = clean_absolute(path, "cleanup path")?;
        let Some(root) = roots
            .iter()
            .find(|root| clean.starts_with(root) && clean != **root)
        else {
            return Err(Refusal(format!(
                "refusing to remove a path outside the cleanup roots: {}",
                clean.display()
            )));
        };
        assert_no_symlinks_below(root, &clean)?;
        remove_tree(&clean)?;
    }
    Ok(())
}

fn assert_no_symlinks_below(root: &Path, path: &Path) -> Result<(), Refusal> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| Refusal("cleanup path is outside its root".to_string()))?;
    let parent = relative.parent().unwrap_or_else(|| Path::new(""));
    let mut current = root.to_path_buf();
    for component in parent.components() {
        current.push(component);
        if let Ok(metadata) = std::fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(Refusal(format!(
                    "symlink refused in cleanup path: {}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

fn clean_absolute(path: &Path, label: &str) -> Result<PathBuf, Refusal> {
    let text = path
        .to_str()
        .ok_or_else(|| Refusal(format!("{label} is not valid UTF-8: {}", path.display())))?;
    if !text.starts_with('/') || text.contains('\0') {
        return Err(Refusal(format!(
            "{label} must be an absolute path: {}",
            path.display()
        )));
    }
    if text
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        return Err(Refusal(format!(
            "{label} must not contain . or ..: {}",
            path.display()
        )));
    }
    if lexical_normalize(text) != text {
        return Err(Refusal(format!(
            "{label} is not normalized: {}",
            path.display()
        )));
    }
    Ok(PathBuf::from(text))
}

pub(crate) fn remove_tree(path: &Path) -> Result<(), Refusal> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(Refusal(format!("cannot stat {}: {err}", path.display()))),
    };
    if metadata.file_type().is_symlink() || metadata.is_file() {
        std::fs::remove_file(path)
            .map_err(|err| Refusal(format!("cannot remove {}: {err}", path.display())))?;
    } else {
        std::fs::remove_dir_all(path)
            .map_err(|err| Refusal(format!("cannot remove {}: {err}", path.display())))?;
    }
    Ok(())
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
    fn clean_path_rules() {
        assert!(check_clean_abs("/a/b", "t").is_ok());
        assert!(check_clean_abs("/a//b", "t").is_err());
        assert!(check_clean_abs("/a/./b", "t").is_err());
        assert!(check_clean_abs("a/b", "t").is_err());
        assert!(check_clean_abs("/a/../b", "t").is_err());
    }

    #[test]
    fn confined_removal_refuses_escapes_and_symlinks() {
        let root = scratch("confined");
        let profiles = root.join("profiles");
        let runtime = root.join("runtime");
        let backups = root.join("backups");
        for path in [&profiles, &runtime, &backups] {
            std::fs::create_dir_all(path).expect("root");
        }
        let profile = profiles.join("p1");
        std::fs::create_dir_all(&profile).expect("profile");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        let link = profiles.join("escape");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        let roots = [profiles.as_path(), runtime.as_path(), backups.as_path()];
        assert!(remove_confined(std::slice::from_ref(&profile), &roots).is_ok());
        assert!(!profile.exists());
        assert!(remove_confined(std::slice::from_ref(&outside), &roots).is_err());
        assert!(remove_confined(&[PathBuf::from("relative")], &roots).is_err());
        assert!(remove_confined(&[profiles.join("../outside")], &roots).is_err());
        let intermediate = profiles.join("intermediate");
        std::os::unix::fs::symlink(&outside, &intermediate).expect("intermediate symlink");
        assert!(remove_confined(&[profiles.join("intermediate/child")], &roots).is_err());
        assert!(remove_confined(std::slice::from_ref(&link), &roots).is_ok());
        assert!(std::fs::symlink_metadata(&link).is_err());
        assert!(outside.exists(), "the symlink target must survive");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn final_symlink_is_unlinked_and_its_target_survives() {
        let root = scratch("final-symlink");
        let profiles = root.join("profiles");
        let runtime = root.join("runtime");
        let backups = root.join("backups");
        for path in [&profiles, &runtime, &backups] {
            std::fs::create_dir_all(path).expect("root");
        }
        let target = root.join("target");
        std::fs::create_dir_all(&target).expect("target");
        std::fs::write(target.join("keep"), b"keep").expect("target file");
        let link = profiles.join("evil");
        std::os::unix::fs::symlink(&target, &link).expect("planted symlink");
        let backup_link = backups.join("evil-backup");
        std::os::unix::fs::symlink(&target, &backup_link).expect("backup symlink");

        let roots = [profiles.as_path(), runtime.as_path(), backups.as_path()];
        remove_confined(&[link.clone(), backup_link.clone()], &roots).expect("unlink symlinks");
        assert!(std::fs::symlink_metadata(&link).is_err());
        assert!(std::fs::symlink_metadata(&backup_link).is_err());
        assert!(target.join("keep").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
