//! The session lock: exclusive while the supervisor mutates state, shared
//! while the child runs.

use crate::error::{refuse, Refusal};
use crate::layout::LOCK_FILE;
use crate::paths::{assert_no_symlinks, path_is_dir};
use crate::sys;
use std::path::Path;

pub(crate) struct LockFd {
    pub fd: i32,
}

impl Drop for LockFd {
    fn drop(&mut self) {
        sys::close(self.fd);
    }
}

pub(crate) fn acquire_lock(session_root: &Path, exclusive: bool) -> Result<LockFd, Refusal> {
    assert_no_symlinks(session_root)?;
    if !path_is_dir(session_root) {
        return refuse(format!(
            "session root is missing or not a directory: {}",
            session_root.display()
        ));
    }
    let lock_path = session_root.join(LOCK_FILE);
    if let Ok(st) = sys::lstat(&lock_path) {
        if sys::is_symlink(st.st_mode) {
            return refuse(format!("symlink refused: {}", lock_path.display()));
        }
    }
    let fd = sys::open_lock_file(&lock_path).map_err(|err| {
        Refusal(format!(
            "cannot open session lock {}: {err}",
            lock_path.display()
        ))
    })?;
    let st = match sys::fstat(fd) {
        Ok(st) => st,
        Err(err) => {
            sys::close(fd);
            return refuse(format!("cannot stat session lock: {err}"));
        }
    };
    if !sys::is_regular(st.st_mode) {
        sys::close(fd);
        return refuse(format!(
            "session lock is not a regular file: {}",
            lock_path.display()
        ));
    }
    let result = if exclusive {
        sys::flock_exclusive_nonblock(fd)
    } else {
        sys::flock_shared_nonblock(fd)
    };
    if let Err(err) = result {
        sys::close(fd);
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return refuse("session lock is held");
        }
        return refuse(format!("cannot lock session lock: {err}"));
    }
    Ok(LockFd { fd })
}

/// Downgrades the held exclusive lock to shared in place before spawning.
/// Linux flock conversion is accepted as non-atomic by the approved design.
pub(crate) fn downgrade_shared(lock: &LockFd) -> Result<(), Refusal> {
    sys::flock_shared(lock.fd)
        .map_err(|err| Refusal(format!("cannot downgrade session lock: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_lock_downgrades_in_place() {
        let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let session = temp.join(format!("nitropied-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&session);
        std::fs::create_dir_all(&session).unwrap();
        let lock_path = session.join(LOCK_FILE);
        let lock = acquire_lock(&session, true).unwrap();

        // While the supervisor holds EX, neither a shared nor an exclusive
        // attempt from another descriptor is admitted.
        let contender = sys::open_lock_file(&lock_path).unwrap();
        assert!(sys::flock_shared_nonblock(contender).is_err());
        assert!(sys::flock_exclusive_nonblock(contender).is_err());
        sys::close(contender);

        // The downgrade converts the same descriptor, so the supervisor keeps
        // the lock for the whole child lifetime; shared readers are admitted
        // and a second exclusive holder still waits.
        downgrade_shared(&lock).unwrap();
        let reader = sys::open_lock_file(&lock_path).unwrap();
        assert!(sys::flock_shared_nonblock(reader).is_ok());
        sys::close(reader);
        let contender = sys::open_lock_file(&lock_path).unwrap();
        assert!(sys::flock_exclusive_nonblock(contender).is_err());
        sys::close(contender);

        let _ = std::fs::remove_dir_all(&session);
    }
}
