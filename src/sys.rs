//! Every `unsafe` block in this crate lives in this module.
//!
//! Each block states the invariant that makes it sound. Callers outside this
//! module only see safe wrappers. The crate root carries
//! `#![deny(unsafe_code)]` with `#[allow(unsafe_code)]` on this module.

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};

static WAKE_FD: AtomicI32 = AtomicI32::new(-1);

/// Writes one JSON document as a single stderr line.
///
/// The whole line, including the trailing newline, is built in one buffer and
/// handed to a single `write_all`. Formatting directly into stderr (or writing
/// the newline separately) issues several writes; an inherited child shares
/// fd 2, so a reader can then observe a truncated JSON object.
fn write_json_document<W: io::Write>(writer: &mut W, document: &str) -> io::Result<()> {
    let mut line = String::with_capacity(document.len() + 1);
    line.push_str(document);
    line.push('\n');
    writer.write_all(line.as_bytes())
}

/// Emits one JSON value as a complete line on stderr.
pub(crate) fn emit_json(value: &serde_json::Value) -> io::Result<()> {
    let stderr = io::stderr();
    let mut stderr = stderr.lock();
    write_json_document(&mut stderr, &value.to_string())
}

/// Emits the `{"event":...,"detail":...}` shape used by the hardware workers.
pub(crate) fn log_event(event: &str, detail: &str) {
    let _ = emit_json(&serde_json::json!({"event": event, "detail": detail}));
}

/// Overwrites `bytes` with zeros using volatile writes so the compiler cannot
/// remove the overwrite as dead code.
///
/// Erasure guarantee: this zeroizes exactly the live bytes of the caller-owned
/// buffer before that buffer is reused or released. It does not lock pages,
/// prevent swapping or core dumps, erase copies the kernel, the allocator,
/// zbus/serde temporary values, or earlier reallocations may have made, and it
/// gives no guarantee about bytes past the slice length. Callers may only
/// claim erasure of the owned buffers they scrub here before dropping them.
/// Every write is a volatile store through a live mutable slice reference.
pub(crate) fn zeroize_volatile(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites and clears an owned credential string's heap buffer. See
/// [`zeroize_volatile`] for what is and is not guaranteed.
pub(crate) fn scrub_string(value: &mut String) {
    if value.is_empty() {
        return;
    }
    let mut bytes = std::mem::take(value).into_bytes();
    zeroize_volatile(&mut bytes);
}

/// Overwrites and clears an optional owned credential string.
pub(crate) fn scrub_optional_string(value: &mut Option<String>) {
    if let Some(mut text) = value.take() {
        scrub_string(&mut text);
    }
}

fn c_path(path: &Path) -> io::Result<CString> {
    // No interior NUL is possible: callers validate paths before use, and the
    // conversion is fallible here so a NUL can never reach libc.
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

pub fn geteuid() -> u32 {
    // Safe: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

pub fn getegid() -> u32 {
    // Safe: getegid has no preconditions and cannot fail.
    unsafe { libc::getegid() }
}

/// Returns the current process's supplementary group ids.
///
/// Safety: the first `getgroups` call passes a null pointer with count 0 to
/// query the size; the second passes a buffer of exactly that kernel-returned
/// count, and the result is truncated to the number of entries written.
pub fn getgroups() -> io::Result<Vec<u32>> {
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut groups: Vec<libc::gid_t> = vec![0; count as usize];
    let written = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    groups.truncate(written as usize);
    Ok(groups)
}

#[cfg(test)]
thread_local! {
    pub(crate) static LAST_LCHOWN: std::cell::RefCell<Option<(u32, u32)>> = const { std::cell::RefCell::new(None) };
    pub(crate) static REQUESTED_SOCKET_OWNERS: std::cell::RefCell<Option<Vec<(u32, u32)>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static SESSION_ROOT_GID: std::cell::RefCell<Option<u32>> = const { std::cell::RefCell::new(None) };
}

pub fn open_read_no_follow(path: &Path) -> io::Result<RawFd> {
    let c = c_path(path)?;
    // O_NONBLOCK matters: a FIFO planted by a child at a session path would
    // otherwise make open(2) wait for a writer and freeze the appliance. A
    // caller that needs a regular file checks fstat and refuses otherwise.
    // Safe: the CString is NUL-terminated and outlives the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

/// Follows a final symlink. Only used for the root-owned `/etc` catalog path.
pub fn open_read_follow(path: &Path) -> io::Result<RawFd> {
    let c = c_path(path)?;
    // Safe: the CString is NUL-terminated and outlives the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn open_create_exclusive(path: &Path, mode: u32) -> io::Result<RawFd> {
    let c = c_path(path)?;
    // Safe: flags and mode are valid; the path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn open_lock_file(path: &Path) -> io::Result<RawFd> {
    let c = c_path(path)?;
    // Safe: O_NOFOLLOW keeps a symlinked lock file from being followed; mode
    // only applies when the file is created.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o660 as libc::c_uint,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn open_dir(path: &Path) -> io::Result<RawFd> {
    let c = c_path(path)?;
    // Safe: O_DIRECTORY refuses non-directories; the path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn close(fd: RawFd) {
    // Safe: closing an owned descriptor; errors are irrelevant to the caller.
    unsafe {
        libc::close(fd);
    }
}

pub fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    // Safe: `st` is a valid out-parameter and fd is owned by the caller.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

pub fn lstat(path: &Path) -> io::Result<libc::stat> {
    let c = c_path(path)?;
    // Safe: `st` is a valid out-parameter for lstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(c.as_ptr(), &mut st) };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    // Safe: fchmod only needs an owned descriptor and a valid mode.
    if unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn chmod_path(path: &Path, mode: u32) -> io::Result<()> {
    let c = c_path(path)?;
    // Safe: the path is NUL-terminated and the mode is a plain integer.
    if unsafe { libc::chmod(c.as_ptr(), mode as libc::mode_t) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Changes ownership without following a symlink at the final component.
pub fn lchown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    #[cfg(test)]
    LAST_LCHOWN.with(|slot| *slot.borrow_mut() = Some((uid, gid)));
    let c = c_path(path)?;
    // Safe: the path is NUL-terminated and the ids are plain integers.
    if unsafe { libc::lchown(c.as_ptr(), uid, gid) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn fchown(fd: RawFd, uid: u32, gid: u32) -> io::Result<()> {
    // Safe: fchown only needs an owned descriptor and plain ids.
    if unsafe { libc::fchown(fd, uid, gid) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn is_symlink(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFLNK
}

pub fn is_regular(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFREG
}

pub fn is_dir(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFDIR
}

pub fn is_socket(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFSOCK
}

pub fn is_tty(fd: RawFd) -> bool {
    // Safe: isatty only inspects the descriptor.
    unsafe { libc::isatty(fd) == 1 }
}

/// `SOCK_NONBLOCK` and `SOCK_CLOEXEC` are Linux socket-type flags; elsewhere
/// the descriptor is configured with `fcntl` right after creation.
#[cfg(target_os = "linux")]
fn socket_flags() -> libc::c_int {
    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC
}

#[cfg(not(target_os = "linux"))]
fn socket_flags() -> libc::c_int {
    0
}

fn sockaddr_un(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_os_str().as_bytes();
    // Safe: the struct is plain data with an integer family and a byte array.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path is too long",
        ));
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    // BSD-derived kernels carry a length byte before the one-byte family;
    // Linux has only the two-byte family.
    #[cfg(target_os = "macos")]
    let header = 2usize;
    #[cfg(not(target_os = "macos"))]
    let header = std::mem::size_of::<libc::sa_family_t>();
    let length = (header + bytes.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = length as u8;
    }
    Ok((address, length))
}

/// Creates, binds and listens on a Unix stream socket with the requested mode
/// and ownership. The descriptor is non-blocking and close-on-exec.
pub fn listen_unix(path: &Path, mode: u32, uid: u32, gid: u32) -> io::Result<RawFd> {
    // Safe: socket(2) has no preconditions for these constants.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | socket_flags(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    if let Err(err) = set_cloexec(fd, true).and_then(|()| set_nonblocking(fd, true)) {
        close(fd);
        return Err(err);
    }
    let (address, length) = match sockaddr_un(path) {
        Ok(value) => value,
        Err(err) => {
            close(fd);
            return Err(err);
        }
    };
    // Safe: the address was built from a checked path and its length.
    if unsafe {
        libc::bind(
            fd,
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            length,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        close(fd);
        return Err(err);
    }
    // A socket descriptor is not a regular file: Linux accepts fchmod/fchown
    // on it, BSD does not. The path was created by this call, so setting the
    // mode and owner through it has no symlink to follow.
    #[cfg(test)]
    let skip_chown = REQUESTED_SOCKET_OWNERS.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(owners) = slot.as_mut() {
            owners.push((uid, gid));
            true
        } else {
            false
        }
    });
    #[cfg(not(test))]
    let skip_chown = false;
    if let Err(err) = chmod_path(path, mode) {
        close(fd);
        return Err(err);
    }
    if !skip_chown {
        if let Err(err) = lchown(path, uid, gid) {
            close(fd);
            return Err(err);
        }
    }
    // Safe: the descriptor is a listening socket with a valid backlog.
    if unsafe { libc::listen(fd, 64) } != 0 {
        let err = io::Error::last_os_error();
        close(fd);
        return Err(err);
    }
    Ok(fd)
}

pub fn connect_unix(path: &Path) -> io::Result<RawFd> {
    // Safe: socket(2) has no preconditions for these constants.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | socket_flags(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    if let Err(err) = set_cloexec(fd, true) {
        close(fd);
        return Err(err);
    }
    let (address, length) = match sockaddr_un(path) {
        Ok(value) => value,
        Err(err) => {
            close(fd);
            return Err(err);
        }
    };
    // Safe: the address was built from a checked path and its length.
    if unsafe {
        libc::connect(
            fd,
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            length,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        close(fd);
        return Err(err);
    }
    Ok(fd)
}

pub fn accept_unix(fd: RawFd) -> io::Result<RawFd> {
    // Safe: accept only needs a listening descriptor; the address pointers are
    // null because the caller does not need the peer address.
    #[cfg(target_os = "linux")]
    let accepted = unsafe {
        libc::accept4(
            fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let accepted = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
    if accepted < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    {
        set_cloexec(accepted, true)?;
        set_nonblocking(accepted, true)?;
    }
    Ok(accepted)
}

/// The peer credentials of a connected Unix socket. The kernel fills `ucred`
/// from the connecting process; it cannot be forged by the peer.
#[cfg(target_os = "linux")]
pub fn peer_cred(fd: RawFd) -> io::Result<(u32, u32, i32)> {
    // Safe: the credential struct and length are valid out-parameters.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok((cred.uid, cred.gid, cred.pid))
    }
}

/// The authority model needs the peer pid, which only the Linux credential
/// socket option provides. The crate targets Linux; this stub keeps `cargo
/// test` buildable on other hosts, where the socket-authority tests are
/// skipped.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn peer_cred(_fd: RawFd) -> io::Result<(u32, u32, i32)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_PEERCRED is only available on Linux",
    ))
}

/// macOS: `getpeereid` gives uid/gid and `LOCAL_PEERPID` gives the pid. This
/// keeps the development host able to run the socket tests; production is
/// Linux.
#[cfg(target_os = "macos")]
pub fn peer_cred(fd: RawFd) -> io::Result<(u32, u32, i32)> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // Safe: both out-parameters are valid for getpeereid.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = -1;
    let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // Safe: the option value and length are valid out-parameters.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            &mut pid as *mut libc::pid_t as *mut libc::c_void,
            &mut length,
        )
    };
    Ok((
        uid as u32,
        gid as u32,
        if rc == 0 { pid as i32 } else { -1 },
    ))
}

pub fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // Safe: buf is a valid slice for its length.
    let rc = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // Safe: buf is a valid mutable slice for its length.
    let rc = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

/// Returns the IPv4 address of `name`, or `None` when the interface is
/// missing, has no IPv4 address, or the name is empty or contains a NUL byte.
///
/// Safety: `getifaddrs` returns `0` only after writing a valid head pointer
/// for a heap-allocated linked list owned by the caller. Each `ifa_next` is
/// either null or points to a live element of that same list, and each
/// `ifa_name`/`ifa_addr` is either null or points to memory owned by that
/// list until `freeifaddrs`. Every dereference checks null first; `ifa_name`
/// is read as a NUL-terminated C string only while the list is alive; and
/// `ifa_addr` is cast to `sockaddr_in` only after its `sa_family` is checked
/// to be `AF_INET`, so the cast pointer addresses a valid IPv4 address. The
/// list is released exactly once by `freeifaddrs` on every path after a
/// successful `getifaddrs`.
pub(crate) fn interface_ipv4(name: &str) -> Option<String> {
    if name.is_empty() || name.as_bytes().contains(&0) {
        return None;
    }
    let wanted = name.as_bytes();
    unsafe {
        let mut addresses: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addresses) < 0 {
            return None;
        }

        let mut result = None;
        let mut cursor = addresses;
        while !cursor.is_null() {
            let entry = &*cursor;
            if !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
                let interface = CStr::from_ptr(entry.ifa_name);
                let family = (*entry.ifa_addr).sa_family as i32;
                if family == libc::AF_INET && interface.to_bytes() == wanted {
                    let address = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    result = Some(
                        std::net::Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr)).to_string(),
                    );
                    break;
                }
            }
            cursor = entry.ifa_next;
        }

        libc::freeifaddrs(addresses);
        result
    }
}

pub fn fsync(fd: RawFd) -> io::Result<()> {
    // Safe: fd is owned by the caller.
    if unsafe { libc::fsync(fd) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn fsync_dir(path: &Path) -> io::Result<()> {
    let fd = open_dir(path)?;
    let result = fsync(fd);
    close(fd);
    result
}

pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let a = c_path(from)?;
    let b = c_path(to)?;
    // Safe: both paths are NUL-terminated and valid for the call.
    if unsafe { libc::rename(a.as_ptr(), b.as_ptr()) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn unlink(path: &Path) -> io::Result<()> {
    let c = c_path(path)?;
    // Safe: the path is NUL-terminated.
    if unsafe { libc::unlink(c.as_ptr()) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn pipe() -> io::Result<(RawFd, RawFd)> {
    // The supervisor is single-threaded, so the window between pipe(2) and
    // fcntl(FD_CLOEXEC) cannot be hit by a concurrent fork/exec in this
    // process; the descriptors are also never exposed to a child before that
    // call returns.
    // Safe: `fds` is a valid two-element out-parameter.
    let mut fds: [libc::c_int; 2] = [-1; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (r, w) = (fds[0], fds[1]);
    set_cloexec(r, true)?;
    set_cloexec(w, true)?;
    Ok((r, w))
}

/// Creates a non-blocking, close-on-exec eventfd counter. A hardware worker
/// writes one `u64` to signal the supervision loop; the loop reads it back
/// (draining every pending notification at once).
#[cfg(target_os = "linux")]
pub fn eventfd(initial: u32) -> io::Result<RawFd> {
    // Safe: eventfd(2) creates a new descriptor and the flags are constants.
    let fd = unsafe { libc::eventfd(initial, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
pub fn eventfd(_initial: u32) -> io::Result<RawFd> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "eventfd is Linux-only",
    ))
}

/// Sets SO_RCVBUF and/or SO_SNDBUF on a socket. The socket tests shrink the
/// buffers so backpressure becomes deterministic; the daemon never calls it.
pub fn set_socket_buffer(fd: RawFd, receive: Option<usize>, send: Option<usize>) -> io::Result<()> {
    for (level_option, value) in [(libc::SO_RCVBUF, receive), (libc::SO_SNDBUF, send)] {
        let Some(size) = value else { continue };
        let size = size as libc::c_int;
        // Safe: the descriptor is owned by the caller, the option value points
        // at a live c_int and the length matches it.
        let result = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                level_option,
                &size as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Opens a directory for the migration hook: no symlink at the final
/// component, and the descriptor is close-on-exec by default.
pub fn open_dir_no_follow(path: &Path) -> io::Result<RawFd> {
    let c = c_path(path)?;
    // Safe: the CString is NUL-terminated and outlives the call; flags are a
    // constant combination.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

/// renameat2 with RENAME_NOREPLACE: the destination must not exist. Kernels or
/// filesystems that do not implement the flag return ENOSYS/EINVAL; the caller
/// must treat that as a failure and must never fall back to a plain rename.
#[cfg(target_os = "linux")]
pub fn rename_noreplace(
    old_dir: RawFd,
    old_name: &str,
    new_dir: RawFd,
    new_name: &str,
) -> io::Result<()> {
    let old = CString::new(old_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let new = CString::new(new_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // Safe: both names are NUL-terminated and outlive the call; the flags are a
    // constant.
    let rc = unsafe {
        libc::renameat2(
            old_dir,
            old.as_ptr(),
            new_dir,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn rename_noreplace(
    _old_dir: RawFd,
    _old_name: &str,
    _new_dir: RawFd,
    _new_name: &str,
) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::ENOSYS))
}

pub fn set_cloexec(fd: RawFd, on: bool) -> io::Result<()> {
    // Safe: fcntl only mutates descriptor flags owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if on {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, next) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_nonblocking(fd: RawFd, on: bool) -> io::Result<()> {
    // Safe: fcntl only mutates status flags owned by the caller.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let next = if on {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, next) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn flock_shared_nonblock(fd: RawFd) -> io::Result<()> {
    // Safe: flock only needs a valid descriptor.
    if unsafe { libc::flock(fd, libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Converts an exclusive lock to shared in place. On Linux this flock
/// conversion is not guaranteed atomic; the approved design accepts that
/// short window because it only downgrades, never upgrades, and the process
/// still owns the descriptor.
pub fn flock_shared(fd: RawFd) -> io::Result<()> {
    // Safe: flock only needs a valid descriptor.
    if unsafe { libc::flock(fd, libc::LOCK_SH) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn flock_exclusive_nonblock(fd: RawFd) -> io::Result<()> {
    // Safe: flock only needs a valid descriptor.
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn kill(pid: i32, sig: i32) -> io::Result<()> {
    // Safe: signals an existing pid; ESRCH is reported as an error.
    if unsafe { libc::kill(pid, sig) } != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn poll(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<usize> {
    // Safe: `fds` is a valid slice of pollfd for its length.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

#[cfg(target_os = "linux")]
pub fn pidfd_open(pid: i32) -> Option<RawFd> {
    // Safe: SYS_pidfd_open takes (pid, flags) and returns a descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as RawFd };
    if fd < 0 {
        None
    } else {
        Some(fd)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn pidfd_open(_pid: i32) -> Option<RawFd> {
    None
}

extern "C" fn wake_handler(sig: libc::c_int) {
    // Async-signal-safe: only an atomic load and write(2) of one byte.
    let fd = WAKE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = [sig as u8];
        // Safe: write(2) is async-signal-safe; a short write merely loses a
        // wake-up byte, which the loop tolerates.
        unsafe {
            libc::write(fd, byte.as_ptr() as *const libc::c_void, 1);
        }
    }
}

pub fn install_wakeup_handler(fd: RawFd) -> io::Result<()> {
    set_nonblocking(fd, true)?;
    WAKE_FD.store(fd, Ordering::SeqCst);
    // Safe: sigaction is initialised field by field; the handler is an
    // `extern "C"` function with the required signature and only uses
    // async-signal-safe calls.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = wake_handler as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        for sig in [libc::SIGTERM, libc::SIGINT] {
            if libc::sigaction(sig, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub(crate) mod drm;

#[cfg(test)]
mod tests;
