//! cgroup v2 inventory and the straggler wait.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Reads the pid set of the supervisor's own cgroup, or of an injected file.
pub fn service_pids(override_path: Option<&Path>) -> Option<Vec<i32>> {
    if let Some(path) = override_path {
        // The override is read as a regular file through the same
        // O_NOFOLLOW|O_NONBLOCK helper, so a FIFO planted there cannot block.
        let text = crate::paths::read_regular_file(path, "cgroup-procs").ok()?;
        return parse_pid_list(std::str::from_utf8(&text).ok()?);
    }
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let mut relative = None;
    for line in own.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            relative = Some(rest.to_string());
            break;
        }
    }
    let relative = relative?;
    let procs: PathBuf = Path::new("/sys/fs/cgroup")
        .join(relative.trim_start_matches('/'))
        .join("cgroup.procs");
    parse_pid_list(&std::fs::read_to_string(procs).ok()?)
}

fn parse_pid_list(text: &str) -> Option<Vec<i32>> {
    let mut pids = Vec::new();
    for token in text.split_whitespace() {
        if let Ok(pid) = token.parse::<i32>() {
            pids.push(pid);
        }
    }
    Some(pids)
}

/// Fallback when the cgroup files are unreadable: every process that descends
/// from this supervisor.
pub fn descendants() -> Vec<i32> {
    let mut parents = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|text| text.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(tail) = stat.rsplit_once(')').map(|(_, tail)| tail) else {
            continue;
        };
        let fields: Vec<&str> = tail.split_whitespace().collect();
        if fields.len() >= 2 {
            if let Ok(parent) = fields[1].parse::<i32>() {
                parents.insert(pid, parent);
            }
        }
    }
    let me = std::process::id() as i32;
    let mut found = Vec::new();
    for pid in parents.keys().copied() {
        let mut current = pid;
        let mut seen = std::collections::HashSet::new();
        while let Some(parent) = parents.get(&current).copied() {
            if !seen.insert(current) {
                break;
            }
            current = parent;
            if current == me {
                if pid != me {
                    found.push(pid);
                }
                break;
            }
        }
    }
    found
}

pub fn wait_quiet_for(
    override_path: Option<&Path>,
    limit: Duration,
    self_pid: i32,
) -> (bool, Vec<i32>) {
    wait_quiet(override_path, limit, self_pid)
}

/// The identity rule for the PAM session helper. Its name alone is not enough,
/// because a same-uid child can rename itself with `prctl(PR_SET_NAME)` and hide
/// from the straggler check. The real helper is created by PAM as a direct child
/// of the supervisor (the session leader) and runs as the service user, so the
/// unforgeable part is the parent: a game or detached worker is a grandchild or
/// was reparented, never a direct child of the supervisor.
fn is_session_helper_identity(comm: &str, parent: Option<i32>, self_pid: i32) -> bool {
    comm.trim() == "(sd-pam)" && parent == Some(self_pid)
}

/// Parses the parent pid (field 4) of a `/proc/<pid>/stat` line, after the
/// parenthesised command name.
fn parent_pid_from_stat(stat: &str) -> Option<i32> {
    let tail = stat.rsplit_once(')')?.1;
    tail.split_whitespace().nth(1)?.parse().ok()
}

/// True only for systemd's PAM session helper: its name matches and it is a
/// direct child of this supervisor. It lives in the session scope for the whole
/// life of the unit and is neither a game nor a detached worker, so the idle
/// check must ignore it.
fn is_session_helper(pid: i32, self_pid: i32) -> bool {
    let comm = match std::fs::read_to_string(format!("/proc/{pid}/comm")) {
        Ok(comm) => comm,
        Err(_) => return false,
    };
    let parent = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| parent_pid_from_stat(&stat));
    is_session_helper_identity(&comm, parent, self_pid)
}

/// Waits up to `limit` for the service cgroup to contain only `self_pid` and
/// the PAM session helper. Returns false when a real straggler remains.
pub fn wait_quiet(
    override_path: Option<&Path>,
    limit: Duration,
    self_pid: i32,
) -> (bool, Vec<i32>) {
    let deadline = Instant::now() + limit;
    loop {
        let pids = service_pids(override_path).unwrap_or_else(descendants);
        let others: Vec<i32> = pids
            .into_iter()
            .filter(|pid| *pid != self_pid && !is_session_helper(*pid, self_pid))
            .collect();
        if others.is_empty() {
            return (true, others);
        }
        if Instant::now() >= deadline {
            return (false, others);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_helper_needs_the_supervisor_as_parent() {
        // The real helper is a direct child of the supervisor.
        assert!(is_session_helper_identity("(sd-pam)\n", Some(42), 42));
        // A same-uid child can spoof the name, but not its parent: a game or a
        // detached worker is never a direct child of the supervisor.
        assert!(!is_session_helper_identity("(sd-pam)\n", Some(7), 42));
        assert!(!is_session_helper_identity("(sd-pam)\n", None, 42));
        assert!(!is_session_helper_identity("(game)\n", Some(42), 42));
    }

    #[test]
    fn stat_parent_parsing() {
        assert_eq!(
            parent_pid_from_stat("1345 (sd-pam) S 1 1345 1345 0 -1 4194560"),
            Some(1)
        );
        assert_eq!(
            parent_pid_from_stat("99 ((odd) name) S 42 99 99 0 -1"),
            Some(42)
        );
        assert_eq!(parent_pid_from_stat("not a stat line"), None);
    }

    #[test]
    fn parses_pid_lists() {
        assert_eq!(parse_pid_list("1\n2 3\n"), Some(vec![1, 2, 3]));
        assert_eq!(parse_pid_list(""), Some(vec![]));
    }
}
