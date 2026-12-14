//! The injectable sources behind the runner's peer-identity checks: the
//! systemd MainPID lookup and the /proc facts of one peer.

use crate::error::Refusal;

/// The systemd MainPID lookup. The real implementation talks to the system bus;
/// tests inject scripted results.
pub(crate) trait MainPidSource: Send {
    fn main_pid(&self, unit: &str) -> Result<i32, Refusal>;
}

/// The /proc facts of one peer. The real implementation reads
/// `/proc/<pid>/cgroup` and `/proc/<pid>/status`; tests inject them.
pub(crate) trait ProcFacts {
    fn cgroup_text(&self, pid: i32) -> Result<String, Refusal>;
    fn ppid(&self, pid: i32) -> Result<i32, Refusal>;
}
