use crate::error::Refusal;
use crate::proc_source::{MainPidSource, ProcFacts};
use serde::Deserialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Facts {
    main_pid: i32,
    cgroup: String,
    ppid: i32,
    parent_cgroup: String,
}

fn facts_path() -> Result<PathBuf, Refusal> {
    std::env::var("NITROPIE_CHECK_PROCESS_FACTS")
        .map(PathBuf::from)
        .map_err(|_| Refusal("NITROPIE_CHECK_PROCESS_FACTS is not set".to_string()))
}

fn load() -> Result<Facts, Refusal> {
    let path = facts_path()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::read(&path) {
            Ok(raw) => {
                return serde_json::from_slice(&raw)
                    .map_err(|err| Refusal(format!("cannot parse {}: {err}", path.display())))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(Refusal(format!("cannot read {}: {err}", path.display()))),
        }
    }
}

pub struct FileMainPid;

impl MainPidSource for FileMainPid {
    fn main_pid(&self, _unit: &str) -> Result<i32, Refusal> {
        Ok(load()?.main_pid)
    }
}

pub struct FileProcFacts;

/// The `/proc/<pid>/cgroup` shape the real provider returns: one unified line whose path is
/// parsed by `rpc::cgroup_text_is_inside`. A bare path has no `0::` line and reads as unknown.
fn cgroup_text(path: &str) -> String {
    format!("0::{path}\n")
}

impl ProcFacts for FileProcFacts {
    fn cgroup_text(&self, pid: i32) -> Result<String, Refusal> {
        let facts = load()?;
        if pid == facts.ppid {
            Ok(cgroup_text(&facts.parent_cgroup))
        } else {
            Ok(cgroup_text(&facts.cgroup))
        }
    }

    fn ppid(&self, pid: i32) -> Result<i32, Refusal> {
        let facts = load()?;
        if pid == facts.main_pid {
            Ok(facts.ppid)
        } else {
            Ok(facts.main_pid)
        }
    }
}
