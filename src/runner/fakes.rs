use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;

pub struct FakeMainPid {
    results: Mutex<VecDeque<Result<i32, Refusal>>>,
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl FakeMainPid {
    pub fn new(results: Vec<Result<i32, Refusal>>) -> Self {
        Self {
            results: Mutex::new(results.into()),
            calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub fn counted(
        results: Vec<Result<i32, Refusal>>,
    ) -> (Self, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (
            Self {
                results: Mutex::new(results.into()),
                calls: calls.clone(),
            },
            calls,
        )
    }
}

impl MainPidSource for FakeMainPid {
    fn main_pid(&self, _unit: &str) -> Result<i32, Refusal> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.results
            .lock()
            .expect("main pid results")
            .pop_front()
            .unwrap_or_else(|| Err(Refusal("no scripted MainPID".to_string())))
    }
}

pub struct FakeProc {
    cgroups: std::collections::HashMap<i32, String>,
    ppids: std::collections::HashMap<i32, i32>,
}

impl FakeProc {
    pub fn new() -> Self {
        Self {
            cgroups: std::collections::HashMap::new(),
            ppids: std::collections::HashMap::new(),
        }
    }

    pub fn cgroup(mut self, pid: i32, text: &str) -> Self {
        self.cgroups.insert(pid, text.to_string());
        self
    }

    pub fn ppid(mut self, pid: i32, ppid: i32) -> Self {
        self.ppids.insert(pid, ppid);
        self
    }
}

impl ProcFacts for FakeProc {
    fn cgroup_text(&self, pid: i32) -> Result<String, Refusal> {
        self.cgroups
            .get(&pid)
            .cloned()
            .ok_or_else(|| Refusal(format!("no scripted cgroup for pid {pid}")))
    }

    fn ppid(&self, pid: i32) -> Result<i32, Refusal> {
        self.ppids
            .get(&pid)
            .copied()
            .ok_or_else(|| Refusal(format!("no scripted PPid for pid {pid}")))
    }
}

pub struct FakePeerCred {
    creds: Mutex<VecDeque<PeerCred>>,
}

impl FakePeerCred {
    pub fn new(creds: Vec<PeerCred>) -> Self {
        Self {
            creds: Mutex::new(creds.into()),
        }
    }
}

impl PeerCredSource for FakePeerCred {
    fn peer_cred(&self, _fd: i32) -> Result<PeerCred, Refusal> {
        self.creds
            .lock()
            .expect("peer creds")
            .pop_front()
            .ok_or_else(|| Refusal("no scripted peer credentials".to_string()))
    }
}
