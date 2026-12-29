//! The MainPID lookup worker behind the runner socket.
//!
//! One lookup can hold the caller for `MAIN_PID_TIMEOUT`, so the runner server
//! hands `(generation, unit)` jobs to a dedicated thread and learns about a
//! finished job through a self-pipe whose read end sits in the runner poll set.
//! The worker touches only its request channel, its result channel and the
//! pipe; every runner state change stays on the loop.

use super::{
    authenticate_with_main, encode_response, log_refused, pidfd_alive, write_frame, FrameReader,
    RegisteredRunner, RunnerHost, RunnerRequest, RunnerResponse, RunnerServer, LOOKUP_COOLDOWN,
    MAIN_PID_TIMEOUT, MAX_RUNNER_REQUEST_BYTES, NO_MAIN_PID,
};
use crate::error::Refusal;
use crate::proc_source::MainPidSource;
use crate::rpc::PeerCred;
use crate::sys;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::Instant;

pub(super) struct LookupJob {
    pub(super) generation: u64,
    pub(super) unit: String,
}

pub(super) struct LookupResult {
    pub(super) generation: u64,
    pub(super) main: Result<i32, Refusal>,
}

pub(super) enum Completion {
    Result(LookupResult),
    Empty,
    Stopped,
}

struct OwnedFd(i32);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        sys::close(self.0);
    }
}

/// Owns the completion pipe read end and the worker's channel ends. Dropping
/// it closes the read end and tells the worker to stop after its current job;
/// the worker closes the write end itself when its loop ends.
pub(super) struct LookupWorker {
    requests: Sender<LookupJob>,
    results: Receiver<LookupResult>,
    read: OwnedFd,
    stopped: AtomicBool,
}

impl LookupWorker {
    pub(super) fn spawn(main_pid: Box<dyn MainPidSource>) -> Result<Self, Refusal> {
        let (read_fd, write_fd) = sys::pipe()
            .map_err(|err| Refusal(format!("cannot create the MainPID completion pipe: {err}")))?;
        let read = OwnedFd(read_fd);
        let write = OwnedFd(write_fd);
        sys::set_nonblocking(read.0, true)
            .and_then(|()| sys::set_nonblocking(write.0, true))
            .map_err(|err| {
                Refusal(format!(
                    "cannot configure the MainPID completion pipe: {err}"
                ))
            })?;
        let (requests, request_rx) = mpsc::channel::<LookupJob>();
        let (result_tx, results) = mpsc::channel::<LookupResult>();
        std::thread::Builder::new()
            .name("main-pid-lookup".to_string())
            .spawn(move || {
                let completion = write;
                while let Ok(job) = request_rx.recv() {
                    let main = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        main_pid.main_pid(&job.unit)
                    }))
                    .unwrap_or_else(|_| {
                        Err(Refusal(
                            "the session unit MainPID lookup panicked".to_string(),
                        ))
                    });
                    if result_tx
                        .send(LookupResult {
                            generation: job.generation,
                            main,
                        })
                        .is_err()
                    {
                        return;
                    }
                    let _ = sys::write_fd(completion.0, &[1u8]);
                }
            })
            .map_err(|err| Refusal(format!("cannot start the MainPID lookup worker: {err}")))?;
        Ok(Self {
            requests,
            results,
            read,
            stopped: AtomicBool::new(false),
        })
    }

    pub(super) fn completion_fd(&self) -> i32 {
        if self.stopped.load(Ordering::Relaxed) {
            -1
        } else {
            self.read.0
        }
    }

    pub(super) fn send(&self, job: LookupJob) -> bool {
        self.requests.send(job).is_ok()
    }

    pub(super) fn try_completion(&self) -> Completion {
        match self.results.try_recv() {
            Ok(result) => Completion::Result(result),
            Err(TryRecvError::Empty) => Completion::Empty,
            Err(TryRecvError::Disconnected) => {
                self.stopped.store(true, Ordering::Relaxed);
                Completion::Stopped
            }
        }
    }

    pub(super) fn drain_pipe(&self) {
        let mut buffer = [0u8; 64];
        loop {
            match sys::read_fd(self.read.0, &mut buffer) {
                Ok(0) => {
                    self.stopped.store(true, Ordering::Relaxed);
                    return;
                }
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
        }
    }
}

/// The lookup the loop is waiting for. The worker runs it; the loop holds the
/// connection generation it belongs to and the deadline that bounds it.
pub(super) struct InFlightLookup {
    generation: u64,
    pub(super) deadline: Instant,
    awaiting: Awaiting,
}

pub(super) enum Awaiting {
    Register { request_id: String },
    Handler { request: RunnerRequest },
}

impl RunnerServer {
    pub(super) fn begin_lookup(
        &mut self,
        generation: u64,
        awaiting: Awaiting,
        now: Instant,
    ) -> Result<(), Refusal> {
        if self.lookup.is_some() || self.worker_busy {
            return Err(Refusal(
                "a session unit MainPID lookup is already in flight".to_string(),
            ));
        }
        let job = LookupJob {
            generation,
            unit: self.unit.clone(),
        };
        if !self.worker.send(job) {
            return Err(Refusal(
                "the session unit MainPID lookup worker is unavailable".to_string(),
            ));
        }
        self.worker_busy = true;
        self.lookup = Some(InFlightLookup {
            generation,
            deadline: now + MAIN_PID_TIMEOUT,
            awaiting,
        });
        Ok(())
    }

    pub(super) fn complete_lookups(&mut self, now: Instant, host: &mut dyn RunnerHost) {
        loop {
            match self.worker.try_completion() {
                Completion::Result(result) => {
                    self.worker_busy = false;
                    self.apply_completion(result, now, host);
                }
                Completion::Empty => return,
                Completion::Stopped => {
                    self.worker_busy = false;
                    if let Some(lookup) = self.lookup.take() {
                        self.fail_lookup(
                            lookup,
                            Refusal("the session unit MainPID lookup worker stopped".to_string()),
                            now,
                            host,
                        );
                    }
                    return;
                }
            }
        }
    }

    fn apply_completion(&mut self, result: LookupResult, now: Instant, host: &mut dyn RunnerHost) {
        let awaited = self
            .lookup
            .as_ref()
            .is_some_and(|lookup| lookup.generation == result.generation);
        if !awaited {
            return;
        }
        let Some(lookup) = self.lookup.take() else {
            return;
        };
        match lookup.awaiting {
            Awaiting::Register { request_id } => {
                self.finish_register(lookup.generation, &request_id, result.main, now);
            }
            Awaiting::Handler { request } => {
                self.finish_recheck(lookup.generation, request, result.main, now, host);
            }
        }
    }

    pub(super) fn expire_lookup(&mut self, now: Instant, host: &mut dyn RunnerHost) {
        let expired = self
            .lookup
            .as_ref()
            .is_some_and(|lookup| now >= lookup.deadline);
        if !expired {
            return;
        }
        let Some(lookup) = self.lookup.take() else {
            return;
        };
        self.fail_lookup(
            lookup,
            Refusal("the session unit MainPID lookup timed out".to_string()),
            now,
            host,
        );
    }

    fn fail_lookup(
        &mut self,
        lookup: InFlightLookup,
        err: Refusal,
        now: Instant,
        host: &mut dyn RunnerHost,
    ) {
        match lookup.awaiting {
            Awaiting::Register { request_id } => {
                if let Some(index) = self
                    .pending
                    .iter()
                    .position(|entry| entry.generation == lookup.generation)
                {
                    self.fail_register(index, &request_id, err, now);
                }
            }
            Awaiting::Handler { request } => {
                let live = self
                    .registered
                    .as_ref()
                    .is_some_and(|entry| entry.generation == lookup.generation);
                if live {
                    if let Some(cred) = self.registered.as_ref().map(|entry| entry.cred) {
                        self.fail_authority(&request.request_id, &cred, err, now, host);
                    }
                }
            }
        }
    }

    fn finish_register(
        &mut self,
        generation: u64,
        request_id: &str,
        main: Result<i32, Refusal>,
        now: Instant,
    ) {
        let Some(index) = self
            .pending
            .iter()
            .position(|entry| entry.generation == generation)
        else {
            return;
        };
        let cred = self.pending[index].cred;
        if let Err(err) = authenticate_with_main(&cred, &self.trust, main, self.facts.as_ref()) {
            self.fail_register(index, request_id, err, now);
            return;
        }
        self.cooldown_until = None;
        self.main_pid_wait_noticed = false;
        let pidfd = self.pidfd.open(cred.pid);
        if let Some(pidfd) = pidfd {
            if !pidfd_alive(pidfd) {
                sys::close(pidfd);
                self.reply_pending_at(
                    index,
                    &RunnerResponse::refused(request_id, "the runner process exited"),
                    now,
                );
                return;
            }
        }
        let response = RunnerResponse::ok(
            request_id,
            json!({"registered": true, "sessionUnit": self.unit}),
        );
        let Some(body) = encode_response(&response) else {
            self.close_pending_at(index);
            return;
        };
        let fd = self.pending[index].fd;
        if !write_frame(fd, &body, now) {
            self.close_pending_at(index);
            return;
        }
        let pending = self.pending.remove(index);
        crate::events::log_event(
            "runner-registered",
            json!({"pid": pending.cred.pid, "uid": pending.cred.uid}),
        );
        self.registered = Some(RegisteredRunner {
            fd: pending.fd,
            generation: pending.generation,
            cred: pending.cred,
            pidfd,
            reader: FrameReader::new(MAX_RUNNER_REQUEST_BYTES),
        });
    }

    pub(super) fn fail_register(
        &mut self,
        index: usize,
        request_id: &str,
        err: Refusal,
        now: Instant,
    ) {
        let cred = self.pending[index].cred;
        self.cooldown_until = Some(now + LOOKUP_COOLDOWN);
        if err.0 == NO_MAIN_PID {
            self.note_main_pid_wait(&cred);
            self.reply_pending_at(
                index,
                &RunnerResponse::refused(request_id, "the session unit is starting; try again"),
                now,
            );
            return;
        }
        self.failed_attempts += 1;
        log_refused("register", err, Some(&cred));
        self.reply_pending_at(
            index,
            &RunnerResponse::refused(request_id, "runner authentication failed"),
            now,
        );
    }

    /// Logs the start-up wait once, as an event of its own, until a runner
    /// registers. It is not a refusal, so it stays out of `runner-refused`.
    fn note_main_pid_wait(&mut self, cred: &PeerCred) {
        if self.main_pid_wait_noticed {
            return;
        }
        self.main_pid_wait_noticed = true;
        crate::events::log_event(
            "runner-waiting",
            json!({"reason": NO_MAIN_PID, "pid": cred.pid, "uid": cred.uid}),
        );
    }

    fn finish_recheck(
        &mut self,
        generation: u64,
        request: RunnerRequest,
        main: Result<i32, Refusal>,
        now: Instant,
        host: &mut dyn RunnerHost,
    ) {
        let Some(registered) = self.registered.as_ref() else {
            return;
        };
        if registered.generation != generation {
            return;
        }
        let cred = registered.cred;
        if let Some(pidfd) = registered.pidfd {
            if !pidfd_alive(pidfd) {
                self.reply_registered(
                    &RunnerResponse::refused(&request.request_id, "the runner process exited"),
                    now,
                );
                self.close_registered(host);
                return;
            }
        }
        if let Err(err) = authenticate_with_main(&cred, &self.trust, main, self.facts.as_ref()) {
            self.fail_authority(&request.request_id, &cred, err, now, host);
            return;
        }
        self.dispatch_handler(&request, &cred, now, host);
    }

    pub(super) fn fail_authority(
        &mut self,
        request_id: &str,
        cred: &PeerCred,
        err: Refusal,
        now: Instant,
        host: &mut dyn RunnerHost,
    ) {
        self.failed_attempts += 1;
        self.cooldown_until = Some(now + LOOKUP_COOLDOWN);
        log_refused("authority", err, Some(cred));
        self.reply_registered(
            &RunnerResponse::refused(request_id, "runner authentication failed"),
            now,
        );
        self.close_registered(host);
    }
}
