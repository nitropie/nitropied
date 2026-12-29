//! Shared bounded workers for the hardware services.
//!
//! The factory-reset wipes each run an async D-Bus sequence on their own
//! current-thread runtime, bounded by one absolute deadline: the caller waits
//! for the worker, cancels it at the deadline, and waits a bounded grace period
//! for the thread to finish and be joined ([`run_bounded`]).
//!
//! The long-lived Wi-Fi and Bluetooth workers share [`WorkerThread`]: it owns
//! the thread and its runtime, hands the async body a [`StopSignal`] to race
//! every wait against, and joins the thread within a grace period on shutdown.
//! A thread that does not stop within the grace period is reported and
//! detached, never joined without a bound.

use crate::sys;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How long the caller waits for a worker to finish after the deadline before
/// reporting that the worker did not stop.
pub(crate) const WORKER_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// Bound for tearing down a worker's Tokio runtime after its work returns.
const WORKER_RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);
/// How long dropping a long-lived worker waits for its thread to stop.
pub(crate) const WORKER_DROP_GRACE: Duration = Duration::from_secs(2);

/// How a worker's shutdown ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// The thread stopped within the grace period and was joined.
    Stopped,
    /// The thread stopped within the grace period, by panicking.
    Panicked,
    /// The thread did not stop within the grace period. It is detached and
    /// keeps running until its blocked call returns.
    TimedOut,
}

/// The worker side of a shutdown request. Every wait the worker makes races
/// this signal, so a shutdown cancels the startup calls and the main loop alike.
pub(crate) struct StopSignal(watch::Receiver<bool>);

impl StopSignal {
    /// Completes once a stop was requested, or the owner is gone.
    pub(crate) async fn requested(&mut self) {
        let _ = self.0.wait_for(|stop| *stop).await;
    }

    /// Awaits `future`, or returns `None` when a stop was requested first. A
    /// stop that is already pending never polls `future`.
    pub(crate) async fn until<F: Future>(&mut self, future: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.requested() => None,
            output = future => Some(output),
        }
    }
}

/// A named worker thread hosting a current-thread runtime, with a bounded stop.
pub(crate) struct WorkerThread {
    label: &'static str,
    stop: watch::Sender<bool>,
    finished: mpsc::Receiver<()>,
    thread: Option<JoinHandle<()>>,
    outcome: Option<ShutdownOutcome>,
}

impl WorkerThread {
    /// Starts `body` on a new thread. The thread signals that it finished when
    /// it ends for any reason, a panic included.
    pub(crate) fn spawn<F, Fut>(
        thread_name: &'static str,
        label: &'static str,
        body: F,
    ) -> Option<Self>
    where
        F: FnOnce(StopSignal) -> Fut + Send + 'static,
        Fut: Future<Output = ()>,
    {
        let (stop, signal) = watch::channel(false);
        let (done, finished) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name(thread_name.to_string())
            .spawn(move || {
                let _done = done;
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(body(StopSignal(signal)));
                runtime.shutdown_timeout(WORKER_RUNTIME_SHUTDOWN_GRACE);
            })
            .ok()?;
        Some(Self {
            label,
            stop,
            finished,
            thread: Some(thread),
            outcome: None,
        })
    }

    /// Requests a stop and waits up to `grace` for the thread to finish. A
    /// repeated call returns the first outcome. On a timeout the event
    /// `worker-shutdown-timeout` is logged and the thread is detached: a thread
    /// wedged in a syscall cannot be killed from outside.
    pub(crate) fn shutdown_bounded(&mut self, grace: Duration) -> ShutdownOutcome {
        if let Some(outcome) = self.outcome {
            return outcome;
        }
        let _ = self.stop.send(true);
        let outcome = match self.finished.recv_timeout(grace) {
            Err(RecvTimeoutError::Timeout) => {
                sys::log_event(
                    "worker-shutdown-timeout",
                    &format!(
                        "the {} worker did not stop within the shutdown grace",
                        self.label
                    ),
                );
                self.thread.take();
                ShutdownOutcome::TimedOut
            }
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                let panicked = self
                    .thread
                    .take()
                    .is_some_and(|thread| thread.join().is_err());
                if panicked {
                    sys::log_event(
                        "worker-panicked",
                        &format!("the {} worker panicked", self.label),
                    );
                    ShutdownOutcome::Panicked
                } else {
                    ShutdownOutcome::Stopped
                }
            }
        };
        self.outcome = Some(outcome);
        outcome
    }
}

/// Why a cleanup step must stop before issuing another call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    TimedOut,
    Cancelled,
}

/// Remaining time until `deadline`, unless the cleanup was cancelled or the
/// deadline has already passed.
pub(crate) fn check_deadline(deadline: Instant, cancelled: &AtomicBool) -> Result<Duration, Stop> {
    if cancelled.load(Ordering::SeqCst) {
        return Err(Stop::Cancelled);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(Stop::TimedOut)
    } else {
        Ok(remaining)
    }
}

/// Awaits `future` only for the time remaining until `deadline`. The check
/// happens before the future is polled, so a cancelled or expired cleanup
/// never starts a new D-Bus call.
pub(crate) async fn before_deadline<F: Future>(
    deadline: Instant,
    cancelled: &AtomicBool,
    future: F,
) -> Result<F::Output, Stop> {
    let remaining = check_deadline(deadline, cancelled)?;
    match tokio::time::timeout(remaining, future).await {
        Ok(output) => Ok(output),
        Err(_) => Err(Stop::TimedOut),
    }
}

/// Runs `work` on a named cleanup thread with one absolute deadline. On the
/// deadline the worker is cancelled and the caller waits up to
/// [`WORKER_SHUTDOWN_GRACE`] for it to report and be joined, so a timed-out
/// cleanup does not leave a thread running the removal loop.
pub(crate) fn run_bounded<F, Fut>(
    thread_name: &'static str,
    label: &'static str,
    deadline: Instant,
    work: F,
) -> Result<(), String>
where
    F: FnOnce(Instant, Arc<AtomicBool>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), String>>,
{
    if deadline <= Instant::now() {
        return Err(format!(
            "the {label} service did not answer within the cleanup deadline"
        ));
    }
    let (sender, receiver) = mpsc::channel::<Result<(), String>>();
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = Arc::clone(&cancelled);
    let worker = std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = sender.send(Err(error.to_string()));
                    return;
                }
            };
            let backstop = Instant::now().max(deadline)
                + Duration::from_millis((WORKER_SHUTDOWN_GRACE.as_millis() / 2) as u64);
            let result = runtime.block_on(async move {
                match tokio::time::timeout_at(
                    tokio::time::Instant::from_std(backstop),
                    work(deadline, worker_cancelled),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(format!(
                        "the {label} service did not answer within the cleanup deadline"
                    )),
                }
            });
            runtime.shutdown_timeout(WORKER_RUNTIME_SHUTDOWN_GRACE);
            let _ = sender.send(result);
        });
    let worker = match worker {
        Ok(worker) => worker,
        Err(_) => return Err(format!("cannot start the {label} cleanup")),
    };
    let wait = deadline.saturating_duration_since(Instant::now());
    let outcome = match receiver.recv_timeout(wait) {
        Ok(result) => Some(result),
        Err(RecvTimeoutError::Timeout) => {
            cancelled.store(true, Ordering::SeqCst);
            match receiver.recv_timeout(WORKER_SHUTDOWN_GRACE) {
                Ok(result) => Some(result),
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
            }
        }
        Err(RecvTimeoutError::Disconnected) => Some(Err(format!("the {label} cleanup failed"))),
    };
    let Some(result) = outcome else {
        sys::log_event(
            "cleanup-worker-timeout",
            &format!("the {label} cleanup did not stop within the shutdown grace"),
        );
        return Err(format!(
            "the {label} cleanup worker did not stop within the shutdown grace"
        ));
    };
    match worker.join() {
        Ok(()) => result,
        Err(_) => match result {
            Err(message) => Err(format!("{message} (the cleanup worker panicked)")),
            Ok(()) => Err(format!("the {label} cleanup worker panicked")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn flag() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    fn wait_for(flag: &AtomicBool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if flag.load(Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn a_stopped_worker_is_joined_before_shutdown_returns() {
        let exited = flag();
        let worker_exited = Arc::clone(&exited);
        let mut worker = WorkerThread::spawn("test-worker", "Test", move |mut stop| async move {
            stop.requested().await;
            worker_exited.store(true, Ordering::SeqCst);
        })
        .expect("spawn the worker");
        assert_eq!(
            worker.shutdown_bounded(Duration::from_secs(5)),
            ShutdownOutcome::Stopped
        );
        assert!(exited.load(Ordering::SeqCst), "the thread was not joined");
        assert_eq!(
            worker.shutdown_bounded(Duration::from_secs(5)),
            ShutdownOutcome::Stopped,
            "a repeated shutdown repeats the outcome"
        );
    }

    #[test]
    fn a_stop_cancels_an_await_that_never_completes() {
        let cancelled = flag();
        let worker_cancelled = Arc::clone(&cancelled);
        let mut worker = WorkerThread::spawn("test-worker", "Test", move |mut stop| async move {
            let output = stop.until(std::future::pending::<()>()).await;
            worker_cancelled.store(output.is_none(), Ordering::SeqCst);
        })
        .expect("spawn the worker");
        assert_eq!(
            worker.shutdown_bounded(Duration::from_secs(5)),
            ShutdownOutcome::Stopped
        );
        assert!(cancelled.load(Ordering::SeqCst));
    }

    #[test]
    fn a_pending_stop_never_polls_the_future() {
        let polled = flag();
        let worker_polled = Arc::clone(&polled);
        let (stop_sender, receiver) = watch::channel(true);
        let mut stop = StopSignal(receiver);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let output = runtime.block_on(stop.until(async move {
            worker_polled.store(true, Ordering::SeqCst);
        }));
        drop(stop_sender);
        assert!(output.is_none());
        assert!(!polled.load(Ordering::SeqCst));
    }

    #[test]
    fn a_wedged_worker_times_out_within_the_grace_and_is_reported() {
        let exited = flag();
        let worker_exited = Arc::clone(&exited);
        let mut worker = WorkerThread::spawn("test-worker", "Test", move |_stop| async move {
            std::thread::sleep(Duration::from_millis(1500));
            worker_exited.store(true, Ordering::SeqCst);
        })
        .expect("spawn the worker");
        let started = Instant::now();
        assert_eq!(
            worker.shutdown_bounded(Duration::from_millis(50)),
            ShutdownOutcome::TimedOut
        );
        assert!(
            started.elapsed() < Duration::from_millis(1000),
            "the shutdown waited for the wedged thread"
        );
        assert!(!exited.load(Ordering::SeqCst));
        assert_eq!(
            worker.shutdown_bounded(Duration::from_secs(5)),
            ShutdownOutcome::TimedOut,
            "a repeated shutdown repeats the outcome"
        );
        assert!(
            wait_for(&exited),
            "the detached thread ends once its call returns"
        );
    }

    #[test]
    fn a_panicked_worker_is_reported() {
        let mut worker = WorkerThread::spawn("test-worker", "Test", move |_stop| async move {
            panic!("the worker body failed");
        })
        .expect("spawn the worker");
        assert_eq!(
            worker.shutdown_bounded(Duration::from_secs(5)),
            ShutdownOutcome::Panicked
        );
    }

    #[test]
    fn an_expired_deadline_does_not_spawn_a_worker() {
        static RAN: AtomicBool = AtomicBool::new(false);
        let error = run_bounded(
            "test-cleanup",
            "Test",
            Instant::now() - Duration::from_millis(1),
            |_, _| async {
                RAN.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .expect_err("an expired deadline must fail without spawning");
        assert!(error.contains("cleanup deadline"), "{error}");
        assert!(!RAN.load(Ordering::SeqCst));
    }

    #[test]
    fn a_timed_out_worker_is_joined_before_returning() {
        struct DropSignal(Arc<AtomicBool>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                std::thread::sleep(Duration::from_millis(50));
                self.0.store(true, Ordering::SeqCst);
            }
        }

        thread_local! {
            static SIGNAL: std::cell::RefCell<Option<DropSignal>> =
                const { std::cell::RefCell::new(None) };
        }

        let exited = Arc::new(AtomicBool::new(false));
        let worker_exited = Arc::clone(&exited);
        let error = run_bounded(
            "test-cleanup",
            "Test",
            Instant::now() + Duration::from_millis(20),
            move |deadline, cancelled| async move {
                SIGNAL.with(|slot| {
                    *slot.borrow_mut() = Some(DropSignal(worker_exited));
                });
                let _ = before_deadline(deadline, &cancelled, std::future::pending::<()>()).await;
                Err("cleanup deadline".to_string())
            },
        )
        .expect_err("a stalled worker must time out");
        assert!(error.contains("cleanup deadline"), "{error}");
        assert!(
            exited.load(Ordering::SeqCst),
            "worker thread-local destructors must finish before run_bounded returns"
        );
    }
}
