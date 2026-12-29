//! Shared deadline-bounded cleanup workers for the factory-reset hardware
//! wipes. Each cleanup runs an async D-Bus sequence on its own current-thread
//! runtime, bounded by one absolute deadline; the caller waits for the worker,
//! cancels it at the deadline, and waits a bounded grace period for the thread
//! to finish and be joined.

use crate::sys;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the caller waits for a worker to finish after the deadline before
/// reporting that the worker did not stop.
pub(crate) const WORKER_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// Bound for tearing down a worker's Tokio runtime after its work returns.
const WORKER_RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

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
