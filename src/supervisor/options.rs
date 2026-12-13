use std::path::PathBuf;
use std::time::Duration;

use serde_json::json;

use super::command_daemon;
use super::session;
use super::BACKOFF_SECONDS;
use crate::error::Refusal;
use crate::paths;
use crate::runner;
use crate::sys;

/// Supervisor refusals (configuration/preflight errors) use the sysexits
/// EX_CONFIG value. The service suppresses restarts on this code.
pub(super) const REFUSAL_EXIT: i32 = 78;

// ------------------------------------------------------------------ options

#[derive(Clone)]
pub(super) struct Options {
    pub(super) config_file: String,
    pub(super) daemon: bool,
    pub(super) ready_timeout: Duration,
    pub(super) straggler_wait: Duration,
    pub(super) cgroup_procs_file: Option<PathBuf>,
    pub(super) backoff: Vec<f64>,
    pub(super) session_uid: Option<u32>,
    pub(super) session_cgroup: Option<String>,
    pub(super) runner_socket: bool,
    pub(super) session_unit: String,
    pub(super) session_group: Option<u32>,
}

fn need(args: &[String], index: &mut usize, flag: &str) -> Result<String, Refusal> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| Refusal(format!("{flag} requires a value")))
}

fn parse_common(args: &[String], mut index: usize, opts: &mut Options) -> Result<usize, Refusal> {
    while index < args.len() {
        let arg = args[index].clone();
        if opts.daemon
            && matches!(
                arg.as_str(),
                "--ready-timeout-secs"
                    | "--straggler-wait-secs"
                    | "--cgroup-procs-file"
                    | "--backoff-seconds"
            )
        {
            return Err(Refusal(format!("{arg} is not valid for the daemon")));
        }
        match arg.as_str() {
            "--config-file" => opts.config_file = need(args, &mut index, &arg)?,
            "--ready-timeout-secs" => {
                let value = need(args, &mut index, &arg)?;
                opts.ready_timeout = Duration::from_secs_f64(
                    value
                        .parse::<f64>()
                        .map_err(|_| Refusal("--ready-timeout-secs must be a number".into()))?,
                );
            }
            "--straggler-wait-secs" => {
                let value = need(args, &mut index, &arg)?;
                let secs = value
                    .parse::<f64>()
                    .map_err(|_| Refusal("--straggler-wait-secs must be a number".into()))?;
                opts.straggler_wait = Duration::from_secs_f64(secs.clamp(0.0, 5.0));
            }
            "--cgroup-procs-file" => {
                opts.cgroup_procs_file = Some(PathBuf::from(need(args, &mut index, &arg)?));
            }
            "--session-uid" => {
                let value = need(args, &mut index, &arg)?;
                opts.session_uid = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| Refusal("--session-uid must be a uid".into()))?,
                );
            }
            "--session-cgroup" => {
                let value = need(args, &mut index, &arg)?;
                opts.session_cgroup = Some(
                    paths::check_clean_abs(&value, "session-cgroup")?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            "--runner-socket" => opts.runner_socket = true,
            "--session-unit" => {
                let value = need(args, &mut index, &arg)?;
                runner::validate_session_unit(&value)?;
                opts.session_unit = value;
            }
            "--session-group" => {
                let value = need(args, &mut index, &arg)?;
                opts.session_group = Some(
                    value
                        .parse::<u32>()
                        .map_err(|_| Refusal("--session-group must be a gid".into()))?,
                );
            }
            "--backoff-seconds" => {
                let value = need(args, &mut index, &arg)?;
                let mut table = Vec::new();
                for part in value.split(',') {
                    if part.trim().is_empty() {
                        continue;
                    }
                    table.push(
                        part.trim()
                            .parse::<f64>()
                            .map_err(|_| Refusal("--backoff-seconds must be a list".into()))?,
                    );
                }
                if table.is_empty() {
                    return Err(Refusal("--backoff-seconds is empty".into()));
                }
                opts.backoff = table;
            }
            other => return Err(Refusal(format!("unknown option {other:?}"))),
        }
        index += 1;
    }
    Ok(index)
}

pub(super) fn empty_options() -> Options {
    Options {
        config_file: String::new(),
        daemon: false,
        ready_timeout: Duration::from_secs(60),
        straggler_wait: Duration::from_secs(3),
        cgroup_procs_file: None,
        backoff: BACKOFF_SECONDS.to_vec(),
        session_uid: None,
        session_cgroup: None,
        runner_socket: false,
        session_unit: runner::DEFAULT_SESSION_UNIT.to_string(),
        session_group: None,
    }
}

fn parse_daemon(args: &[String]) -> Result<Options, Refusal> {
    let mut opts = empty_options();
    opts.daemon = true;
    opts.runner_socket = true;
    parse_common(args, 0, &mut opts)?;
    require_common(&opts)?;
    Ok(opts)
}

fn parse_session(args: &[String]) -> Result<session::SessionOptions, Refusal> {
    let mut opts = session::SessionOptions::new(String::new());
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].clone();
        match arg.as_str() {
            "--config-file" => opts.config_file = need(args, &mut index, &arg)?,
            "--ready-timeout-secs" => {
                let value = need(args, &mut index, &arg)?;
                opts.ready_timeout = Duration::from_secs_f64(
                    value
                        .parse::<f64>()
                        .map_err(|_| Refusal("--ready-timeout-secs must be a number".into()))?,
                );
            }
            "--straggler-wait-secs" => {
                let value = need(args, &mut index, &arg)?;
                let secs = value
                    .parse::<f64>()
                    .map_err(|_| Refusal("--straggler-wait-secs must be a number".into()))?;
                opts.straggler_wait = Duration::from_secs_f64(secs.clamp(0.0, 5.0));
            }
            "--cgroup-procs-file" => {
                opts.cgroup_procs_file = Some(PathBuf::from(need(args, &mut index, &arg)?));
            }
            "--backoff-seconds" => {
                let value = need(args, &mut index, &arg)?;
                let mut table = Vec::new();
                for part in value.split(',') {
                    if part.trim().is_empty() {
                        continue;
                    }
                    table.push(
                        part.trim()
                            .parse::<f64>()
                            .map_err(|_| Refusal("--backoff-seconds must be a list".into()))?,
                    );
                }
                if table.is_empty() {
                    return Err(Refusal("--backoff-seconds is empty".into()));
                }
                opts.backoff = table;
            }
            "--session-uid" | "--session-group" | "--session-cgroup" | "--session-unit"
            | "--runner-socket" => {
                return Err(Refusal(format!("{arg} is not valid for the session")));
            }
            other => return Err(Refusal(format!("unknown option {other:?}"))),
        }
        index += 1;
    }
    if opts.config_file.is_empty() {
        return Err(Refusal("--config-file is required".into()));
    }
    Ok(opts)
}

fn session_exit_status(code: i32) -> i32 {
    if code == REFUSAL_EXIT {
        1
    } else {
        code
    }
}

fn command_session(opts: session::SessionOptions) -> i32 {
    match session::run_session(opts) {
        Ok(code) => session_exit_status(code),
        Err(err) => {
            print_refusal(&err);
            REFUSAL_EXIT
        }
    }
}

pub(super) fn dispatch(args: &[String]) -> Result<i32, Refusal> {
    match args.first().map(String::as_str) {
        Some("daemon") => parse_daemon(&args[1..]).map(command_daemon),
        Some("session") => parse_session(&args[1..]).map(command_session),
        _ => Err(Refusal(
            "expected the daemon or session subcommand".to_string(),
        )),
    }
}

fn require_common(opts: &Options) -> Result<(), Refusal> {
    if opts.config_file.is_empty() {
        return Err(Refusal("--config-file is required".into()));
    }
    Ok(())
}
pub(super) fn print_refusal(err: &Refusal) -> i32 {
    let payload = json!({"status": "refused", "refusal": err.0});
    let _ = sys::emit_json(&payload);
    2
}

#[cfg(test)]
mod tests;
