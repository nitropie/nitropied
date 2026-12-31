//! `nitropiectl display ...`: parsing, request building and rendering of the
//! read-only display commands.

use super::{effective_format, exit_code, new_request, print_rows, yes_no, Command, Format};
use crate::display::{DisplayStatus, Preference, Size};
use crate::error::Refusal;
use crate::rpc::{self, RpcPayload, RpcResponse};
use std::path::Path;

#[derive(Debug)]
pub(super) enum DisplayAction {
    Status,
    Resolve {
        prefer: String,
        accept: Option<Vec<Size>>,
    },
}

/// The raw values of `--prefer` and `--accept`, validated by `parse_command`.
#[derive(Debug, Default)]
pub(super) struct DisplayOptions {
    pub prefer: Option<String>,
    pub accept: Option<String>,
}

impl DisplayOptions {
    pub(super) fn any(&self) -> bool {
        self.prefer.is_some() || self.accept.is_some()
    }
}

/// `None` when the words after `display` are not a display command at all.
pub(super) fn parse_command(
    rest: &[String],
    options: &DisplayOptions,
) -> Option<Result<Command, Refusal>> {
    match rest {
        [status] if status == "status" => Some(if options.any() {
            Err(Refusal(
                "--prefer and --accept are only valid for 'display resolve'".to_string(),
            ))
        } else {
            Ok(Command::Display(DisplayAction::Status))
        }),
        [resolve] if resolve == "resolve" => Some(parse_resolve(options).map(Command::Display)),
        [] => Some(Err(Refusal(
            "display requires a subcommand: status or resolve".to_string(),
        ))),
        [_] => Some(Err(Refusal(
            "unknown display command; expected status or resolve".to_string(),
        ))),
        _ => None,
    }
}

fn parse_resolve(options: &DisplayOptions) -> Result<DisplayAction, Refusal> {
    let prefer = options.prefer.clone().ok_or_else(|| {
        Refusal("display resolve requires --prefer <default|WxH@R[i]|max:WxH>".to_string())
    })?;
    Preference::parse(&prefer)?;
    let accept = match options.accept.as_deref() {
        None | Some("any") => None,
        Some(list) => {
            let sizes = list
                .split(',')
                .map(Size::parse)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| Refusal(format!("--accept: {}", err.0)))?;
            Some(sizes)
        }
    };
    Ok(DisplayAction::Resolve { prefer, accept })
}

pub(super) fn execute(
    socket: &Path,
    action: &DisplayAction,
    format: Option<Format>,
) -> Result<i32, Refusal> {
    let (name, payload) = match action {
        DisplayAction::Status => ("display-status", RpcPayload::default()),
        DisplayAction::Resolve { prefer, accept } => (
            "display-resolve",
            RpcPayload {
                prefer: Some(prefer.clone()),
                accept: accept.clone(),
                ..RpcPayload::default()
            },
        ),
    };
    let response = rpc::call(socket, &new_request(name, payload)?, rpc::CLI_TIMEOUT)?;
    render(&response, action, format)
}

fn render(
    response: &RpcResponse,
    action: &DisplayAction,
    format: Option<Format>,
) -> Result<i32, Refusal> {
    if let Some(code) = exit_code(response) {
        return Ok(code);
    }
    let result = response
        .result
        .clone()
        .ok_or_else(|| Refusal("the daemon returned no result".to_string()))?;
    if effective_format(format) == Format::Json {
        println!("{result}");
        return Ok(0);
    }
    match action {
        DisplayAction::Status => {
            let status: DisplayStatus = serde_json::from_value(result)
                .map_err(|err| Refusal(format!("cannot read the display status: {err}")))?;
            print_status(&status);
        }
        DisplayAction::Resolve { .. } => {
            let answer: crate::display::Answer = serde_json::from_value(result)
                .map_err(|err| Refusal(format!("cannot read the display answer: {err}")))?;
            print_rows(
                &["OUTPUT", "CARD", "INDEX", "MODE", "REASON"],
                vec![vec![
                    answer.output.name,
                    answer.output.card,
                    answer.output.index.to_string(),
                    answer.mode.id.to_string(),
                    answer.reason.as_str().to_string(),
                ]],
            );
        }
    }
    Ok(0)
}

fn print_status(status: &DisplayStatus) {
    let rows = status
        .outputs
        .iter()
        .map(|output| {
            vec![
                output.name.clone(),
                output.card.clone(),
                yes_no(output.connected),
                output
                    .index
                    .map_or_else(|| "-".to_string(), |index| index.to_string()),
                output
                    .preferred
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |mode| mode.id.to_string()),
                output.modes.len().to_string(),
            ]
        })
        .collect();
    print_rows(
        &["OUTPUT", "CARD", "CONNECTED", "INDEX", "PREFERRED", "MODES"],
        rows,
    );
    let cap = status
        .cap
        .map_or_else(|| "-".to_string(), |size| size.to_string());
    let device = status.device.as_ref().map_or_else(
        || {
            vec![
                "-".to_string(),
                "-".to_string(),
                status.problem.clone().unwrap_or_default(),
            ]
        },
        |device| {
            vec![
                device.output.name.clone(),
                device.mode.id.to_string(),
                String::new(),
            ]
        },
    );
    println!();
    print_rows(
        &[
            "DEVICE",
            "MODE",
            "CAP",
            "CAP_IGNORED",
            "STORED",
            "PENDING",
            "NOTE",
        ],
        vec![vec![
            device[0].clone(),
            device[1].clone(),
            cap,
            yes_no(status.cap_ignored),
            status.stored.as_ref().map_or_else(
                || "-".to_string(),
                |stored| format!("{} {}", stored.output, stored.mode),
            ),
            status.pending.as_ref().map_or_else(
                || "-".to_string(),
                |pending| format!("{} {}", pending.output, pending.mode),
            ),
            device[2].clone(),
        ]],
    );
}

#[cfg(test)]
mod tests {
    use super::super::parse::parse;
    use super::super::{Cli, Command, Format};
    use super::DisplayAction;
    use crate::display::Size;

    fn cli(values: &[&str]) -> Cli {
        let args: Vec<String> = values.iter().map(|value| value.to_string()).collect();
        parse(&args).expect("parse").expect("cli")
    }

    fn refusal(values: &[&str]) -> String {
        let args: Vec<String> = values.iter().map(|value| value.to_string()).collect();
        parse(&args).expect_err("must be refused").0
    }

    #[test]
    fn status_and_resolve_parse_with_their_options() {
        let status = cli(&["display", "status", "--json"]);
        assert!(matches!(
            status.command,
            Command::Display(DisplayAction::Status)
        ));
        assert_eq!(status.format, Some(Format::Json));

        let resolve = cli(&[
            "display",
            "resolve",
            "--prefer",
            "max:1920x1080",
            "--accept",
            "1280x720,720x480",
        ]);
        match resolve.command {
            Command::Display(DisplayAction::Resolve { prefer, accept }) => {
                assert_eq!(prefer, "max:1920x1080");
                let sizes = accept.expect("sizes");
                assert_eq!(
                    sizes,
                    vec![Size::new(1280, 720).unwrap(), Size::new(720, 480).unwrap()]
                );
            }
            other => panic!("unexpected command {other:?}"),
        }
        match cli(&[
            "display", "resolve", "--prefer", "default", "--accept", "any",
        ])
        .command
        {
            Command::Display(DisplayAction::Resolve { accept, .. }) => assert!(accept.is_none()),
            other => panic!("unexpected command {other:?}"),
        }
    }

    #[test]
    fn invalid_display_commands_are_usage_errors_naming_the_problem() {
        let cases: &[(&[&str], &str)] = &[
            (&["display"], "requires a subcommand"),
            (&["display", "bogus"], "unknown display command"),
            (&["display", "resolve"], "requires --prefer"),
            (
                &["display", "resolve", "--prefer", "fast"],
                "not a display preference",
            ),
            (
                &[
                    "display",
                    "resolve",
                    "--prefer",
                    "default",
                    "--accept",
                    "1280x720,",
                ],
                "--accept",
            ),
            (
                &["display", "resolve", "--prefer", "default", "--accept", ""],
                "--accept",
            ),
            (
                &["display", "status", "--accept", "any"],
                "only valid for 'display resolve'",
            ),
            (
                &["profile", "list", "--prefer", "default"],
                "only valid for 'display resolve'",
            ),
        ];
        for (args, needle) in cases {
            let message = refusal(args);
            assert!(message.contains(needle), "{args:?}: {message}");
        }
    }
}
