use super::display::{self, DisplayOptions};
use super::{BluetoothAction, BluetoothTarget, Cli, Command, Format, WifiAction, HELP};
use crate::domain;
use crate::error::Refusal;
use crate::rpc;

struct ParsedOptions {
    socket: Option<String>,
    config_file: String,
    name: Option<String>,
    format: Option<Format>,
    passphrase_stdin: bool,
    display: DisplayOptions,
    positional: Vec<String>,
}

pub(super) fn parse(args: &[String]) -> Result<Option<Cli>, Refusal> {
    let Some(options) = parse_options(args)? else {
        return Ok(None);
    };
    let command = parse_command(
        &options.positional,
        options.passphrase_stdin,
        &options.display,
    )?;
    validate_options(
        options.name.as_deref(),
        options.passphrase_stdin,
        &options.display,
        &command,
    )?;
    Ok(Some(Cli {
        socket: options.socket,
        config_file: options.config_file,
        name: options.name,
        format: options.format,
        command,
    }))
}

fn parse_options(args: &[String]) -> Result<Option<ParsedOptions>, Refusal> {
    let mut socket = None;
    let mut config_file = super::DEFAULT_CONFIG_FILE.to_string();
    let mut name = None;
    let mut format = None;
    let mut passphrase_stdin = false;
    let mut display = DisplayOptions::default();
    let mut positional: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            "--socket" => socket = Some(next_value(args, &mut index, "--socket")?),
            "--config-file" => config_file = next_value(args, &mut index, "--config-file")?,
            "--name" => name = Some(next_value(args, &mut index, "--name")?),
            "--passphrase-stdin" => passphrase_stdin = true,
            "--prefer" => display.prefer = Some(next_value(args, &mut index, "--prefer")?),
            "--accept" => display.accept = Some(next_value(args, &mut index, "--accept")?),
            "--output" => display.output = Some(next_value(args, &mut index, "--output")?),
            "--mode" => display.mode = Some(next_value(args, &mut index, "--mode")?),
            "--json" => format = Some(Format::Json),
            "-F" | "--format" => {
                let value = next_value(args, &mut index, "--format")?;
                format = Some(match value.as_str() {
                    "json" => Format::Json,
                    "table" => Format::Table,
                    other => {
                        return Err(Refusal(format!(
                            "--format must be json or table, not {other:?}"
                        )))
                    }
                });
            }
            other if other.starts_with("--passphrase") => {
                return Err(Refusal(
                    "a Wi-Fi passphrase cannot be passed as an argument; use --passphrase-stdin"
                        .to_string(),
                ))
            }
            other if other.starts_with('-') => {
                return Err(Refusal(format!("unknown option {other:?}")))
            }
            other => positional.push(other.to_string()),
        }
        index += 1;
    }
    Ok(Some(ParsedOptions {
        socket,
        config_file,
        name,
        format,
        passphrase_stdin,
        display,
        positional,
    }))
}

fn parse_command(
    positional: &[String],
    passphrase_stdin: bool,
    display_options: &DisplayOptions,
) -> Result<Command, Refusal> {
    match positional {
        [status] if status == "status" => Ok(Command::Status),
        [profile, list] if profile == "profile" && list == "list" => Ok(Command::List),
        [profile, password, reset, uuid]
            if profile == "profile" && password == "password" && reset == "reset" =>
        {
            parse_password_reset(uuid)
        }
        [profile, password] if profile == "profile" && password == "password" => Err(Refusal(
            "profile password requires the 'reset <uuid>' form".to_string(),
        )),
        [first, rest @ ..] if first == "bluetooth" => parse_bluetooth_command(rest)
            .unwrap_or_else(|| Err(unknown_command())),
        [first, rest @ ..] if first == "wifi" => {
            parse_wifi_command(rest, passphrase_stdin).unwrap_or_else(|| Err(unknown_command()))
        }
        [first, rest @ ..] if first == "display" => {
            display::parse_command(rest, display_options).unwrap_or_else(|| Err(unknown_command()))
        }
        [] => Err(Refusal(
            "no command given; expected 'status', 'profile list', 'profile password reset <uuid>', a 'bluetooth', 'wifi' or 'display' command"
                .to_string(),
        )),
        _ => Err(unknown_command()),
    }
}

fn unknown_command() -> Refusal {
    Refusal(
        "unknown command; expected 'status', 'profile list', 'profile password reset <uuid>', a 'bluetooth', 'wifi' or 'display' command"
            .to_string(),
    )
}

fn parse_password_reset(uuid: &str) -> Result<Command, Refusal> {
    if !domain::is_uuid4(uuid) {
        return Err(Refusal(format!(
            "{uuid:?} is not a canonical UUIDv4; profile password reset only targets a profile id"
        )));
    }
    Ok(Command::PasswordReset(uuid.to_string()))
}

fn parse_bluetooth_command(rest: &[String]) -> Option<Result<Command, Refusal>> {
    match rest {
        [status] if status == "status" || status == "list" => {
            Some(Ok(Command::Bluetooth(BluetoothAction::Status)))
        }
        [power, on] if power == "power" && on == "on" => {
            Some(Ok(Command::Bluetooth(BluetoothAction::Power(true))))
        }
        [power, off] if power == "power" && off == "off" => {
            Some(Ok(Command::Bluetooth(BluetoothAction::Power(false))))
        }
        [scan, start] if scan == "scan" && start == "start" => {
            Some(Ok(Command::Bluetooth(BluetoothAction::ScanStart)))
        }
        [scan, stop] if scan == "scan" && stop == "stop" => {
            Some(Ok(Command::Bluetooth(BluetoothAction::ScanStop)))
        }
        [verb, target]
            if matches!(verb.as_str(), "pair" | "connect" | "disconnect" | "forget") =>
        {
            Some(
                parse_bluetooth_target(target).map(|target| {
                    Command::Bluetooth(match verb.as_str() {
                        "pair" => BluetoothAction::Pair(target),
                        "connect" => BluetoothAction::Connect(target),
                        "disconnect" => BluetoothAction::Disconnect(target),
                        _ => BluetoothAction::Forget(target),
                    })
                }),
            )
        }
        [power] if power == "power" => Some(Err(Refusal(
            "bluetooth power requires 'on' or 'off'".to_string(),
        ))),
        [scan] if scan == "scan" => Some(Err(Refusal(
            "bluetooth scan requires 'start' or 'stop'".to_string(),
        ))),
        [verb] if matches!(verb.as_str(), "pair" | "connect" | "disconnect" | "forget") => {
            Some(Err(Refusal(format!(
                "bluetooth {verb} requires a device path or address"
            ))))
        }
        [] => Some(Err(Refusal(
            "bluetooth requires a subcommand: status, power, scan, pair, connect, disconnect or forget"
                .to_string(),
        ))),
        [_] => Some(Err(Refusal(
            "unknown bluetooth command; expected status, power on|off, scan start|stop, pair, connect, disconnect or forget"
                .to_string(),
        ))),
        _ => None,
    }
}

fn parse_wifi_command(rest: &[String], passphrase_stdin: bool) -> Option<Result<Command, Refusal>> {
    match rest {
        [status] if status == "status" || status == "list" => {
            Some(Ok(Command::Wifi(WifiAction::Status)))
        }
        [power, on] if power == "power" && on == "on" => {
            Some(Ok(Command::Wifi(WifiAction::Power(true))))
        }
        [power, off] if power == "power" && off == "off" => {
            Some(Ok(Command::Wifi(WifiAction::Power(false))))
        }
        [power] if power == "power" => Some(Err(Refusal(
            "wifi power requires 'on' or 'off'".to_string(),
        ))),
        [scan] if scan == "scan" => Some(Ok(Command::Wifi(WifiAction::Scan))),
        [connect, ssid] if connect == "connect" => Some(parse_ssid(ssid).map(|ssid| {
            Command::Wifi(WifiAction::Connect {
                ssid,
                passphrase_stdin,
            })
        })),
        [connect] if connect == "connect" => Some(Err(Refusal(
            "wifi connect requires an SSID".to_string(),
        ))),
        [disconnect] if disconnect == "disconnect" => {
            Some(Ok(Command::Wifi(WifiAction::Disconnect)))
        }
        [forget, ssid] if forget == "forget" => Some(
            parse_ssid(ssid).map(|ssid| Command::Wifi(WifiAction::Forget { ssid })),
        ),
        [forget] if forget == "forget" => Some(Err(Refusal(
            "wifi forget requires an SSID".to_string(),
        ))),
        [] => Some(Err(Refusal(
            "wifi requires a subcommand: status, power, scan, connect, disconnect or forget"
                .to_string(),
        ))),
        [_] => Some(Err(Refusal(
            "unknown wifi command; expected status, power on|off, scan, connect, disconnect or forget"
                .to_string(),
        ))),
        _ => None,
    }
}

fn validate_options(
    name: Option<&str>,
    passphrase_stdin: bool,
    display_options: &DisplayOptions,
    command: &Command,
) -> Result<(), Refusal> {
    if display_options.any() && !matches!(command, Command::Display(_)) {
        return Err(Refusal(display::MISPLACED_OPTIONS.to_string()));
    }
    if name.is_some() && !matches!(command, Command::List) {
        return Err(Refusal(
            "--name is only valid for 'profile list'".to_string(),
        ));
    }
    if passphrase_stdin
        && !matches!(
            command,
            Command::Wifi(WifiAction::Connect {
                passphrase_stdin: true,
                ..
            })
        )
    {
        return Err(Refusal(
            "--passphrase-stdin is only valid for 'wifi connect'".to_string(),
        ));
    }
    Ok(())
}

fn parse_ssid(value: &str) -> Result<String, Refusal> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(Refusal(format!(
            "{value:?} is not a Wi-Fi SSID; an SSID is 1..=32 UTF-8 bytes"
        )));
    }
    Ok(value.to_string())
}

fn parse_bluetooth_target(value: &str) -> Result<BluetoothTarget, Refusal> {
    if value.starts_with("/org/bluez/") {
        if !rpc::is_valid_device_path(value) {
            return Err(Refusal(format!(
                "{value:?} is not a valid BlueZ device path"
            )));
        }
        return Ok(BluetoothTarget::Path(value.to_string()));
    }
    if is_mac_address(value) {
        return Ok(BluetoothTarget::Address(value.to_ascii_uppercase()));
    }
    if value.starts_with('/') {
        return Err(Refusal(format!(
            "{value:?} is not a canonical /org/bluez/... device path"
        )));
    }
    Err(Refusal(format!(
        "{value:?} is neither an /org/bluez/... device path nor an AA:BB:CC:DD:EE:FF address"
    )))
}

fn is_mac_address(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if index % 3 == 2 {
            *byte == b':'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, Refusal> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| Refusal(format!("{flag} requires a value")))
}
