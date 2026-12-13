//! `nitropiectl`: the operator CLI. Every command is one request to the
//! running `nitropied`; the CLI never opens the session files or the device
//! database itself.

use crate::bluetooth::{BluetoothDeviceKind, BluetoothOp, BluetoothSnapshot};
use crate::config;
use crate::domain;
use crate::error::Refusal;
use crate::paths;
use crate::protocol;
use crate::rpc::{self, ProfileSummary, RpcPayload, RpcRequest, RpcResponse, Status};
use crate::sys;
use crate::wifi::{Secret, WifiKeyMgmt, WifiOp, WifiSecurity, WifiSnapshot, WifiState};
use std::io::BufRead;
use std::path::{Path, PathBuf};

const DEFAULT_CONFIG_FILE: &str = "/etc/nitropie/profile-config.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Table,
}

/// One `bluetooth` subcommand. Device commands carry either the canonical
/// BlueZ object path or a MAC address that is resolved against the snapshot
/// before the request is sent.
#[derive(Debug)]
enum BluetoothAction {
    Status,
    Power(bool),
    ScanStart,
    ScanStop,
    Pair(BluetoothTarget),
    Connect(BluetoothTarget),
    Disconnect(BluetoothTarget),
    Forget(BluetoothTarget),
}

#[derive(Debug)]
enum BluetoothTarget {
    /// A canonical `/org/bluez/...` object path.
    Path(String),
    Address(String),
}

#[derive(Debug)]
enum WifiAction {
    Status,
    Power(bool),
    Scan,
    Connect {
        ssid: String,
        passphrase_stdin: bool,
    },
    Disconnect,
    Forget {
        ssid: String,
    },
}

#[derive(Debug)]
enum Command {
    Status,
    List,
    PasswordReset(String),
    Bluetooth(BluetoothAction),
    Wifi(WifiAction),
}

#[derive(Debug)]
struct Cli {
    socket: Option<String>,
    config_file: String,
    name: Option<String>,
    format: Option<Format>,
    command: Command,
}

pub const HELP: &str = "\
nitropiectl - manage profiles, Bluetooth and Wi-Fi on a running nitropied

USAGE:
    nitropiectl [OPTIONS] status
    nitropiectl [OPTIONS] profile list [--name <query>]
    nitropiectl [OPTIONS] profile password reset <uuid>
    nitropiectl [OPTIONS] bluetooth status
    nitropiectl [OPTIONS] bluetooth power on|off
    nitropiectl [OPTIONS] bluetooth scan start|stop
    nitropiectl [OPTIONS] bluetooth pair <path-or-address>
    nitropiectl [OPTIONS] bluetooth connect <path-or-address>
    nitropiectl [OPTIONS] bluetooth disconnect <path-or-address>
    nitropiectl [OPTIONS] bluetooth forget <path-or-address>
    nitropiectl [OPTIONS] wifi status
    nitropiectl [OPTIONS] wifi power on|off
    nitropiectl [OPTIONS] wifi scan
    nitropiectl [OPTIONS] wifi connect <ssid> [--passphrase-stdin]
    nitropiectl [OPTIONS] wifi disconnect
    nitropiectl [OPTIONS] wifi forget <ssid>

COMMANDS:
    status                       Show whether a live session child is running.
    profile list                 List profiles from the running daemon.
    profile password reset       Clear a profile's passcode and requirements.
                                 The target is a canonical UUIDv4; display
                                 names are rejected.
    bluetooth status             Show the adapter and the known devices.
                                 'bluetooth list' is an alias.
    bluetooth power on|off       Power the adapter on or off.
    bluetooth scan start|stop    Start or stop discovery.
    bluetooth pair <target>      Pair a device.
    bluetooth connect <target>   Connect a device.
    bluetooth disconnect <target>
                                 Disconnect a device.
    bluetooth forget <target>    Remove a device from BlueZ.
    wifi status                  Show the Wi-Fi snapshot.
                                 'wifi list' is an alias.
    wifi power on|off            Power the Wi-Fi radio on or off.
    wifi scan                    Ask wpa_supplicant for a new scan.
    wifi connect <ssid>          Connect to a network. A saved network is
                                 selected as it is; a visible open network is
                                 added without a credential.
    wifi connect <ssid>
        --passphrase-stdin       Read the passphrase as one line from stdin and
                                 add it with the new network. The trailing CR
                                 and LF are stripped, the buffer is zeroed
                                 after use and the value never appears on the
                                 command line, in output or in an error.
    wifi disconnect              Disconnect the current network.
    wifi forget <ssid>           Remove every saved block of the network.

BLUETOOTH TARGETS:
    A target is either a canonical BlueZ object path (/org/bluez/...) or a
    case-insensitive MAC address (AA:BB:CC:DD:EE:FF). A MAC address is resolved
    against 'bluetooth-snapshot'; an unknown or ambiguous address is refused
    with exit code 2 and no action is sent.

WI-FI NETWORKS:
    An SSID is 1..=32 UTF-8 bytes. A passphrase is 8..63 printable ASCII
    characters or 64 hexadecimal digits; it is only accepted on stdin through
    '--passphrase-stdin'. An empty or invalid passphrase is refused with exit
    code 2 before anything is sent to the daemon.

OPTIONS:
    --name <query>               Case-insensitive substring of the display name.
                                 Only valid for 'profile list'.
    -F, --format <json|table>    Output format. Defaults to a table on a TTY
                                 and JSON otherwise.
    --passphrase-stdin           Read the Wi-Fi passphrase from stdin. Only
                                 valid for 'wifi connect'; a passphrase cannot
                                 be passed as an argument.
    --socket <path>              Daemon socket. Defaults to R/nitropied.sock
                                 from the profile configuration.
    --config-file <path>         Profile configuration file used to find the
                                 session root. Defaults to
                                 /etc/nitropie/profile-config.json.
    -h, --help                   Show this help.

EXIT CODES:
    0    success
    1    nitropied is unavailable or an I/O error occurred
    2    the daemon refused the request, the target was unknown or ambiguous,
         the Wi-Fi SSID or passphrase was invalid, or the command line was
         invalid
";

pub fn run(args: Vec<String>) -> i32 {
    let cli = match parse(&args) {
        Ok(Some(cli)) => cli,
        Ok(None) => return 0,
        Err(err) => return usage_error(&err.0),
    };
    match execute(&cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("nitropiectl: {}", err.0);
            1
        }
    }
}

fn usage_error(message: &str) -> i32 {
    eprintln!("nitropiectl: {message}");
    eprintln!("Try 'nitropiectl --help' for more information.");
    2
}

fn parse(args: &[String]) -> Result<Option<Cli>, Refusal> {
    let mut socket = None;
    let mut config_file = DEFAULT_CONFIG_FILE.to_string();
    let mut name = None;
    let mut format = None;
    let mut passphrase_stdin = false;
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

    let command = match positional.as_slice() {
        [status] if status == "status" => Command::Status,
        [profile, list] if profile == "profile" && list == "list" => Command::List,
        [profile, password, reset, uuid]
            if profile == "profile" && password == "password" && reset == "reset" =>
        {
            if !domain::is_uuid4(uuid) {
                return Err(Refusal(format!(
                    "{uuid:?} is not a canonical UUIDv4; profile password reset only targets a profile id"
                )));
            }
            Command::PasswordReset(uuid.clone())
        }
        [profile, password] if profile == "profile" && password == "password" => {
            return Err(Refusal(
                "profile password requires the 'reset <uuid>' form".to_string(),
            ))
        }
        [bluetooth, status]
            if bluetooth == "bluetooth" && (status == "status" || status == "list") =>
        {
            Command::Bluetooth(BluetoothAction::Status)
        }
        [bluetooth, power, on] if bluetooth == "bluetooth" && power == "power" && on == "on" => {
            Command::Bluetooth(BluetoothAction::Power(true))
        }
        [bluetooth, power, off] if bluetooth == "bluetooth" && power == "power" && off == "off" => {
            Command::Bluetooth(BluetoothAction::Power(false))
        }
        [bluetooth, scan, start] if bluetooth == "bluetooth" && scan == "scan" && start == "start" => {
            Command::Bluetooth(BluetoothAction::ScanStart)
        }
        [bluetooth, scan, stop] if bluetooth == "bluetooth" && scan == "scan" && stop == "stop" => {
            Command::Bluetooth(BluetoothAction::ScanStop)
        }
        [bluetooth, verb, target]
            if bluetooth == "bluetooth"
                && matches!(verb.as_str(), "pair" | "connect" | "disconnect" | "forget") =>
        {
            let target = parse_bluetooth_target(target)?;
            Command::Bluetooth(match verb.as_str() {
                "pair" => BluetoothAction::Pair(target),
                "connect" => BluetoothAction::Connect(target),
                "disconnect" => BluetoothAction::Disconnect(target),
                _ => BluetoothAction::Forget(target),
            })
        }
        [bluetooth, power] if bluetooth == "bluetooth" && power == "power" => {
            return Err(Refusal("bluetooth power requires 'on' or 'off'".to_string()))
        }
        [bluetooth, scan] if bluetooth == "bluetooth" && scan == "scan" => {
            return Err(Refusal(
                "bluetooth scan requires 'start' or 'stop'".to_string(),
            ))
        }
        [bluetooth, verb]
            if bluetooth == "bluetooth"
                && matches!(verb.as_str(), "pair" | "connect" | "disconnect" | "forget") =>
        {
            return Err(Refusal(format!(
                "bluetooth {verb} requires a device path or address"
            )))
        }
        [wifi, status] if wifi == "wifi" && (status == "status" || status == "list") => {
            Command::Wifi(WifiAction::Status)
        }
        [wifi, power, on] if wifi == "wifi" && power == "power" && on == "on" => {
            Command::Wifi(WifiAction::Power(true))
        }
        [wifi, power, off] if wifi == "wifi" && power == "power" && off == "off" => {
            Command::Wifi(WifiAction::Power(false))
        }
        [wifi, power] if wifi == "wifi" && power == "power" => {
            return Err(Refusal("wifi power requires 'on' or 'off'".to_string()))
        }
        [wifi, scan] if wifi == "wifi" && scan == "scan" => Command::Wifi(WifiAction::Scan),
        [wifi, connect, ssid] if wifi == "wifi" && connect == "connect" => {
            Command::Wifi(WifiAction::Connect {
                ssid: parse_ssid(ssid)?,
                passphrase_stdin,
            })
        }
        [wifi, connect] if wifi == "wifi" && connect == "connect" => {
            return Err(Refusal("wifi connect requires an SSID".to_string()))
        }
        [wifi, disconnect] if wifi == "wifi" && disconnect == "disconnect" => {
            Command::Wifi(WifiAction::Disconnect)
        }
        [wifi, forget, ssid] if wifi == "wifi" && forget == "forget" => {
            Command::Wifi(WifiAction::Forget {
                ssid: parse_ssid(ssid)?,
            })
        }
        [wifi, forget] if wifi == "wifi" && forget == "forget" => {
            return Err(Refusal("wifi forget requires an SSID".to_string()))
        }
        [wifi] if wifi == "wifi" => {
            return Err(Refusal(
                "wifi requires a subcommand: status, power, scan, connect, disconnect or forget"
                    .to_string(),
            ))
        }
        [wifi, _] if wifi == "wifi" => {
            return Err(Refusal(
                "unknown wifi command; expected status, power on|off, scan, connect, disconnect or forget"
                    .to_string(),
            ))
        }
        [bluetooth] if bluetooth == "bluetooth" => {
            return Err(Refusal(
                "bluetooth requires a subcommand: status, power, scan, pair, connect, disconnect or forget"
                    .to_string(),
            ))
        }
        [bluetooth, _] if bluetooth == "bluetooth" => {
            return Err(Refusal(
                "unknown bluetooth command; expected status, power on|off, scan start|stop, pair, connect, disconnect or forget"
                    .to_string(),
            ))
        }
        [] => {
            return Err(Refusal(
                "no command given; expected 'status', 'profile list', 'profile password reset <uuid>', a 'bluetooth' command or a 'wifi' command"
                    .to_string(),
            ))
        }
        _ => {
            return Err(Refusal(
                "unknown command; expected 'status', 'profile list', 'profile password reset <uuid>', a 'bluetooth' command or a 'wifi' command"
                    .to_string(),
            ))
        }
    };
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
    Ok(Some(Cli {
        socket,
        config_file,
        name,
        format,
        command,
    }))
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

fn socket_path(cli: &Cli) -> Result<PathBuf, Refusal> {
    if let Some(path) = &cli.socket {
        return paths::check_clean_abs(path, "socket");
    }
    let path = paths::check_clean_abs(&cli.config_file, "config-file")?;
    let raw = paths::read_env_file(&path, "profile-config")?;
    let derived = config::Derived::from_json(&raw)?;
    Ok(derived.session_root.join(rpc::SOCKET_FILE))
}

fn execute(cli: &Cli) -> Result<i32, Refusal> {
    let socket = socket_path(cli)?;
    match &cli.command {
        Command::Status => {
            let request = new_request("session-status", RpcPayload::default())?;
            let response = rpc::call(&socket, &request, rpc::CLI_TIMEOUT)?;
            render_session_status(&response, cli.format)
        }
        Command::List => {
            let request = new_request(
                "profile-list",
                RpcPayload {
                    name: cli.name.clone().filter(|value| !value.is_empty()),
                    ..RpcPayload::default()
                },
            )?;
            let response = rpc::call(&socket, &request, rpc::CLI_TIMEOUT)?;
            render(&response, cli.format)
        }
        Command::PasswordReset(uuid) => {
            let request = new_request(
                "profile-password-reset",
                RpcPayload {
                    target_user_id: Some(uuid.clone()),
                    ..RpcPayload::default()
                },
            )?;
            let response = rpc::call(&socket, &request, rpc::CLI_TIMEOUT)?;
            render(&response, cli.format)
        }
        Command::Bluetooth(action) => execute_bluetooth(&socket, action, cli.format),
        Command::Wifi(action) => execute_wifi(&socket, action, cli.format),
    }
}

fn execute_wifi(
    socket: &Path,
    action: &WifiAction,
    format: Option<Format>,
) -> Result<i32, Refusal> {
    match action {
        WifiAction::Status => {
            let request = new_request("wifi-snapshot", RpcPayload::default())?;
            let response = rpc::call(socket, &request, rpc::CLI_TIMEOUT)?;
            render_wifi_status(&response, format)
        }
        WifiAction::Power(powered) => {
            let request = new_request(
                "wifi-set-powered",
                RpcPayload {
                    powered: Some(*powered),
                    ..RpcPayload::default()
                },
            )?;
            let response = rpc::call(socket, &request, rpc::CLI_TIMEOUT)?;
            render_action(&response, format)
        }
        WifiAction::Scan => wifi_action(socket, "wifi-start-scan", RpcPayload::default(), format),
        WifiAction::Disconnect => {
            wifi_action(socket, "wifi-disconnect", RpcPayload::default(), format)
        }
        WifiAction::Forget { ssid } => wifi_action(
            socket,
            "wifi-forget",
            RpcPayload {
                ssid: Some(ssid.clone()),
                ..RpcPayload::default()
            },
            format,
        ),
        WifiAction::Connect {
            ssid,
            passphrase_stdin: false,
        } => wifi_action(
            socket,
            "wifi-connect",
            RpcPayload {
                ssid: Some(ssid.clone()),
                ..RpcPayload::default()
            },
            format,
        ),
        WifiAction::Connect {
            ssid,
            passphrase_stdin: true,
        } => {
            let secret = passphrase_from_stdin()?;
            if secret.as_bytes().is_empty() {
                eprintln!("nitropiectl: the Wi-Fi passphrase is empty");
                return Ok(2);
            }
            if !WifiState::validate_passphrase(secret.as_bytes()) {
                eprintln!("nitropiectl: {}", WifiState::passphrase_error());
                return Ok(2);
            }
            wifi_action(
                socket,
                "wifi-connect-with-password",
                RpcPayload {
                    ssid: Some(ssid.clone()),
                    passphrase: Some(secret),
                    ..RpcPayload::default()
                },
                format,
            )
        }
    }
}

fn wifi_action(
    socket: &Path,
    action: &str,
    payload: RpcPayload,
    format: Option<Format>,
) -> Result<i32, Refusal> {
    let request = new_request(action, payload)?;
    let response = rpc::call(socket, &request, rpc::CLI_TIMEOUT)?;
    render_action(&response, format)
}

fn passphrase_from_stdin() -> Result<Secret, Refusal> {
    let mut buffer = Vec::new();
    if let Err(error) = std::io::stdin().lock().read_until(b'\n', &mut buffer) {
        crate::wifi::worker::zeroize_volatile(&mut buffer);
        return Err(Refusal(format!(
            "cannot read the Wi-Fi passphrase from stdin: {error}"
        )));
    }
    while matches!(buffer.last(), Some(b'\n') | Some(b'\r')) {
        buffer.pop();
    }
    Ok(Secret::from_bytes(buffer))
}

fn new_request(action: &str, payload: RpcPayload) -> Result<RpcRequest, Refusal> {
    Ok(RpcRequest::new(
        protocol::random_hex(16)?,
        action,
        None,
        None,
        payload,
    ))
}

fn execute_bluetooth(
    socket: &Path,
    action: &BluetoothAction,
    format: Option<Format>,
) -> Result<i32, Refusal> {
    let (name, payload) = match action {
        BluetoothAction::Status => ("bluetooth-snapshot", RpcPayload::default()),
        BluetoothAction::Power(powered) => (
            "bluetooth-set-powered",
            RpcPayload {
                powered: Some(*powered),
                ..RpcPayload::default()
            },
        ),
        BluetoothAction::ScanStart => ("bluetooth-start-discovery", RpcPayload::default()),
        BluetoothAction::ScanStop => ("bluetooth-stop-discovery", RpcPayload::default()),
        BluetoothAction::Pair(target) => match resolve_target(socket, target)? {
            TargetResolution::Path(path) => ("bluetooth-pair", device_payload(path)),
            TargetResolution::Exit(code) => return Ok(code),
        },
        BluetoothAction::Connect(target) => match resolve_target(socket, target)? {
            TargetResolution::Path(path) => ("bluetooth-connect", device_payload(path)),
            TargetResolution::Exit(code) => return Ok(code),
        },
        BluetoothAction::Disconnect(target) => match resolve_target(socket, target)? {
            TargetResolution::Path(path) => ("bluetooth-disconnect", device_payload(path)),
            TargetResolution::Exit(code) => return Ok(code),
        },
        BluetoothAction::Forget(target) => match resolve_target(socket, target)? {
            TargetResolution::Path(path) => ("bluetooth-forget", device_payload(path)),
            TargetResolution::Exit(code) => return Ok(code),
        },
    };
    let request = new_request(name, payload)?;
    let response = rpc::call(socket, &request, rpc::CLI_TIMEOUT)?;
    match action {
        BluetoothAction::Status => render_status(&response, format),
        _ => render_action(&response, format),
    }
}

enum TargetResolution {
    Path(String),
    Exit(i32),
}

fn device_payload(path: String) -> RpcPayload {
    RpcPayload {
        device_path: Some(path),
        ..RpcPayload::default()
    }
}

/// Resolves a target to the canonical `devicePath`. A MAC address costs one
/// `bluetooth-snapshot` request; unknown and ambiguous addresses exit 2 before
/// any action is sent.
fn resolve_target(socket: &Path, target: &BluetoothTarget) -> Result<TargetResolution, Refusal> {
    let path = match target {
        BluetoothTarget::Path(path) => path.clone(),
        BluetoothTarget::Address(address) => {
            let request = new_request("bluetooth-snapshot", RpcPayload::default())?;
            let response = rpc::call(socket, &request, rpc::CLI_TIMEOUT)?;
            if let Some(code) = exit_code(&response) {
                return Ok(TargetResolution::Exit(code));
            }
            let result = response
                .result
                .ok_or_else(|| Refusal("the daemon returned no result".to_string()))?;
            let devices = result
                .get("snapshot")
                .and_then(|snapshot| snapshot.get("devices"))
                .and_then(|devices| devices.as_array())
                .ok_or_else(|| Refusal("the daemon returned no Bluetooth snapshot".to_string()))?;
            let matches: Vec<&str> = devices
                .iter()
                .filter(|device| {
                    device
                        .get("address")
                        .and_then(|value| value.as_str())
                        .map(|value| value.eq_ignore_ascii_case(address))
                        .unwrap_or(false)
                })
                .filter_map(|device| device.get("path").and_then(|value| value.as_str()))
                .collect();
            match matches.as_slice() {
                [path] => path.to_string(),
                [] => {
                    eprintln!("nitropiectl: no Bluetooth device has address {address}");
                    return Ok(TargetResolution::Exit(2));
                }
                many => {
                    eprintln!(
                        "nitropiectl: address {address} matches multiple devices: {}",
                        many.join(", ")
                    );
                    return Ok(TargetResolution::Exit(2));
                }
            }
        }
    };
    Ok(TargetResolution::Path(path))
}

/// The exit code of a refused or fatally failed response, with the daemon's
/// message printed. `None` means the response is `ok`.
fn exit_code(response: &RpcResponse) -> Option<i32> {
    match response.status {
        Status::Ok => None,
        Status::Refused => {
            if let Some(error) = &response.error {
                eprintln!("nitropiectl: {error}");
            }
            Some(2)
        }
        Status::Fatal => {
            if let Some(error) = &response.error {
                eprintln!("nitropiectl: {error}");
            }
            Some(1)
        }
    }
}

fn render_session_status(response: &RpcResponse, format: Option<Format>) -> Result<i32, Refusal> {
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
    let live = result
        .get("live")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let pid = result
        .get("pid")
        .and_then(|value| value.as_i64())
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_string());
    let source = result
        .get("source")
        .and_then(|value| value.as_str())
        .unwrap_or("-")
        .to_string();
    print_rows(
        &["LIVE", "PID", "SOURCE"],
        vec![vec![yes_no(live), pid, source]],
    );
    Ok(0)
}

fn effective_format(format: Option<Format>) -> Format {
    format.unwrap_or(if sys::is_tty(1) {
        Format::Table
    } else {
        Format::Json
    })
}

fn render(response: &RpcResponse, format: Option<Format>) -> Result<i32, Refusal> {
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
    if let Some(profiles) = result.get("profiles") {
        let rows: Vec<ProfileSummary> = serde_json::from_value(profiles.clone())
            .map_err(|err| Refusal(format!("cannot read the profile list: {err}")))?;
        print_table(&rows);
    } else if let Some(profile) = result.get("profile") {
        let row: ProfileSummary = serde_json::from_value(profile.clone())
            .map_err(|err| Refusal(format!("cannot read the profile: {err}")))?;
        print_table(&[row]);
    } else {
        println!("{result}");
    }
    Ok(0)
}

fn render_status(response: &RpcResponse, format: Option<Format>) -> Result<i32, Refusal> {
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
    let snapshot = result
        .get("snapshot")
        .cloned()
        .ok_or_else(|| Refusal("the daemon returned no Bluetooth snapshot".to_string()))?;
    let snapshot: BluetoothSnapshot = serde_json::from_value(snapshot)
        .map_err(|err| Refusal(format!("cannot read the Bluetooth snapshot: {err}")))?;
    print_snapshot_table(&snapshot);
    Ok(0)
}

fn render_wifi_status(response: &RpcResponse, format: Option<Format>) -> Result<i32, Refusal> {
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
    let snapshot = result
        .get("snapshot")
        .cloned()
        .ok_or_else(|| Refusal("the daemon returned no Wi-Fi snapshot".to_string()))?;
    let snapshot: WifiSnapshot = serde_json::from_value(snapshot)
        .map_err(|err| Refusal(format!("cannot read the Wi-Fi snapshot: {err}")))?;
    print_wifi_table(&snapshot);
    Ok(0)
}

fn render_action(response: &RpcResponse, format: Option<Format>) -> Result<i32, Refusal> {
    if let Some(code) = exit_code(response) {
        return Ok(code);
    }
    let result = response
        .result
        .clone()
        .ok_or_else(|| Refusal("the daemon returned no result".to_string()))?;
    if effective_format(format) == Format::Json {
        println!("{result}");
    } else if result.get("accepted").and_then(|value| value.as_bool()) == Some(true) {
        println!("accepted");
    } else {
        println!("{result}");
    }
    Ok(0)
}

fn print_table(rows: &[ProfileSummary]) {
    let headers = [
        "ID", "NAME", "ROLE", "LOGIN", "KIOSK", "MUST_SET", "PASSCODE",
    ];
    let rows = rows
        .iter()
        .map(|row| {
            vec![
                row.id.clone(),
                row.display_name.clone(),
                row.role.clone(),
                yes_no(row.require_for_login),
                yes_no(row.require_for_kiosk),
                yes_no(row.must_set_password),
                yes_no(row.has_passcode),
            ]
        })
        .collect();
    print_rows(&headers, rows);
}

fn print_wifi_table(snapshot: &WifiSnapshot) {
    if snapshot.available {
        print_rows(
            &[
                "INTERFACE",
                "POWERED",
                "HARD_BLOCKED",
                "STATE",
                "CONNECTED",
                "ACTIVE_SSID",
                "IP",
                "ERROR",
            ],
            vec![vec![
                table_value(&snapshot.interface_name),
                yes_no(snapshot.powered),
                yes_no(snapshot.hard_blocked),
                table_value(&snapshot.state),
                yes_no(snapshot.connected),
                table_value(&snapshot.active_ssid),
                table_value(&snapshot.ip_address),
                table_value(&snapshot.last_error),
            ]],
        );
    } else {
        print_rows(
            &["INTERFACE", "ERROR"],
            vec![vec![
                "(unavailable)".to_string(),
                table_value(&snapshot.last_error),
            ]],
        );
    }
    if snapshot.networks.is_empty() {
        println!();
        println!("no known networks");
        return;
    }
    println!();
    let rows = snapshot
        .networks
        .iter()
        .map(|network| {
            vec![
                network.ssid.clone(),
                wifi_security_name(network.security),
                wifi_key_mgmt_name(network.preferred_key_mgmt),
                yes_no(network.visible),
                yes_no(network.saved),
                yes_no(network.connected),
                network.rssi.to_string(),
                network.signal.to_string(),
                wifi_pending_name(network.pending),
            ]
        })
        .collect();
    print_rows(
        &[
            "SSID",
            "SECURITY",
            "KEY_MGMT",
            "VISIBLE",
            "SAVED",
            "CONNECTED",
            "RSSI",
            "SIGNAL",
            "PENDING",
        ],
        rows,
    );
}

fn table_value(value: &str) -> String {
    if value.is_empty() {
        "-".to_string()
    } else {
        value.to_string()
    }
}

fn wifi_security_name(security: WifiSecurity) -> String {
    match security {
        WifiSecurity::Open => "open",
        WifiSecurity::Personal => "personal",
        WifiSecurity::Enterprise => "enterprise",
    }
    .to_string()
}

fn wifi_key_mgmt_name(key_mgmt: WifiKeyMgmt) -> String {
    match key_mgmt {
        WifiKeyMgmt::None => "none",
        WifiKeyMgmt::WpaPsk => "wpaPsk",
        WifiKeyMgmt::Sae => "sae",
        WifiKeyMgmt::WpaEap => "wpaEap",
    }
    .to_string()
}

fn wifi_pending_name(pending: WifiOp) -> String {
    match pending {
        WifiOp::None => "-",
        WifiOp::Connecting => "connecting",
        WifiOp::Disconnecting => "disconnecting",
        WifiOp::Forgetting => "forgetting",
    }
    .to_string()
}

fn print_snapshot_table(snapshot: &BluetoothSnapshot) {
    if snapshot.available {
        print_rows(
            &["ADAPTER", "POWERED", "DISCOVERING", "NAME", "ADDRESS"],
            vec![vec![
                snapshot.adapter_path.clone(),
                yes_no(snapshot.powered),
                yes_no(snapshot.discovering),
                snapshot.adapter_name.clone(),
                snapshot.adapter_address.clone(),
            ]],
        );
    } else {
        let error = if snapshot.last_error.is_empty() {
            "-".to_string()
        } else {
            snapshot.last_error.clone()
        };
        print_rows(
            &["ADAPTER", "ERROR"],
            vec![vec!["(unavailable)".to_string(), error]],
        );
    }
    if snapshot.devices.is_empty() {
        println!();
        println!("no known devices");
        return;
    }
    println!();
    let rows = snapshot
        .devices
        .iter()
        .map(|device| {
            vec![
                device.path.clone(),
                device.name.clone(),
                device.address.clone(),
                kind_name(device.kind),
                yes_no(device.paired),
                yes_no(device.trusted),
                yes_no(device.connected),
                if device.battery < 0 {
                    "-".to_string()
                } else {
                    device.battery.to_string()
                },
                device.rssi.to_string(),
                pending_name(device.pending),
            ]
        })
        .collect();
    print_rows(
        &[
            "PATH",
            "NAME",
            "ADDRESS",
            "KIND",
            "PAIRED",
            "TRUSTED",
            "CONNECTED",
            "BATTERY",
            "RSSI",
            "PENDING",
        ],
        rows,
    );
}

fn print_rows(headers: &[&str], rows: Vec<Vec<String>>) {
    let mut cells: Vec<Vec<String>> = vec![headers.iter().map(|value| value.to_string()).collect()];
    cells.extend(rows);
    let mut widths = vec![0usize; headers.len()];
    for line in &cells {
        for (index, cell) in line.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }
    for line in cells {
        let mut output = String::new();
        for (index, cell) in line.iter().enumerate() {
            if index > 0 {
                output.push_str("  ");
            }
            output.push_str(cell);
            if index + 1 < line.len() {
                let padding = widths[index].saturating_sub(cell.chars().count());
                output.push_str(&" ".repeat(padding));
            }
        }
        println!("{}", output.trim_end());
    }
}

fn kind_name(kind: BluetoothDeviceKind) -> String {
    match kind {
        BluetoothDeviceKind::Controller => "controller",
        BluetoothDeviceKind::Keyboard => "keyboard",
        BluetoothDeviceKind::Mouse => "mouse",
        BluetoothDeviceKind::Headset => "headset",
        BluetoothDeviceKind::Speaker => "speaker",
        BluetoothDeviceKind::Other => "other",
    }
    .to_string()
}

fn pending_name(pending: BluetoothOp) -> String {
    match pending {
        BluetoothOp::None => "-",
        BluetoothOp::Pairing => "pairing",
        BluetoothOp::Connecting => "connecting",
        BluetoothOp::Disconnecting => "disconnecting",
        BluetoothOp::Removing => "removing",
    }
    .to_string()
}

fn yes_no(value: bool) -> String {
    if value {
        "yes".to_string()
    } else {
        "no".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn parses_the_two_documented_commands() {
        let cli = parse(&args(&["status"])).expect("parse").expect("cli");
        assert!(matches!(cli.command, Command::Status));
        let cli = parse(&args(&["profile", "list"]))
            .expect("parse")
            .expect("cli");
        assert!(matches!(cli.command, Command::List));
        let cli = parse(&args(&[
            "profile",
            "password",
            "reset",
            "aaa11111-1111-4111-8111-111111111111",
        ]))
        .expect("parse")
        .expect("cli");
        assert!(matches!(cli.command, Command::PasswordReset(_)));
    }

    #[test]
    fn parses_every_bluetooth_subcommand() {
        for values in [
            &["bluetooth", "status"][..],
            &["bluetooth", "list"],
            &["bluetooth", "power", "on"],
            &["bluetooth", "power", "off"],
            &["bluetooth", "scan", "start"],
            &["bluetooth", "scan", "stop"],
            &["bluetooth", "pair", "/org/bluez/hci0/dev_AA"],
            &["bluetooth", "connect", "aa:bb:cc:dd:ee:01"],
            &["bluetooth", "disconnect", "/org/bluez/hci0/dev_AA"],
            &["bluetooth", "forget", "AA:BB:CC:DD:EE:01"],
        ] {
            let cli = parse(&args(values))
                .unwrap_or_else(|error| panic!("{values:?}: {}", error.0))
                .expect("cli");
            assert!(matches!(cli.command, Command::Bluetooth(_)), "{values:?}");
        }
    }

    #[test]
    fn mac_addresses_are_normalized_and_malformed_targets_are_refused() {
        let cli = parse(&args(&["bluetooth", "pair", "aa:bb:cc:dd:ee:01"]))
            .expect("parse")
            .expect("cli");
        match cli.command {
            Command::Bluetooth(BluetoothAction::Pair(BluetoothTarget::Address(address))) => {
                assert_eq!(address, "AA:BB:CC:DD:EE:01");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        for target in [
            "nonsense",
            "AA:BB:CC:DD:EE",
            "AA:BB:CC:DD:EE:GG",
            "/org/bluez/../etc",
            "/org/bluez/hci0/",
        ] {
            assert!(
                parse(&args(&["bluetooth", "pair", target])).is_err(),
                "{target:?} must be refused"
            );
        }
    }

    #[test]
    fn rejects_a_display_name_as_the_reset_target() {
        let error = parse(&args(&["profile", "password", "reset", "Root"])).unwrap_err();
        assert!(error.0.contains("UUIDv4"), "{}", error.0);
    }

    #[test]
    fn parses_every_wifi_subcommand() {
        for values in [
            &["wifi", "status"][..],
            &["wifi", "list"],
            &["wifi", "power", "on"],
            &["wifi", "power", "off"],
            &["wifi", "scan"],
            &["wifi", "connect", "Cafe"],
            &["wifi", "connect", "Cafe", "--passphrase-stdin"],
            &["wifi", "disconnect"],
            &["wifi", "forget", "Cafe"],
        ] {
            let cli = parse(&args(values))
                .unwrap_or_else(|error| panic!("{values:?}: {}", error.0))
                .expect("cli");
            assert!(matches!(cli.command, Command::Wifi(_)), "{values:?}");
        }
    }

    #[test]
    fn wifi_ssids_are_one_to_thirty_two_bytes() {
        let longest = "x".repeat(32);
        assert!(parse(&args(&["wifi", "connect", &longest])).is_ok());
        assert!(parse(&args(&["wifi", "forget", &longest])).is_ok());

        let too_long = "x".repeat(33);
        for values in [
            &["wifi", "connect", ""][..],
            &["wifi", "connect", &too_long],
            &["wifi", "forget", ""],
            &["wifi", "forget", &too_long],
        ] {
            let error = parse(&args(values)).expect_err("an invalid SSID is refused");
            assert!(error.0.contains("SSID"), "{values:?}: {}", error.0);
        }
    }

    #[test]
    fn the_passphrase_flag_only_exists_on_stdin() {
        assert!(HELP.contains("--passphrase-stdin"), "{HELP}");
        assert!(
            !HELP.contains("--passphrase "),
            "a passphrase must never be advertised as an argument"
        );
        for values in [
            &["wifi", "connect", "Cafe", "--passphrase", "secret"][..],
            &["wifi", "connect", "Cafe", "--passphrase=secret"],
            &["wifi", "status", "--passphrase-stdin"],
            &["bluetooth", "status", "--passphrase-stdin"],
            &["profile", "list", "--passphrase-stdin"],
        ] {
            let error = parse(&args(values)).expect_err("the flag must be refused");
            assert!(
                !error.0.contains("secret"),
                "{values:?} echoed the credential: {}",
                error.0
            );
        }
    }

    #[test]
    fn malformed_wifi_commands_are_refused() {
        for values in [
            &["wifi"][..],
            &["wifi", "power"],
            &["wifi", "power", "maybe"],
            &["wifi", "connect"],
            &["wifi", "forget"],
            &["wifi", "scan", "now"],
            &["wifi", "status", "extra"],
            &["wifi", "connect", "Cafe", "extra"],
        ] {
            assert!(parse(&args(values)).is_err(), "{values:?}");
        }
    }

    #[test]
    fn rejects_unknown_commands_and_options() {
        assert!(parse(&args(&[])).is_err());
        assert!(parse(&args(&["profile", "delete"])).is_err());
        assert!(parse(&args(&["--name", "x", "profile", "list", "--bogus"])).is_err());
        assert!(parse(&args(&["profile", "list", "--format", "yaml"])).is_err());
        assert!(parse(&args(&["bluetooth"])).is_err());
        assert!(parse(&args(&["bluetooth", "power"])).is_err());
        assert!(parse(&args(&["bluetooth", "power", "maybe"])).is_err());
        assert!(parse(&args(&["bluetooth", "scan"])).is_err());
        assert!(parse(&args(&["bluetooth", "scan", "pause"])).is_err());
        assert!(parse(&args(&["bluetooth", "pair"])).is_err());
        assert!(parse(&args(&["--name", "x", "bluetooth", "status"])).is_err());
    }
}
