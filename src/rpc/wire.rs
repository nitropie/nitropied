use crate::device::UserRow;
use crate::error::Refusal;
use crate::protocol;
use crate::protocol::Action;
use crate::sys;
use serde::Deserialize;
use serde::Serialize;
use std::time::Duration;
use std::time::Instant;

pub const RPC_REQUEST_SCHEMA: &str = "nitropie.rpc-request";
pub const RPC_RESPONSE_SCHEMA: &str = "nitropie.rpc-response";
pub const RPC_EVENT_SCHEMA: &str = "nitropie.rpc-event";
pub const RPC_VERSION: u32 = 1;
pub const SOCKET_FILE: &str = "nitropied.sock";
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const SERVER_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
pub const CLI_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_PENDING_CONNECTIONS: usize = 32;
/// Long-lived snapshot subscribers. They are exempt from the read deadline but
/// bounded so a member of the session group cannot exhaust the daemon.
pub const MAX_SUBSCRIBERS: usize = 8;

/// The snapshot channels a client may subscribe to. The list is validated at
/// the edge so later topics need no new framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    Bluetooth,
    Wifi,
    Display,
}

impl Topic {
    pub const ALL: [Topic; 3] = [Topic::Bluetooth, Topic::Wifi, Topic::Display];

    pub fn name(self) -> &'static str {
        match self {
            Topic::Bluetooth => "bluetooth",
            Topic::Wifi => "wifi",
            Topic::Display => "display",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "bluetooth" => Some(Topic::Bluetooth),
            "wifi" => Some(Topic::Wifi),
            "display" => Some(Topic::Display),
            _ => None,
        }
    }
}

/// The snapshot a topic publishes before any hardware worker has reported.
/// It is the canonical snapshot type's default, so the schema has exactly one
/// definition per topic.
pub fn unavailable_bluetooth_snapshot() -> serde_json::Value {
    serde_json::to_value(crate::bluetooth::BluetoothSnapshot::default())
        .expect("the Bluetooth snapshot serializes to JSON")
}

pub fn unavailable_wifi_snapshot() -> serde_json::Value {
    serde_json::to_value(crate::wifi::WifiSnapshot::default())
        .expect("the Wi-Fi snapshot serializes to JSON")
}

pub fn unavailable_display_snapshot() -> serde_json::Value {
    serde_json::to_value(crate::display::DisplayStatus::unavailable(
        "the display status has not been read yet",
    ))
    .expect("the display status serializes to JSON")
}

pub(super) fn unavailable_snapshot(topic: Topic) -> serde_json::Value {
    match topic {
        Topic::Bluetooth => unavailable_bluetooth_snapshot(),
        Topic::Wifi => unavailable_wifi_snapshot(),
        Topic::Display => unavailable_display_snapshot(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BluetoothAction {
    Snapshot,
    SetPowered,
    StartDiscovery,
    StopDiscovery,
    Pair,
    Connect,
    Disconnect,
    Forget,
    SetPairingEnabled,
}

impl BluetoothAction {
    pub fn name(self) -> &'static str {
        match self {
            BluetoothAction::Snapshot => "bluetooth-snapshot",
            BluetoothAction::SetPowered => "bluetooth-set-powered",
            BluetoothAction::StartDiscovery => "bluetooth-start-discovery",
            BluetoothAction::StopDiscovery => "bluetooth-stop-discovery",
            BluetoothAction::Pair => "bluetooth-pair",
            BluetoothAction::Connect => "bluetooth-connect",
            BluetoothAction::Disconnect => "bluetooth-disconnect",
            BluetoothAction::Forget => "bluetooth-forget",
            BluetoothAction::SetPairingEnabled => "bluetooth-set-pairing-enabled",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "bluetooth-snapshot" => Some(BluetoothAction::Snapshot),
            "bluetooth-set-powered" => Some(BluetoothAction::SetPowered),
            "bluetooth-start-discovery" => Some(BluetoothAction::StartDiscovery),
            "bluetooth-stop-discovery" => Some(BluetoothAction::StopDiscovery),
            "bluetooth-pair" => Some(BluetoothAction::Pair),
            "bluetooth-connect" => Some(BluetoothAction::Connect),
            "bluetooth-disconnect" => Some(BluetoothAction::Disconnect),
            "bluetooth-forget" => Some(BluetoothAction::Forget),
            "bluetooth-set-pairing-enabled" => Some(BluetoothAction::SetPairingEnabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiAction {
    Snapshot,
    SetPowered,
    StartScan,
    Connect,
    ConnectWithPassword,
    Disconnect,
    Forget,
}

impl WifiAction {
    pub fn name(self) -> &'static str {
        match self {
            WifiAction::Snapshot => "wifi-snapshot",
            WifiAction::SetPowered => "wifi-set-powered",
            WifiAction::StartScan => "wifi-start-scan",
            WifiAction::Connect => "wifi-connect",
            WifiAction::ConnectWithPassword => "wifi-connect-with-password",
            WifiAction::Disconnect => "wifi-disconnect",
            WifiAction::Forget => "wifi-forget",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "wifi-snapshot" => Some(WifiAction::Snapshot),
            "wifi-set-powered" => Some(WifiAction::SetPowered),
            "wifi-start-scan" => Some(WifiAction::StartScan),
            "wifi-connect" => Some(WifiAction::Connect),
            "wifi-connect-with-password" => Some(WifiAction::ConnectWithPassword),
            "wifi-disconnect" => Some(WifiAction::Disconnect),
            "wifi-forget" => Some(WifiAction::Forget),
            _ => None,
        }
    }
}

/// The read-only device-settings operations authorized by
/// `authorize_device_settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSettingsAction {
    Scope,
    Revisions,
    Head,
}

impl DeviceSettingsAction {
    pub fn name(self) -> &'static str {
        match self {
            DeviceSettingsAction::Scope => "device-settings-scope",
            DeviceSettingsAction::Revisions => "device-settings-revisions",
            DeviceSettingsAction::Head => "device-settings-head",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "device-settings-scope" => Some(DeviceSettingsAction::Scope),
            "device-settings-revisions" => Some(DeviceSettingsAction::Revisions),
            "device-settings-head" => Some(DeviceSettingsAction::Head),
            _ => None,
        }
    }
}

/// The display operations. `Status` and `Resolve` need only the uid gate of
/// `authorize_display`; the rest change the device selection and need
/// `authorize_display_admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayAction {
    Status,
    Resolve,
    Apply,
    Confirm,
    Revert,
}

impl DisplayAction {
    pub fn name(self) -> &'static str {
        match self {
            DisplayAction::Status => "display-status",
            DisplayAction::Resolve => "display-resolve",
            DisplayAction::Apply => "display-apply",
            DisplayAction::Confirm => "display-confirm",
            DisplayAction::Revert => "display-revert",
        }
    }

    pub fn mutates(self) -> bool {
        matches!(
            self,
            DisplayAction::Apply | DisplayAction::Confirm | DisplayAction::Revert
        )
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "display-status" => Some(DisplayAction::Status),
            "display-resolve" => Some(DisplayAction::Resolve),
            "display-apply" => Some(DisplayAction::Apply),
            "display-confirm" => Some(DisplayAction::Confirm),
            "display-revert" => Some(DisplayAction::Revert),
            _ => None,
        }
    }
}

/// One RPC operation. Profile mutations are the session actions the supervisor
/// used to restart the child for; the two profile operations have no live
/// session and are served to an operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Live(Action),
    ProfileList,
    ProfilePasswordReset,
    SessionStatus,
    /// Turns the connection into a long-lived snapshot subscriber.
    Subscribe,
    Bluetooth(BluetoothAction),
    Wifi(WifiAction),
    DeviceSettings(DeviceSettingsAction),
    Display(DisplayAction),
}

impl Op {
    pub fn name(self) -> &'static str {
        match self {
            Op::Live(action) => action.as_str(),
            Op::ProfileList => "profile-list",
            Op::ProfilePasswordReset => "profile-password-reset",
            Op::SessionStatus => "session-status",
            Op::Subscribe => "subscribe",
            Op::Bluetooth(action) => action.name(),
            Op::Wifi(action) => action.name(),
            Op::DeviceSettings(action) => action.name(),
            Op::Display(action) => action.name(),
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "profile-list" => Some(Op::ProfileList),
            "profile-password-reset" => Some(Op::ProfilePasswordReset),
            "session-status" => Some(Op::SessionStatus),
            "subscribe" => Some(Op::Subscribe),
            other => DeviceSettingsAction::parse(other)
                .map(Op::DeviceSettings)
                .or_else(|| DisplayAction::parse(other).map(Op::Display))
                .or_else(|| BluetoothAction::parse(other).map(Op::Bluetooth))
                .or_else(|| WifiAction::parse(other).map(Op::Wifi))
                .or_else(|| Action::parse(other).map(Op::Live)),
        }
    }

    pub fn is_operator(self) -> bool {
        matches!(
            self,
            Op::ProfileList | Op::ProfilePasswordReset | Op::SessionStatus
        )
    }
}

/// The wire form of one request. `payload` carries the same fields as the
/// session request, so a moved action needs no new vocabulary.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RpcRequest {
    pub schema: String,
    pub version: u32,
    pub request_id: String,
    pub action: String,
    #[serde(default)]
    pub source_profile_id: Option<String>,
    #[serde(default)]
    pub session_nonce: Option<String>,
    pub payload: RpcPayload,
}

impl RpcRequest {
    pub fn new(
        request_id: String,
        action: &str,
        source_profile_id: Option<String>,
        session_nonce: Option<String>,
        payload: RpcPayload,
    ) -> Self {
        Self {
            schema: RPC_REQUEST_SCHEMA.to_string(),
            version: RPC_VERSION,
            request_id,
            action: action.to_string(),
            source_profile_id,
            session_nonce,
            payload,
        }
    }

    pub fn op(&self) -> Result<Op, Refusal> {
        Op::parse(&self.action)
            .ok_or_else(|| Refusal(format!("unknown rpc action {:?}", self.action)))
    }

    /// Converts the wire payload into the session-request struct the existing
    /// action validator and executor consume.
    pub fn into_action_request(&self, action: Action) -> protocol::ActionRequest {
        protocol::ActionRequest {
            schema: protocol::ACTION_SCHEMA.to_string(),
            version: protocol::VERSION,
            request_id: self.request_id.clone(),
            session_nonce: self.session_nonce.clone().unwrap_or_default(),
            action: action.as_str().to_string(),
            source_profile_id: self.source_profile_id.clone(),
            target_user_id: self.payload.target_user_id.clone(),
            actor_user_id: self.payload.actor_user_id.clone(),
            display_name: self.payload.display_name.clone(),
            avatar: self.payload.avatar.clone(),
            passcode: self.payload.passcode.clone(),
            clear_passcode: self.payload.clear_passcode,
            require_for_login: self.payload.require_for_login,
            require_for_kiosk: self.payload.require_for_kiosk,
            scope: self.payload.scope.clone(),
            summary: self.payload.summary.clone(),
            settings: self.payload.settings.clone(),
            enforced: self.payload.enforced,
            unset_keys: self.payload.unset_keys.clone(),
            guest_passcode: self.payload.guest_passcode.clone(),
            target_revision_id: self.payload.target_revision_id,
            power_action: self.payload.power_action.clone(),
            role: self.payload.role.clone(),
        }
    }
}

/// One pushed snapshot event (`nitropie.rpc-event` v1). The payload is the
/// canonical snapshot of the topic, so a later topic needs no framing change.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcEvent {
    pub schema: String,
    pub version: u32,
    pub topic: String,
    pub snapshot: serde_json::Value,
}

impl RpcEvent {
    pub fn new(topic: Topic, snapshot: serde_json::Value) -> Self {
        Self {
            schema: RPC_EVENT_SCHEMA.to_string(),
            version: RPC_VERSION,
            topic: topic.name().to_string(),
            snapshot,
        }
    }
}

/// What the socket handler decided for one request. A subscribe turns the
/// connection into a long-lived subscriber once its reply is queued.
pub enum Handled {
    Reply(RpcResponse),
    Subscribed {
        response: RpcResponse,
        topics: Vec<Topic>,
    },
}

/// The action-specific fields. `name` is the optional substring filter of
/// `profile-list`; `targetUserId` carries the UUID of `profile-password-reset`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RpcPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passcode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_passcode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_for_login: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_for_kiosk: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Vec<crate::domain::SettingValue>>,
    #[serde(default)]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unset_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_passcode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_revision_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Topics of a `subscribe` request. Validated by `authorize_subscribe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topics: Option<Vec<String>>,
    /// `bluetooth-set-powered`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub powered: Option<bool>,
    /// `bluetooth-set-pairing-enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_path: Option<String>,
    /// The SSID of a `wifi-connect`, `wifi-connect-with-password` or
    /// `wifi-forget` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// The passphrase of a `wifi-connect-with-password` request. The value is
    /// redacted in Debug output and zeroed when the payload is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<crate::wifi::Secret>,
    /// The preference of a `display-resolve` request: `default`, `WxH@R[i]`
    /// or `max:WxH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer: Option<String>,
    /// The sizes a `display-resolve` caller can use. Absent means any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<Vec<crate::display::Size>>,
    /// The output name of a `display-apply` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// The canonical mode id of a `display-apply` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// The passcode, guest-passcode and passphrase fields are the request's owned
/// credentials. Dropping an [`RpcRequest`] overwrites those live heap buffers
/// with zeros via `sys::scrub_optional_string` and `Secret::drop`, on every
/// path including decode failures and normal handler completion. This covers
/// only the owned fields and frame buffers the daemon controls; it does not
/// claim to erase copies made transiently by serde, the kernel, zbus or the
/// allocator before they were freed (see `sys::zeroize_volatile`).
impl RpcPayload {
    pub(crate) fn scrub_credentials(&mut self) {
        sys::scrub_optional_string(&mut self.passcode);
        sys::scrub_optional_string(&mut self.guest_passcode);
        drop(self.passphrase.take());
    }
}

impl Drop for RpcRequest {
    fn drop(&mut self) {
        self.payload.scrub_credentials();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSetting {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRevision {
    pub id: i64,
    pub scope: String,
    pub parent_id: Option<i64>,
    pub actor_id: String,
    pub summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSettingsScopeResult {
    pub scope: String,
    pub settings: Vec<DeviceSetting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSettingsRevisionsResult {
    pub scope: String,
    pub revisions: Vec<DeviceRevision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSettingsHeadResult {
    pub scope: String,
    pub revision: DeviceRevision,
}

impl From<&crate::device::SettingRow> for DeviceSetting {
    fn from(row: &crate::device::SettingRow) -> Self {
        Self {
            name: row.key.clone(),
            kind: row.value_type.clone(),
            value: row.value_text.clone(),
            enforced: row.enforced,
        }
    }
}

impl From<&crate::device::RevisionRow> for DeviceRevision {
    fn from(row: &crate::device::RevisionRow) -> Self {
        Self {
            id: row.id,
            scope: row.scope.clone(),
            parent_id: row.parent_id,
            actor_id: row.actor_id.clone().unwrap_or_default(),
            summary: row.summary.clone(),
            created_at: row.created_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Refused,
    Fatal,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcResponse {
    pub schema: String,
    pub version: u32,
    pub request_id: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RpcResponse {
    pub fn ok(request_id: &str, result: serde_json::Value) -> Self {
        Self {
            schema: RPC_RESPONSE_SCHEMA.to_string(),
            version: RPC_VERSION,
            request_id: request_id.to_string(),
            status: Status::Ok,
            result: Some(result),
            error: None,
        }
    }

    pub fn refused(request_id: &str, error: String) -> Self {
        Self {
            schema: RPC_RESPONSE_SCHEMA.to_string(),
            version: RPC_VERSION,
            request_id: request_id.to_string(),
            status: Status::Refused,
            result: None,
            error: Some(error),
        }
    }

    pub fn fatal(request_id: &str, error: String) -> Self {
        Self {
            schema: RPC_RESPONSE_SCHEMA.to_string(),
            version: RPC_VERSION,
            request_id: request_id.to_string(),
            status: Status::Fatal,
            result: None,
            error: Some(error),
        }
    }
}

/// The non-secret projection of one profile row. Hashes and avatar blobs never
/// cross the CLI boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub id: String,
    pub display_name: String,
    pub role: String,
    pub require_for_login: bool,
    pub require_for_kiosk: bool,
    pub must_set_password: bool,
    pub has_passcode: bool,
}

impl From<&UserRow> for ProfileSummary {
    fn from(user: &UserRow) -> Self {
        Self {
            id: user.id.clone(),
            display_name: user.display_name.clone(),
            role: user.role.clone(),
            require_for_login: user.require_for_login,
            require_for_kiosk: user.require_for_kiosk,
            must_set_password: user.must_set_password,
            has_passcode: user.passcode_hash.is_some(),
        }
    }
}

pub fn encode_frame(body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(body);
    frame
}

pub fn frame_length(header: [u8; 4]) -> usize {
    u32::from_be_bytes(header) as usize
}

pub fn decode_request(body: &[u8]) -> Result<RpcRequest, Refusal> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err(Refusal(format!(
            "rpc request exceeds {MAX_REQUEST_BYTES} bytes"
        )));
    }
    let request: RpcRequest = serde_json::from_slice(body)
        .map_err(|err| Refusal(format!("rpc request is not valid JSON: {err}")))?;
    if request.schema != RPC_REQUEST_SCHEMA || request.version != RPC_VERSION {
        return Err(Refusal(
            "rpc request schema or version mismatch".to_string(),
        ));
    }
    if !protocol::is_hex32(&request.request_id) {
        return Err(Refusal(
            "rpc request requestId is not a 32-hex value".to_string(),
        ));
    }
    Ok(request)
}

// ----------------------------------------------------------------- server

pub(crate) fn read_exact_deadline(
    fd: i32,
    count: usize,
    deadline: Instant,
) -> Result<Vec<u8>, Refusal> {
    let mut buffer = Vec::with_capacity(count);
    while buffer.len() < count {
        // Read no more than the remaining frame: the header and the body share
        // one stream, and an over-read would consume bytes the next step needs.
        let mut chunk = [0u8; 4096];
        let remaining = count - buffer.len();
        let limit = remaining.min(chunk.len());
        match sys::read_fd(fd, &mut chunk[..limit]) {
            Ok(0) => {
                return Err(Refusal(
                    "nitropied closed the connection before the reply was complete".to_string(),
                ))
            }
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                wait_fd(fd, libc::POLLIN, deadline)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(Refusal(format!("cannot read the rpc reply: {err}"))),
        }
    }
    Ok(buffer)
}

pub(crate) fn write_all_deadline(
    fd: i32,
    mut data: &[u8],
    deadline: Instant,
) -> Result<(), std::io::Error> {
    while !data.is_empty() {
        match sys::write_fd(fd, data) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write of zero bytes",
                ))
            }
            Ok(count) => data = &data[count..],
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                wait_fd_io(fd, libc::POLLOUT, deadline)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn wait_fd(fd: i32, events: i16, deadline: Instant) -> Result<(), Refusal> {
    wait_fd_io(fd, events, deadline).map_err(|err| Refusal(format!("rpc wait failed: {err}")))
}

fn wait_fd_io(fd: i32, events: i16, deadline: Instant) -> Result<(), std::io::Error> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "rpc operation timed out",
            ));
        }
        let mut fds = [libc::pollfd {
            fd,
            events,
            revents: 0,
        }];
        let timeout = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        match sys::poll(&mut fds, timeout) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
        if fds[0].revents & (events | libc::POLLERR | libc::POLLHUP) != 0 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests;
