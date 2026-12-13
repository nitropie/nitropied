//! Profile identity and naming plus the settings vocabulary shared by the
//! config, device and protocol layers.

use serde::{Deserialize, Serialize};

/// The built-in ephemeral Guest profile. It is never a `users` row; the
/// supervisor materializes it under the runtime root's `guest/<id>` and wipes
/// it on every exit.
pub const GUEST_PROFILE_ID: &str = "00000000-0000-4000-8000-000000000000";
pub(crate) const GUEST_DISPLAY_NAME: &str = "Guest";
pub(crate) const GUEST_AVATAR: &str = "trenchcoat";
pub(crate) const GUEST_ROLE: &str = "guest";

pub(crate) const AVATAR_MAX: usize = 32;
pub(crate) const NAME_MAX: usize = 32;

pub(crate) fn is_display_name(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed == value
        && !value.is_empty()
        && value.chars().count() <= NAME_MAX
        && !value.chars().any(|c| c.is_control())
}

pub(crate) fn is_avatar_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= AVATAR_MAX
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettingValue {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

pub const SCOPE_GLOBAL_PRIVILEGED: &str = "global_privileged";
pub(crate) const SCOPE_GLOBAL_UNPRIVILEGED: &str = "global_unprivileged";
pub const SCOPE_DEFAULTS: &str = "defaults";
pub(crate) const SCOPES: [&str; 3] = [
    SCOPE_GLOBAL_UNPRIVILEGED,
    SCOPE_GLOBAL_PRIVILEGED,
    SCOPE_DEFAULTS,
];

pub(crate) const ROLE_ADMIN: &str = "admin";
pub(crate) const ROLE_USER: &str = "user";

/// Appliance invariants that the device settings screens must never write. The
/// effective policy is the only authority for these keys.
pub(crate) const IMMUTABLE_SETTING_KEYS: [&str; 4] = [
    "ROMDirectory",
    "MediaDirectory",
    "SplashScreenProgressBarColor",
    "ShowQuitMenu",
];

/// Every key owned by the privileged scope. The raw Guest passcode hash is one
/// of them, but it may only arrive through the `guestPasscode` digits field.
pub(crate) const PRIVILEGED_SETTING_KEYS: [&str; 4] = [
    "EnableGuestProfile",
    "GuestRequirePasscode",
    "GuestPasscodeHash",
    "AllowSelfSignup",
];

pub(crate) fn is_immutable_setting_key(key: &str) -> bool {
    IMMUTABLE_SETTING_KEYS.contains(&key)
}

pub(crate) fn is_privileged_setting_key(key: &str) -> bool {
    PRIVILEGED_SETTING_KEYS.contains(&key)
}

/// The locked type of every writable privileged key. `GuestPasscodeHash` is
/// deliberately absent: it only ever arrives as validated digits.
pub(crate) fn privileged_setting_type(key: &str) -> Option<&'static str> {
    match key {
        "EnableGuestProfile" | "GuestRequirePasscode" | "AllowSelfSignup" => Some("bool"),
        _ => None,
    }
}

// ------------------------------------------------------------------ contract

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEntry {
    pub id: String,
    pub metadata: String,
    pub home: String,
    pub appdata: String,
    pub saves: String,
    #[serde(rename = "xdgConfigHome")]
    pub xdg_config_home: String,
    #[serde(rename = "xdgDataHome")]
    pub xdg_data_home: String,
    #[serde(rename = "xdgStateHome")]
    pub xdg_state_home: String,
    #[serde(rename = "xdgCacheHome")]
    pub xdg_cache_home: String,
}

impl ProfileEntry {
    pub fn writable_paths(&self) -> [&str; 6] {
        [
            &self.home,
            &self.appdata,
            &self.saves,
            &self.xdg_config_home,
            &self.xdg_data_home,
            &self.xdg_state_home,
        ]
    }
}

pub(crate) fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !(byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)) {
                    return false;
                }
            }
        }
    }
    true
}

pub(crate) fn is_uuid4(value: &str) -> bool {
    if !is_uuid(value) {
        return false;
    }
    let bytes = value.as_bytes();
    bytes[14] == b'4' && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_rules() {
        assert!(is_uuid("aaa11111-1111-4111-8111-111111111111"));
        assert!(!is_uuid("aaa11111-1111-4111-8111-11111111111"));
        assert!(!is_uuid("AAA11111-1111-4111-8111-111111111111"));
        assert!(is_uuid4("bbb35f7a-a579-4721-8510-2f777c27225a"));
        assert!(!is_uuid4("aaa11111-1111-3111-8111-111111111111"));
    }
}
