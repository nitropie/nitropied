//! The fixed file names under the session root and the runtime root.

pub(crate) const STATE_FILE: &str = "session-state.json";
pub(crate) const LAST_FILE: &str = "last-profile.json";
pub(crate) const NOTICE_FILE: &str = "session-notice.json";
pub(crate) const REQUEST_FILE: &str = "switch-request.json";
pub(crate) const CATALOG_FILE: &str = "profiles.json";
pub(crate) const SETTINGS_BUNDLE_FILE: &str = "profile-settings.json";
pub(crate) const LOCK_FILE: &str = "session.lock";
pub(crate) const FILE_NAME: &str = "device.db";
/// The verified pre-migration copy. It is never overwritten, so a rollback to a
/// generation that only understands version 1 can restore it.
#[allow(dead_code)]
pub(crate) const BACKUP_FILE_NAME: &str = "device.db.v1-backup";
pub(crate) const LEGACY_CATALOG: &str = "profiles.json";

/// The backup name for a database migrated from `from_version`. A v1 copy keeps
/// the historical `device.db.v1-backup` name.
pub(crate) fn backup_file_name(from_version: i64) -> String {
    format!("device.db.v{from_version}-backup")
}
