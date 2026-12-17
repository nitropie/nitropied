use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use super::{Route, Supervisor, CHOOSER_ID, ONBOARDING_MODE};
use crate::domain;
use crate::error::Refusal;
use crate::events::log_event;
use crate::layout;
use crate::paths;
use crate::protocol::{self, LastProfile};

pub(super) fn now_iso() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(super) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|age| age.as_secs())
        .unwrap_or(0)
}

impl Supervisor {
    pub(super) fn write_state(
        &self,
        phase: &str,
        active: Option<&str>,
        target: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<(), Refusal> {
        protocol::write_state(
            &self.ctx.session_root,
            phase,
            active,
            target,
            nonce,
            self.request_history.last_request_id(),
            &self.boot_id,
        )
    }

    pub(super) fn commit_last(&mut self, profile_id: &str) -> Result<(), Refusal> {
        if profile_id == domain::GUEST_PROFILE_ID {
            // Guest is ephemeral and is never resumed after the session ends.
            return Ok(());
        }
        let committed_at = now_iso();
        protocol::write_last(&self.ctx.session_root, profile_id, &committed_at)?;
        self.last = Some(LastProfile {
            schema: protocol::LAST_SCHEMA.to_string(),
            version: protocol::VERSION,
            profile_id: profile_id.to_string(),
            committed_at,
        });
        Ok(())
    }

    pub(super) fn notice(
        &self,
        kind: &str,
        profile_id: Option<&str>,
        message: &str,
    ) -> Result<(), Refusal> {
        protocol::write_notice(
            &self.ctx.session_root,
            kind,
            profile_id,
            message,
            &now_iso(),
        )?;
        log_event(
            "notice",
            json!({"kind": kind, "profileId": profile_id, "message": message}),
        );
        Ok(())
    }
}

/// The identity a freshly spawned child may claim on the socket. Onboarding is
/// a distinct source even though it reuses the chooser screen, and a profile
/// session claims its own UUID.
pub(super) fn route_json(route: &Route) -> serde_json::Value {
    match route {
        Route::Profile(id) if id == domain::GUEST_PROFILE_ID => json!({"kind": "guest"}),
        Route::Profile(id) => json!({"kind": "profile", "profileId": id}),
        Route::Chooser => json!({"kind": "chooser"}),
        Route::Onboarding => json!({"kind": "onboarding"}),
    }
}

pub(super) fn read_session_notice(session_root: &Path) -> Result<Option<String>, Refusal> {
    let path = session_root.join(layout::NOTICE_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let raw = paths::read_regular_file(&path, "session-notice")?;
            String::from_utf8(raw)
                .map(Some)
                .map_err(|_| Refusal("the session notice is not UTF-8".to_string()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Refusal(format!("cannot inspect the session notice: {err}"))),
    }
}

pub(super) fn route_source(route: &Route) -> String {
    match route {
        Route::Profile(id) => id.clone(),
        Route::Chooser => crate::protocol::CHOOSER_SOURCE.to_string(),
        Route::Onboarding => crate::protocol::ONBOARDING_SOURCE.to_string(),
    }
}

pub(super) fn route_parts(route: &Route) -> (&'static str, Option<String>) {
    match route {
        Route::Profile(id) => ("profile", Some(id.clone())),
        Route::Chooser => (CHOOSER_ID, None),
        Route::Onboarding => (ONBOARDING_MODE, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_timestamp_shape() {
        let stamp = now_iso();
        assert_eq!(stamp.len(), 20);
        assert_eq!(&stamp[4..5], "-");
        assert_eq!(&stamp[10..11], "T");
        assert!(stamp.ends_with('Z'));
    }
}
