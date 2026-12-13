use super::Device;
use super::{read_i64, read_setting_quad, read_string_pair};
use crate::domain::{
    is_immutable_setting_key, is_privileged_setting_key, privileged_setting_type, SettingValue,
    SCOPES, SCOPE_DEFAULTS, SCOPE_GLOBAL_PRIVILEGED, SCOPE_GLOBAL_UNPRIVILEGED,
};
use crate::error::Refusal;
use crate::passcode;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use std::collections::BTreeMap;

pub(super) const ACTOR_SYSTEM: &str = "system";

/// The four factory `global_privileged` keys. The Guest passcode hash is the
/// deterministic PBKDF2 of the Konami code, so the seeded value is reproducible
/// and shared with the frontend.
pub fn default_global_privileged() -> Vec<SettingValue> {
    vec![
        setting("EnableGuestProfile", "bool", "true"),
        setting("GuestRequirePasscode", "bool", "true"),
        setting(
            "GuestPasscodeHash",
            "string",
            &passcode::factory_guest_hash(),
        ),
        setting("AllowSelfSignup", "bool", "true"),
    ]
}

fn setting(name: &str, kind: &str, value: &str) -> SettingValue {
    SettingValue {
        name: name.to_string(),
        kind: kind.to_string(),
        value: value.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingRow {
    pub key: String,
    pub value_type: String,
    pub value_text: String,
    pub enforced: bool,
}

impl SettingRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            key: row.get(0)?,
            value_type: row.get(1)?,
            value_text: row.get(2)?,
            enforced: row.get::<_, i64>(3)? != 0,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionRow {
    pub id: i64,
    pub scope: String,
    pub parent_id: Option<i64>,
    pub actor_id: Option<String>,
    pub summary: String,
    pub created_at: String,
    pub snapshot: String,
}

impl RevisionRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            scope: row.get(1)?,
            parent_id: row.get(2)?,
            actor_id: row.get(3)?,
            summary: row.get(4)?,
            created_at: row.get(5)?,
            snapshot: row.get(6)?,
        })
    }
}

/// One validated device-settings commit. The action layer has already checked
/// the source profile's role; the store enforces the scope shape again.
pub struct DeviceSettingsUpdate<'a> {
    pub settings: &'a [SettingValue],
    pub enforced: Option<bool>,
    pub unset_keys: &'a [String],
    pub guest_passcode: Option<&'a str>,
    pub summary: &'a str,
}

#[derive(PartialEq, Eq)]
struct SnapshotEntry {
    kind: String,
    value: String,
    enforced: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSnapshotEntry {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    #[serde(default)]
    enforced: Option<bool>,
}

fn validate_value_text(kind: &str, value: &str) -> Result<(), Refusal> {
    match kind {
        "bool" => {
            if value != "true" && value != "false" {
                return Err(Refusal(format!("a boolean device setting is {value:?}")));
            }
        }
        "int" => {
            value
                .parse::<i64>()
                .map_err(|_| Refusal(format!("an integer device setting is {value:?}")))?;
        }
        "float" => {
            let parsed = value
                .parse::<f64>()
                .map_err(|_| Refusal(format!("a float device setting is {value:?}")))?;
            if !parsed.is_finite() {
                return Err(Refusal("a float device setting is not finite".to_string()));
            }
        }
        "string" => {
            if value.chars().any(char::is_control) {
                return Err(Refusal(
                    "a string device setting contains a control character".to_string(),
                ));
            }
        }
        other => {
            return Err(Refusal(format!(
                "unsupported device setting type {other:?}"
            )))
        }
    }
    Ok(())
}

fn validate_setting_key(key: &str) -> Result<(), Refusal> {
    if key.is_empty() || key.chars().count() > 128 || key.chars().any(char::is_control) {
        return Err(Refusal(format!("invalid device setting key {key:?}")));
    }
    Ok(())
}

fn validate_device_setting(scope: &str, setting: &SettingValue) -> Result<(), Refusal> {
    validate_setting_key(&setting.name)?;
    if !matches!(setting.kind.as_str(), "bool" | "int" | "float" | "string") {
        return Err(Refusal(format!(
            "device setting {:?} has unsupported type {:?}",
            setting.name, setting.kind
        )));
    }
    validate_value_text(&setting.kind, &setting.value)?;
    match scope {
        SCOPE_GLOBAL_PRIVILEGED => {
            let Some(expected) = privileged_setting_type(&setting.name) else {
                return Err(Refusal(format!(
                    "device setting {:?} is not a writable privileged key",
                    setting.name
                )));
            };
            if setting.kind != expected {
                return Err(Refusal(format!(
                    "device setting {:?} must be a {expected}",
                    setting.name
                )));
            }
        }
        SCOPE_GLOBAL_UNPRIVILEGED => {
            if is_immutable_setting_key(&setting.name) {
                return Err(Refusal(format!(
                    "device setting {:?} is an appliance invariant",
                    setting.name
                )));
            }
            if is_privileged_setting_key(&setting.name) {
                return Err(Refusal(format!(
                    "device setting {:?} is not valid for global_unprivileged",
                    setting.name
                )));
            }
        }
        SCOPE_DEFAULTS => {
            if is_immutable_setting_key(&setting.name) {
                return Err(Refusal(format!(
                    "device setting {:?} is an appliance invariant",
                    setting.name
                )));
            }
        }
        _ => return Err(Refusal(format!("unknown device settings scope {scope:?}"))),
    }
    Ok(())
}

fn validate_unset_key(scope: &str, key: &str) -> Result<(), Refusal> {
    validate_setting_key(key)?;
    match scope {
        SCOPE_GLOBAL_PRIVILEGED => {
            if is_privileged_setting_key(key) {
                return Err(Refusal(format!(
                    "required privileged key {key:?} cannot be unset"
                )));
            }
        }
        SCOPE_GLOBAL_UNPRIVILEGED => {
            if is_immutable_setting_key(key) {
                return Err(Refusal(format!(
                    "appliance invariant {key:?} cannot be unset"
                )));
            }
            if is_privileged_setting_key(key) {
                return Err(Refusal(format!(
                    "privileged key {key:?} cannot be unset from global_unprivileged"
                )));
            }
        }
        SCOPE_DEFAULTS => {
            if is_immutable_setting_key(key) {
                return Err(Refusal(format!(
                    "appliance invariant {key:?} cannot be unset"
                )));
            }
        }
        _ => return Err(Refusal(format!("unknown device settings scope {scope:?}"))),
    }
    Ok(())
}

fn upsert_setting(
    connection: &Connection,
    scope: &str,
    setting: &SettingValue,
) -> Result<(), Refusal> {
    upsert_setting_with_enforcement(connection, scope, setting, None)
}

pub(super) const UPSERT_SETTING_SQL: &str =
    "INSERT INTO global_settings (scope, key, value_type, value_text, enforced)
             VALUES (?1, ?2, ?3, ?4, COALESCE(?5, 0))
             ON CONFLICT(scope, key) DO UPDATE SET
                 value_type = excluded.value_type,
                 value_text = excluded.value_text,
                 enforced = COALESCE(?5, global_settings.enforced)";

fn upsert_setting_with_enforcement(
    connection: &Connection,
    scope: &str,
    setting: &SettingValue,
    enforced: Option<bool>,
) -> Result<(), Refusal> {
    connection
        .execute(
            UPSERT_SETTING_SQL,
            params![scope, setting.name, setting.kind, setting.value, enforced],
        )
        .map_err(|err| {
            Refusal(format!(
                "cannot write device setting {:?}: {err}",
                setting.name
            ))
        })?;
    Ok(())
}

pub(super) const SCOPE_HEAD_SQL: &str =
    "SELECT r.id, r.scope, r.parent_id, r.actor_id, r.summary, r.created_at, r.snapshot
             FROM scope_heads AS h
             JOIN revisions AS r ON r.id = h.revision_id
             WHERE h.scope = ?1";

fn read_scope_head(connection: &Connection, scope: &str) -> Result<RevisionRow, Refusal> {
    connection
        .query_row(SCOPE_HEAD_SQL, params![scope], RevisionRow::from_row)
        .map_err(|err| Refusal(format!("cannot read the {scope} head: {err}")))
}

fn validate_snapshot_scope(
    scope: &str,
    restored: &BTreeMap<String, SnapshotEntry>,
) -> Result<(), Refusal> {
    for (key, entry) in restored {
        let refused = match scope {
            SCOPE_GLOBAL_PRIVILEGED => !is_privileged_setting_key(key),
            SCOPE_GLOBAL_UNPRIVILEGED => {
                is_immutable_setting_key(key) || is_privileged_setting_key(key)
            }
            SCOPE_DEFAULTS => is_immutable_setting_key(key),
            _ => true,
        };
        if refused {
            return Err(Refusal(format!(
                "the revision snapshot contains {key:?}, which is not valid for {scope}"
            )));
        }
        if entry.enforced && scope != SCOPE_DEFAULTS {
            return Err(Refusal(format!(
                "the revision snapshot marks {key:?} enforced outside {SCOPE_DEFAULTS}"
            )));
        }
    }
    Ok(())
}

fn parse_snapshot(snapshot: &str) -> Result<BTreeMap<String, SnapshotEntry>, Refusal> {
    let document: BTreeMap<String, RawSnapshotEntry> = serde_json::from_str(snapshot)
        .map_err(|err| Refusal(format!("the device revision snapshot is invalid: {err}")))?;
    let mut result = BTreeMap::new();
    for (key, raw) in document {
        validate_setting_key(&key)?;
        validate_value_text(&raw.kind, &raw.value)?;
        result.insert(
            key,
            SnapshotEntry {
                kind: raw.kind,
                value: raw.value,
                enforced: raw.enforced.unwrap_or(false),
            },
        );
    }
    Ok(result)
}

pub(super) const INSERT_SETTING_SQL: &str =
    "INSERT INTO global_settings (scope, key, value_type, value_text)
                 VALUES (?1, ?2, ?3, ?4)";

pub(super) fn insert_settings(
    connection: &Connection,
    scope: &str,
    settings: &[SettingValue],
) -> Result<(), Refusal> {
    let mut seen = std::collections::HashSet::new();
    for setting in settings {
        if setting.name.is_empty() {
            return Err(Refusal("a device setting has an empty key".to_string()));
        }
        if !matches!(setting.kind.as_str(), "bool" | "int" | "float" | "string") {
            return Err(Refusal(format!(
                "device setting {:?} has unsupported type {:?}",
                setting.name, setting.kind
            )));
        }
        if !seen.insert(setting.name.clone()) {
            return Err(Refusal(format!(
                "duplicate device setting {:?} in {scope}",
                setting.name
            )));
        }
        connection
            .execute(
                INSERT_SETTING_SQL,
                params![scope, setting.name, setting.kind, setting.value],
            )
            .map_err(|err| {
                Refusal(format!(
                    "cannot seed device setting {:?}: {err}",
                    setting.name
                ))
            })?;
    }
    Ok(())
}

pub(super) const SNAPSHOT_SETTINGS_SQL: &str =
    "SELECT key, value_type, value_text, enforced FROM global_settings
             WHERE scope = ?1 ORDER BY key";

fn snapshot_of(connection: &Connection, scope: &str) -> Result<String, Refusal> {
    let mut statement = connection
        .prepare(SNAPSHOT_SETTINGS_SQL)
        .map_err(|err| Refusal(format!("cannot snapshot {scope}: {err}")))?;
    let rows = statement
        .query_map(params![scope], read_setting_quad)
        .map_err(|err| Refusal(format!("cannot snapshot {scope}: {err}")))?;
    let mut snapshot: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for row in rows {
        let (key, kind, value, enforced) =
            row.map_err(|err| Refusal(format!("cannot snapshot {scope}: {err}")))?;
        let mut entry = serde_json::Map::new();
        entry.insert("type".to_string(), serde_json::Value::String(kind));
        entry.insert("value".to_string(), serde_json::Value::String(value));
        if scope == SCOPE_DEFAULTS {
            entry.insert("enforced".to_string(), serde_json::Value::Bool(enforced));
        }
        snapshot.insert(key, serde_json::Value::Object(entry));
    }
    serde_json::to_string(&snapshot)
        .map_err(|err| Refusal(format!("cannot encode the {scope} snapshot: {err}")))
}

pub(super) const INSERT_SEED_REVISION_SQL: &str =
    "INSERT INTO revisions (scope, parent_id, actor_id, summary, created_at, snapshot)
                 VALUES (?1, NULL, ?2, ?3, ?4, ?5)";
pub(super) const INSERT_SCOPE_HEAD_SQL: &str =
    "INSERT INTO scope_heads (scope, revision_id) VALUES (?1, ?2)";

pub(super) fn seed_revisions(connection: &Connection, now: &str) -> Result<Vec<i64>, Refusal> {
    let mut ids = Vec::with_capacity(SCOPES.len());
    for scope in SCOPES {
        let snapshot = snapshot_of(connection, scope)?;
        connection
            .execute(
                INSERT_SEED_REVISION_SQL,
                params![scope, ACTOR_SYSTEM, "factory defaults", now, snapshot],
            )
            .map_err(|err| Refusal(format!("cannot seed the {scope} revision: {err}")))?;
        let id = connection.last_insert_rowid();
        connection
            .execute(INSERT_SCOPE_HEAD_SQL, params![scope, id])
            .map_err(|err| Refusal(format!("cannot seed the {scope} head: {err}")))?;
        ids.push(id);
    }
    Ok(ids)
}

pub(super) const BOOL_SETTING_SQL: &str = "SELECT value_type, value_text FROM global_settings
                 WHERE scope = ?1 AND key = ?2";
pub(super) const DELETE_SETTING_SQL: &str =
    "DELETE FROM global_settings WHERE scope = ?1 AND key = ?2";
pub(super) const INSERT_REVISION_SQL: &str =
    "INSERT INTO revisions (scope, parent_id, actor_id, summary, created_at, snapshot)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
pub(super) const ADVANCE_SCOPE_HEAD_SQL: &str =
    "UPDATE scope_heads SET revision_id = ?2 WHERE scope = ?1";
pub(super) const DELETE_SCOPE_SQL: &str = "DELETE FROM global_settings WHERE scope = ?1";
pub(super) const INSERT_SETTING_ENFORCED_SQL: &str =
    "INSERT INTO global_settings (scope, key, value_type, value_text, enforced)
                     VALUES (?1, ?2, ?3, ?4, ?5)";
pub(super) const SETTINGS_BY_SCOPE_SQL: &str =
    "SELECT key, value_type, value_text, enforced FROM global_settings
                 WHERE scope = ?1 ORDER BY key";
pub(super) const SCOPE_HEAD_ID_SQL: &str = "SELECT revision_id FROM scope_heads WHERE scope = ?1";
pub(super) const REVISION_BY_ID_SQL: &str =
    "SELECT id, scope, parent_id, actor_id, summary, created_at, snapshot
                 FROM revisions WHERE id = ?1";
pub(super) const ALL_REVISIONS_SQL: &str =
    "SELECT id, scope, parent_id, actor_id, summary, created_at, snapshot
                 FROM revisions ORDER BY id";

impl Device {
    /// Reads a boolean device setting. A missing or non-boolean value is
    /// refused: the caller must not guess a security-relevant default.
    pub fn bool_setting(&self, scope: &str, key: &str) -> Result<bool, Refusal> {
        let row: Option<(String, String)> = self
            .connection
            .prepare_cached(BOOL_SETTING_SQL)
            .map_err(|err| Refusal(format!("cannot read device setting {key:?}: {err}")))?
            .query_row(params![scope, key], read_string_pair)
            .optional()
            .map_err(|err| Refusal(format!("cannot read device setting {key:?}: {err}")))?;
        match row {
            Some((kind, value)) if kind == "bool" => match value.as_str() {
                "true" => Ok(true),
                "false" => Ok(false),
                other => Err(Refusal(format!(
                    "device setting {key:?} is not a boolean: {other:?}"
                ))),
            },
            Some((kind, _)) => Err(Refusal(format!(
                "device setting {key:?} has type {kind:?}, expected bool"
            ))),
            None => Err(Refusal(format!("device setting {key:?} is missing"))),
        }
    }

    /// Applies one device-settings commit and appends a revision only when the
    /// resulting scope snapshot differs from the active head. The whole change
    /// and its revision are one transaction.
    pub fn update_device_settings(
        &mut self,
        actor_id: &str,
        scope: &str,
        update: &DeviceSettingsUpdate,
        now: &str,
    ) -> Result<Option<RevisionRow>, Refusal> {
        if !SCOPES.contains(&scope) {
            return Err(Refusal(format!("unknown device settings scope {scope:?}")));
        }
        if update.summary.is_empty()
            || update.summary.chars().count() > 120
            || update.summary.chars().any(char::is_control)
        {
            return Err(Refusal(
                "the device settings summary must be 1..=120 characters without controls"
                    .to_string(),
            ));
        }
        for setting in update.settings {
            validate_device_setting(scope, setting)?;
        }
        if update.enforced.is_some() && (scope != SCOPE_DEFAULTS || update.settings.is_empty()) {
            return Err(Refusal(
                "enforced requires settings in the defaults scope".into(),
            ));
        }
        for key in update.unset_keys {
            validate_unset_key(scope, key)?;
        }
        if update.guest_passcode.is_some() && scope != SCOPE_GLOBAL_PRIVILEGED {
            return Err(Refusal(
                "guestPasscode is only valid for global_privileged".to_string(),
            ));
        }
        if update.settings.is_empty()
            && update.unset_keys.is_empty()
            && update.guest_passcode.is_none()
        {
            return Err(Refusal(
                "no device settings change was requested".to_string(),
            ));
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the device settings commit: {err}")))?;
        let head = read_scope_head(&transaction, scope)?;
        for setting in update.settings {
            upsert_setting_with_enforcement(&transaction, scope, setting, update.enforced)?;
        }
        for key in update.unset_keys {
            transaction
                .execute(DELETE_SETTING_SQL, params![scope, key])
                .map_err(|err| Refusal(format!("cannot unset device setting {key:?}: {err}")))?;
        }
        if let Some(passcode) = update.guest_passcode {
            if !crate::passcode::is_valid_digits(passcode) {
                return Err(Refusal(
                    "guestPasscode must be 6..=64 ASCII digits".to_string(),
                ));
            }
            upsert_setting(
                &transaction,
                scope,
                &SettingValue {
                    name: "GuestPasscodeHash".to_string(),
                    kind: "string".to_string(),
                    value: crate::passcode::hash(passcode)?,
                },
            )?;
        }
        let snapshot = snapshot_of(&transaction, scope)?;
        if snapshot == head.snapshot {
            transaction
                .commit()
                .map_err(|err| Refusal(format!("cannot commit the device settings: {err}")))?;
            return Ok(None);
        }
        transaction
            .execute(
                INSERT_REVISION_SQL,
                params![
                    scope,
                    Some(head.id),
                    actor_id,
                    update.summary,
                    now,
                    snapshot
                ],
            )
            .map_err(|err| Refusal(format!("cannot append the device revision: {err}")))?;
        let revision_id = transaction.last_insert_rowid();
        transaction
            .execute(ADVANCE_SCOPE_HEAD_SQL, params![scope, revision_id])
            .map_err(|err| Refusal(format!("cannot advance the device scope head: {err}")))?;
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the device settings: {err}")))?;
        Ok(Some(self.revision(revision_id)?))
    }

    pub fn validate_policy_rollback(
        &self,
        target_revision_id: i64,
        immutable: &[SettingValue],
    ) -> Result<(), Refusal> {
        if immutable.is_empty() {
            return Ok(());
        }
        let target = self.revision(target_revision_id)?;
        if target.scope != SCOPE_DEFAULTS {
            return Ok(()); // The scope check in rollback_device_settings reports the mismatch.
        }
        let restored = parse_snapshot(&target.snapshot)?;
        let live = parse_snapshot(&snapshot_of(&self.connection, SCOPE_DEFAULTS)?)?;
        if immutable
            .iter()
            .any(|setting| restored.get(&setting.name) != live.get(&setting.name))
        {
            return Err(Refusal(
                "the revision changes a setting managed by system configuration".into(),
            ));
        }
        Ok(())
    }

    /// Restores one scope from a revision snapshot and appends a forward-only
    /// rollback revision. The target must live in the same scope.
    pub fn rollback_device_settings(
        &mut self,
        actor_id: &str,
        scope: &str,
        target_revision_id: i64,
        summary: Option<&str>,
        now: &str,
    ) -> Result<RevisionRow, Refusal> {
        if !SCOPES.contains(&scope) {
            return Err(Refusal(format!("unknown device settings scope {scope:?}")));
        }
        if target_revision_id <= 0 {
            return Err(Refusal(
                "targetRevisionId must be a positive integer".to_string(),
            ));
        }
        let target = self.revision(target_revision_id)?;
        if target.scope != scope {
            return Err(Refusal(format!(
                "revision {target_revision_id} belongs to {}, not {scope}",
                target.scope
            )));
        }
        let restored = parse_snapshot(&target.snapshot)?;
        // A snapshot written by an older schema may name keys this scope no
        // longer accepts. Restoring it would silently create a database the
        // authority cannot read, so the rollback is refused instead.
        validate_snapshot_scope(scope, &restored)?;
        let summary = match summary {
            Some(value) => {
                if value.is_empty()
                    || value.chars().count() > 120
                    || value.chars().any(char::is_control)
                {
                    return Err(Refusal(
                        "the rollback summary must be 1..=120 characters without controls"
                            .to_string(),
                    ));
                }
                value.to_string()
            }
            None => format!("rollback to revision {target_revision_id}"),
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the device rollback: {err}")))?;
        let head = read_scope_head(&transaction, scope)?;
        transaction
            .execute(DELETE_SCOPE_SQL, params![scope])
            .map_err(|err| Refusal(format!("cannot clear {scope} for rollback: {err}")))?;
        for (key, entry) in &restored {
            let enforced = if scope == SCOPE_DEFAULTS && entry.enforced {
                1i64
            } else {
                0i64
            };
            transaction
                .execute(
                    INSERT_SETTING_ENFORCED_SQL,
                    params![scope, key, entry.kind, entry.value, enforced],
                )
                .map_err(|err| Refusal(format!("cannot restore device setting {key:?}: {err}")))?;
        }
        let snapshot = snapshot_of(&transaction, scope)?;
        transaction
            .execute(
                INSERT_REVISION_SQL,
                params![scope, Some(head.id), actor_id, summary, now, snapshot],
            )
            .map_err(|err| Refusal(format!("cannot append the rollback revision: {err}")))?;
        let revision_id = transaction.last_insert_rowid();
        transaction
            .execute(ADVANCE_SCOPE_HEAD_SQL, params![scope, revision_id])
            .map_err(|err| Refusal(format!("cannot advance the device scope head: {err}")))?;
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the device rollback: {err}")))?;
        self.revision(revision_id)
    }

    pub fn settings(&self, scope: &str) -> Result<Vec<SettingRow>, Refusal> {
        let mut statement = self
            .connection
            .prepare_cached(SETTINGS_BY_SCOPE_SQL)
            .map_err(|err| Refusal(format!("cannot read settings: {err}")))?;
        let rows = statement
            .query_map(params![scope], SettingRow::from_row)
            .map_err(|err| Refusal(format!("cannot read settings: {err}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| Refusal(format!("cannot read settings: {err}")))
    }
    pub fn head_revision(&self, scope: &str) -> Result<RevisionRow, Refusal> {
        self.head_revision_optional(scope)?
            .ok_or_else(|| Refusal(format!("the {scope} scope has no head")))
    }

    pub fn head_revision_optional(&self, scope: &str) -> Result<Option<RevisionRow>, Refusal> {
        let id: Option<i64> = self
            .connection
            .prepare_cached(SCOPE_HEAD_ID_SQL)
            .map_err(|err| Refusal(format!("cannot read the {scope} head: {err}")))?
            .query_row(params![scope], read_i64)
            .optional()
            .map_err(|err| Refusal(format!("cannot read the {scope} head: {err}")))?;
        id.map(|id| self.revision(id)).transpose()
    }

    pub fn revision(&self, id: i64) -> Result<RevisionRow, Refusal> {
        self.connection
            .prepare_cached(REVISION_BY_ID_SQL)
            .map_err(|err| Refusal(format!("cannot read revision {id}: {err}")))?
            .query_row(params![id], RevisionRow::from_row)
            .map_err(|err| Refusal(format!("cannot read revision {id}: {err}")))
    }

    pub fn all_revisions(&self) -> Result<Vec<RevisionRow>, Refusal> {
        let mut statement = self
            .connection
            .prepare_cached(ALL_REVISIONS_SQL)
            .map_err(|err| Refusal(format!("cannot read revisions: {err}")))?;
        let rows = statement
            .query_map([], RevisionRow::from_row)
            .map_err(|err| Refusal(format!("cannot read revisions: {err}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| Refusal(format!("cannot read revisions: {err}")))
    }
}

#[cfg(test)]
mod tests;
