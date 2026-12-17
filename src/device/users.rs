use super::reset::ResetAck;
use super::Device;
use super::{read_i64, read_i64_opt_string_pair, read_string};
use crate::domain::{ROLE_ADMIN, ROLE_USER, SCOPE_GLOBAL_PRIVILEGED};
use crate::error::Refusal;
use crate::protocol;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

/// A random canonical UUIDv4 for a newly created profile.
fn new_uuid_v4() -> Result<String, Refusal> {
    let mut hex = protocol::random_hex(16)?;
    // Version nibble 4 and variant bits 10xx keep the id canonical.
    hex.replace_range(12..13, "4");
    let variant = (u8::from_str_radix(&hex[16..17], 16).unwrap_or(0) & 0x3) | 0x8;
    hex.replace_range(16..17, &format!("{variant:x}"));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    pub id: String,
    pub display_name: String,
    pub avatar_id: String,
    pub role: String,
    pub passcode_hash: Option<String>,
    pub require_for_login: bool,
    pub require_for_kiosk: bool,
    pub must_set_password: bool,
    pub created_at: String,
    /// Strictly monotonic device-wide start counter; zero until the first start.
    pub last_used_seq: i64,
    /// ISO-8601 UTC timestamp of the last profile start.
    pub last_used_at: Option<String>,
}

impl UserRow {
    pub fn is_admin(&self) -> bool {
        self.role == ROLE_ADMIN
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            display_name: row.get(1)?,
            avatar_id: row.get(2)?,
            role: row.get(3)?,
            passcode_hash: row.get(4)?,
            require_for_login: row.get::<_, i64>(5)? != 0,
            require_for_kiosk: row.get::<_, i64>(6)? != 0,
            must_set_password: row.get::<_, i64>(7)? != 0,
            created_at: row.get(8)?,
            last_used_seq: row.get(9)?,
            last_used_at: row.get(10)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NewUser {
    pub id: String,
    pub display_name: String,
    pub avatar_id: String,
    pub role: String,
    pub passcode_hash: Option<String>,
    pub require_for_login: bool,
    pub require_for_kiosk: bool,
    pub must_set_password: bool,
    pub created_at: String,
}

impl NewUser {
    /// The imported legacy default profile: an admin whose passcode must be set
    /// at the first login.
    pub fn imported_admin(id: &str, display_name: &str, avatar_id: &str, created_at: &str) -> Self {
        Self {
            id: id.to_string(),
            display_name: display_name.to_string(),
            avatar_id: avatar_id.to_string(),
            role: ROLE_ADMIN.to_string(),
            passcode_hash: None,
            require_for_login: true,
            require_for_kiosk: false,
            must_set_password: true,
            created_at: created_at.to_string(),
        }
    }

    /// An imported legacy non-default profile: a plain user with no passcode.
    pub fn imported_user(id: &str, display_name: &str, avatar_id: &str, created_at: &str) -> Self {
        Self {
            id: id.to_string(),
            display_name: display_name.to_string(),
            avatar_id: avatar_id.to_string(),
            role: ROLE_USER.to_string(),
            passcode_hash: None,
            require_for_login: false,
            require_for_kiosk: false,
            must_set_password: false,
            created_at: created_at.to_string(),
        }
    }
}

/// A validated passcode state change. Exactly one of a new passcode or a
/// clear (plus optional flag changes) is expected; the caller enforces the
/// role policy fixed below.
#[derive(Debug, Clone, Copy)]
pub struct PasscodeUpdate<'a> {
    pub passcode: Option<&'a str>,
    pub clear: bool,
    pub require_for_login: Option<bool>,
    pub require_for_kiosk: Option<bool>,
}

pub(super) const USER_BY_ID_SQL: &str = "SELECT id, display_name, avatar_id, role, passcode_hash,
                    require_for_login, require_for_kiosk, must_set_password, created_at,
                    last_used_seq, last_used_at
             FROM users WHERE id = ?1";

fn read_user(connection: &Connection, id: &str) -> Result<Option<UserRow>, Refusal> {
    connection
        .prepare_cached(USER_BY_ID_SQL)
        .map_err(|err| Refusal(format!("cannot read the profile: {err}")))?
        .query_row(params![id], UserRow::from_row)
        .optional()
        .map_err(|err| Refusal(format!("cannot read the profile: {err}")))
}

pub(super) const INSERT_USER_SQL: &str =
    "INSERT INTO users (id, display_name, avatar_id, role, passcode_hash,
                                require_for_login, require_for_kiosk, must_set_password,
                                created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

pub(super) fn insert_user(connection: &Connection, user: &NewUser) -> Result<(), Refusal> {
    connection
        .execute(
            INSERT_USER_SQL,
            params![
                user.id,
                user.display_name,
                user.avatar_id,
                user.role,
                user.passcode_hash,
                user.require_for_login as i64,
                user.require_for_kiosk as i64,
                user.must_set_password as i64,
                user.created_at,
            ],
        )
        .map_err(|err| {
            Refusal(format!(
                "the device database refused profile {:?}: {err}",
                user.display_name
            ))
        })?;
    Ok(())
}

pub(super) const USERS_BY_ROWID_SQL: &str =
    "SELECT id, display_name, avatar_id, role, passcode_hash,
                        require_for_login, require_for_kiosk, must_set_password, created_at,
                        last_used_seq, last_used_at
                 FROM users ORDER BY rowid";

pub(super) const USER_COUNT_SQL: &str = "SELECT COUNT(*) FROM users";

pub(super) const NEXT_START_SEQ_SQL: &str = "SELECT COALESCE(MAX(last_used_seq), 0) + 1 FROM users";
pub(super) const MARK_STARTED_SQL: &str =
    "UPDATE users SET last_used_seq = ?1, last_used_at = ?2 WHERE id = ?3";
pub(super) const START_READBACK_SQL: &str =
    "SELECT last_used_seq, last_used_at FROM users WHERE id = ?1";
pub(super) const ROLE_BY_ID_SQL: &str = "SELECT role FROM users WHERE id = ?1";
pub(super) const RESET_PASSCODE_SQL: &str =
    "UPDATE users SET passcode_hash = NULL, require_for_login = ?2,
                        require_for_kiosk = ?3, must_set_password = ?4
                 WHERE id = ?1";
pub(super) const ADMIN_COUNT_SQL: &str = "SELECT COUNT(*) FROM users WHERE role = ?1";
pub(super) const SET_PASSCODE_SQL: &str =
    "UPDATE users SET passcode_hash = ?2, must_set_password = 0 WHERE id = ?1";
pub(super) const UPDATE_PASSCODE_SQL: &str =
    "UPDATE users SET passcode_hash = ?2, require_for_login = ?3,
                                  require_for_kiosk = ?4, must_set_password = ?5
                 WHERE id = ?1";
pub(super) const UPDATE_PROFILE_SQL: &str =
    "UPDATE users SET display_name = ?2, avatar_id = ?3 WHERE id = ?1";
pub(super) const INSERT_ADMIN_SQL: &str =
    "INSERT INTO users (id, display_name, avatar_id, role, passcode_hash,
                                    require_for_login, require_for_kiosk, must_set_password,
                                    created_at)
                 VALUES (?1, ?2, ?3, 'admin', ?4, 1, 0, 0, ?5)";
pub(super) const ALLOW_SELF_SIGNUP_SQL: &str = "SELECT value_text FROM global_settings
                 WHERE scope = ?1 AND key = 'AllowSelfSignup'";
pub(super) const INSERT_SIGNUP_SQL: &str =
    "INSERT INTO users (id, display_name, avatar_id, role, passcode_hash,
                                    require_for_login, require_for_kiosk, must_set_password,
                                    created_at)
                 VALUES (?1, ?2, ?3, 'user', ?4, 0, 0, 0, ?5)";
pub(super) const DELETE_USER_SQL: &str = "DELETE FROM users WHERE id = ?1";
pub(super) const SET_ROLE_SQL: &str = "UPDATE users SET role = ?2, require_for_login = ?3,
                        must_set_password = ?4 WHERE id = ?1";

impl Device {
    pub fn users(&self) -> Result<Vec<UserRow>, Refusal> {
        let mut statement = self
            .connection
            .prepare_cached(USERS_BY_ROWID_SQL)
            .map_err(|err| Refusal(format!("cannot read users: {err}")))?;
        let rows = statement
            .query_map([], UserRow::from_row)
            .map_err(|err| Refusal(format!("cannot read users: {err}")))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| Refusal(format!("cannot read users: {err}")))
    }

    pub fn user_count(&self) -> Result<usize, Refusal> {
        let count: i64 = self
            .connection
            .prepare_cached(USER_COUNT_SQL)
            .map_err(|err| Refusal(format!("cannot count users: {err}")))?
            .query_row([], read_i64)
            .map_err(|err| Refusal(format!("cannot count users: {err}")))?;
        Ok(count as usize)
    }

    /// Records a profile start: assigns the next strictly monotonic device-wide
    /// sequence and the ISO-8601 UTC start time. The commit is read back before
    /// success, like the other user mutations.
    pub fn mark_profile_started(&mut self, id: &str, now: &str) -> Result<i64, Refusal> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the profile start commit: {err}")))?;
        let seq: i64 = transaction
            .query_row(NEXT_START_SEQ_SQL, [], read_i64)
            .map_err(|err| Refusal(format!("cannot read the profile start sequence: {err}")))?;
        let changed = transaction
            .execute(MARK_STARTED_SQL, params![seq, now, id])
            .map_err(|err| Refusal(format!("cannot record the profile start: {err}")))?;
        if changed != 1 {
            return Err(Refusal(format!("no profile matches {id:?}")));
        }
        let committed: (i64, Option<String>) = transaction
            .query_row(START_READBACK_SQL, params![id], read_i64_opt_string_pair)
            .map_err(|err| Refusal(format!("cannot read the profile start back: {err}")))?;
        if committed != (seq, Some(now.to_string())) {
            return Err(Refusal(
                "the profile start was not committed as requested".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the profile start: {err}")))?;
        Ok(seq)
    }

    pub fn user_by_id(&self, id: &str) -> Result<Option<UserRow>, Refusal> {
        Ok(self.users()?.into_iter().find(|user| user.id == id))
    }

    /// Resolves the break-glass identifier: a canonical profile id first, then
    /// an exact display name. A name shared by two profiles is ambiguous and is
    /// refused instead of guessed.
    pub fn find_user(&self, token: &str) -> Result<UserRow, Refusal> {
        if crate::domain::is_uuid4(token) {
            if let Some(user) = self.user_by_id(token)? {
                return Ok(user);
            }
        }
        let matches: Vec<UserRow> = self
            .users()?
            .into_iter()
            .filter(|user| user.display_name == token)
            .collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().expect("one match")),
            0 => Err(Refusal(format!("no profile matches {token:?}"))),
            _ => Err(Refusal(format!(
                "the display name {token:?} matches more than one profile; use the profile id"
            ))),
        }
    }

    /// The break-glass reset. Admin: clear the hash, force login, require a new
    /// passcode, drop the kiosk requirement. User: clear the hash and all three
    /// flags. The row is read back inside the transaction; a mismatch rolls it
    /// back, so a reported success always matches the committed database.
    pub fn reset_password(&mut self, user_id: &str) -> Result<ResetAck, Refusal> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the passcode reset: {err}")))?;
        let role: String = transaction
            .query_row(ROLE_BY_ID_SQL, params![user_id], read_string)
            .optional()
            .map_err(|err| Refusal(format!("cannot read the profile: {err}")))?
            .ok_or_else(|| Refusal(format!("no profile matches {user_id:?}")))?;
        let (require_for_login, require_for_kiosk, must_set_password) = if role == ROLE_ADMIN {
            (1, 0, 1)
        } else {
            (0, 0, 0)
        };
        let changed = transaction
            .execute(
                RESET_PASSCODE_SQL,
                params![
                    user_id,
                    require_for_login,
                    require_for_kiosk,
                    must_set_password
                ],
            )
            .map_err(|err| Refusal(format!("cannot reset the passcode: {err}")))?;
        if changed != 1 {
            return Err(Refusal(format!(
                "the passcode reset changed {changed} rows; expected 1"
            )));
        }
        let committed = read_user(&transaction, user_id)?
            .ok_or_else(|| Refusal("the profile disappeared during the reset".to_string()))?;
        let expected = (
            role == ROLE_ADMIN,
            require_for_login == 1,
            require_for_kiosk == 1,
            must_set_password == 1,
        );
        let actual = (
            committed.is_admin(),
            committed.require_for_login,
            committed.require_for_kiosk,
            committed.must_set_password,
        );
        if committed.passcode_hash.is_some() || committed.role != role || expected != actual {
            return Err(Refusal(
                "the committed passcode state does not match the requested reset".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the passcode reset: {err}")))?;
        Ok(ResetAck {
            profile_id: committed.id,
            display_name: committed.display_name,
            role: committed.role,
            require_for_login: committed.require_for_login,
            require_for_kiosk: committed.require_for_kiosk,
            must_set_password: committed.must_set_password,
            passcode_hash: committed.passcode_hash,
        })
    }

    pub fn admin_count(&self) -> Result<usize, Refusal> {
        let count: i64 = self
            .connection
            .prepare_cached(ADMIN_COUNT_SQL)
            .map_err(|err| Refusal(format!("cannot count admins: {err}")))?
            .query_row(params![ROLE_ADMIN], read_i64)
            .map_err(|err| Refusal(format!("cannot count admins: {err}")))?;
        Ok(count as usize)
    }

    /// Commits a new passcode for one profile and clears the first-login flag.
    /// Used by the self-only `set-passcode` action; `require_for_login` is
    /// preserved so an admin still has to log in with the new passcode.
    pub fn set_passcode(&mut self, user_id: &str, passcode: &str) -> Result<UserRow, Refusal> {
        if !crate::passcode::is_valid_digits(passcode) {
            return Err(Refusal("passcode must be 6..=64 ASCII digits".to_string()));
        }
        let hash = crate::passcode::hash(passcode)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the passcode commit: {err}")))?;
        let changed = transaction
            .execute(SET_PASSCODE_SQL, params![user_id, hash])
            .map_err(|err| Refusal(format!("cannot commit the passcode: {err}")))?;
        if changed != 1 {
            return Err(Refusal(format!(
                "the passcode commit changed {changed} rows; expected 1"
            )));
        }
        let committed = read_user(&transaction, user_id)?
            .ok_or_else(|| Refusal("the profile disappeared during the commit".to_string()))?;
        if committed.passcode_hash.as_deref() != Some(hash.as_str()) || committed.must_set_password
        {
            return Err(Refusal(
                "the committed passcode does not match the requested state".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the passcode: {err}")))?;
        Ok(committed)
    }

    /// Commits a passcode state change for one profile and verifies the
    /// committed row. A request that would leave the state unchanged is
    /// refused; the database invariants (admin login, kiosk needs a hash) are
    /// enforced here as a second layer behind the action policy.
    pub fn update_passcode(
        &mut self,
        user_id: &str,
        update: &PasscodeUpdate,
    ) -> Result<UserRow, Refusal> {
        if let Some(passcode) = update.passcode {
            if !crate::passcode::is_valid_digits(passcode) {
                return Err(Refusal("passcode must be 6..=64 ASCII digits".to_string()));
            }
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the passcode commit: {err}")))?;
        let current = read_user(&transaction, user_id)?
            .ok_or_else(|| Refusal("no such profile".to_string()))?;
        let new_hash: Option<String> = if update.clear {
            None
        } else if let Some(passcode) = update.passcode {
            Some(crate::passcode::hash(passcode)?)
        } else {
            current.passcode_hash.clone()
        };
        let material_change = update.clear || update.passcode.is_some();
        let new_must_set = if material_change {
            false
        } else {
            current.must_set_password
        };
        let new_login = if update.clear {
            false
        } else {
            update
                .require_for_login
                .unwrap_or(current.require_for_login)
        };
        let new_kiosk = if update.clear {
            false
        } else {
            update
                .require_for_kiosk
                .unwrap_or(current.require_for_kiosk)
        };
        if new_hash == current.passcode_hash
            && new_must_set == current.must_set_password
            && new_login == current.require_for_login
            && new_kiosk == current.require_for_kiosk
        {
            return Err(Refusal("the passcode state would not change".to_string()));
        }
        if current.is_admin() {
            if update.clear {
                return Err(Refusal("an admin passcode cannot be cleared".to_string()));
            }
            if !new_login {
                return Err(Refusal(
                    "an admin must require a login passcode".to_string(),
                ));
            }
        }
        if new_kiosk && new_hash.is_none() {
            return Err(Refusal(
                "requiring a passcode for kiosk exit needs a passcode".to_string(),
            ));
        }
        if new_login && new_hash.is_none() && !new_must_set {
            return Err(Refusal(
                "requiring a login passcode needs a passcode".to_string(),
            ));
        }
        let changed = transaction
            .execute(
                UPDATE_PASSCODE_SQL,
                params![
                    user_id,
                    new_hash,
                    if new_login { 1 } else { 0 },
                    if new_kiosk { 1 } else { 0 },
                    if new_must_set { 1 } else { 0 }
                ],
            )
            .map_err(|err| Refusal(format!("cannot commit the passcode: {err}")))?;
        if changed != 1 {
            return Err(Refusal(format!(
                "the passcode commit changed {changed} rows; expected 1"
            )));
        }
        let committed = read_user(&transaction, user_id)?
            .ok_or_else(|| Refusal("the profile disappeared during the commit".to_string()))?;
        if committed.passcode_hash != new_hash
            || committed.require_for_login != new_login
            || committed.require_for_kiosk != new_kiosk
            || committed.must_set_password != new_must_set
        {
            return Err(Refusal(
                "the committed passcode does not match the requested state".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the passcode: {err}")))?;
        Ok(committed)
    }

    /// Commits a display name and/or avatar change to the authoritative users
    /// row and verifies the committed values. A request that changes nothing is
    /// refused so the catalog and metadata seed are only rebuilt for a real
    /// change.
    pub fn update_profile(
        &mut self,
        user_id: &str,
        display_name: Option<&str>,
        avatar: Option<&str>,
    ) -> Result<UserRow, Refusal> {
        if display_name.is_none() && avatar.is_none() {
            return Err(Refusal("no profile change was requested".to_string()));
        }
        if let Some(name) = display_name {
            if !crate::domain::is_display_name(name) {
                return Err(Refusal("profile display name is invalid".to_string()));
            }
        }
        if let Some(avatar) = avatar {
            if !crate::domain::is_avatar_id(avatar) {
                return Err(Refusal("profile avatar is invalid".to_string()));
            }
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the profile commit: {err}")))?;
        let current = read_user(&transaction, user_id)?
            .ok_or_else(|| Refusal("no such profile".to_string()))?;
        let new_name = display_name.unwrap_or(&current.display_name).to_string();
        let new_avatar = avatar.unwrap_or(&current.avatar_id).to_string();
        if new_name == current.display_name && new_avatar == current.avatar_id {
            return Err(Refusal("the profile would not change".to_string()));
        }
        let changed = transaction
            .execute(UPDATE_PROFILE_SQL, params![user_id, new_name, new_avatar])
            .map_err(|err| Refusal(format!("cannot commit the profile: {err}")))?;
        if changed != 1 {
            return Err(Refusal(format!(
                "the profile commit changed {changed} rows; expected 1"
            )));
        }
        let committed = read_user(&transaction, user_id)?
            .ok_or_else(|| Refusal("the profile disappeared during the commit".to_string()))?;
        if committed.display_name != new_name || committed.avatar_id != new_avatar {
            return Err(Refusal(
                "the committed profile does not match the requested state".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the profile: {err}")))?;
        Ok(committed)
    }

    /// Creates the first admin from the onboarding wizard. Allowed only while the
    /// users table is empty; the count is re-checked inside the transaction.
    pub fn create_admin(
        &mut self,
        display_name: &str,
        avatar_id: &str,
        passcode: &str,
        now: &str,
    ) -> Result<UserRow, Refusal> {
        if !crate::domain::is_display_name(display_name) {
            return Err(Refusal("admin display name is invalid".to_string()));
        }
        if !crate::domain::is_avatar_id(avatar_id) {
            return Err(Refusal("admin avatar is invalid".to_string()));
        }
        if !crate::passcode::is_valid_digits(passcode) {
            return Err(Refusal(
                "admin passcode must be 6..=64 ASCII digits".to_string(),
            ));
        }
        let hash = crate::passcode::hash(passcode)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the admin creation: {err}")))?;
        let count: i64 = transaction
            .query_row(USER_COUNT_SQL, [], read_i64)
            .map_err(|err| Refusal(format!("cannot count users: {err}")))?;
        if count != 0 {
            return Err(Refusal(
                "create-admin is only allowed on a device with no profiles".to_string(),
            ));
        }
        let id = new_uuid_v4()?;
        transaction
            .execute(
                INSERT_ADMIN_SQL,
                params![id, display_name, avatar_id, hash, now],
            )
            .map_err(|err| Refusal(format!("the device database refused the admin: {err}")))?;
        super::cleanups::delete_pending_cleanups_for_profile(&transaction, &id)?;
        let committed = read_user(&transaction, &id)?
            .ok_or_else(|| Refusal("the new admin was not committed".to_string()))?;
        if !committed.is_admin()
            || !committed.require_for_login
            || committed.passcode_hash.is_none()
        {
            return Err(Refusal(
                "the committed admin does not match the requested state".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the admin: {err}")))?;
        Ok(committed)
    }

    /// Creates a self-signup user. The optional passcode is stored, but it never
    /// turns the login (or kiosk) requirement on: the O1-lite contract keeps both
    /// flags false at creation even when a passcode is chosen. Enabling the gate
    /// is a later, explicit action (`.7`).
    pub fn create_user(
        &mut self,
        display_name: &str,
        avatar_id: &str,
        passcode: Option<&str>,
        now: &str,
    ) -> Result<UserRow, Refusal> {
        if !crate::domain::is_display_name(display_name) {
            return Err(Refusal("profile display name is invalid".to_string()));
        }
        if !crate::domain::is_avatar_id(avatar_id) {
            return Err(Refusal("profile avatar is invalid".to_string()));
        }
        let hash = match passcode {
            Some(passcode) => {
                if !crate::passcode::is_valid_digits(passcode) {
                    return Err(Refusal(
                        "profile passcode must be 6..=64 ASCII digits".to_string(),
                    ));
                }
                Some(crate::passcode::hash(passcode)?)
            }
            None => None,
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the profile creation: {err}")))?;
        let allow: String = transaction
            .query_row(
                ALLOW_SELF_SIGNUP_SQL,
                params![SCOPE_GLOBAL_PRIVILEGED],
                read_string,
            )
            .optional()
            .map_err(|err| Refusal(format!("cannot read AllowSelfSignup: {err}")))?
            .ok_or_else(|| Refusal("AllowSelfSignup is not configured".to_string()))?;
        if allow != "true" {
            return Err(Refusal(
                "self-signup is disabled by the device settings".to_string(),
            ));
        }
        // The chosen passcode is stored but does not gate login or kiosk: both
        // flags stay false until a later, explicit settings change.
        let id = new_uuid_v4()?;
        transaction
            .execute(
                INSERT_SIGNUP_SQL,
                params![id, display_name, avatar_id, hash, now],
            )
            .map_err(|err| Refusal(format!("the device database refused the profile: {err}")))?;
        super::cleanups::delete_pending_cleanups_for_profile(&transaction, &id)?;
        let committed = read_user(&transaction, &id)?
            .ok_or_else(|| Refusal("the new profile was not committed".to_string()))?;
        if committed.is_admin()
            || committed.require_for_login
            || committed.require_for_kiosk
            || committed.must_set_password
            || committed.passcode_hash.is_some() != hash.is_some()
        {
            return Err(Refusal(
                "the committed profile does not match the requested state".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the profile: {err}")))?;
        Ok(committed)
    }

    /// Deletes a user. A user may delete themself; an admin may delete anyone;
    /// the last admin is never deletable.
    pub fn delete_user(&mut self, actor: &str, target: &str, at: &str) -> Result<(), Refusal> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the deletion: {err}")))?;
        let actor_row = read_user(&transaction, actor)?
            .ok_or_else(|| Refusal(format!("no profile matches {actor:?}")))?;
        let target_row = read_user(&transaction, target)?
            .ok_or_else(|| Refusal(format!("no profile matches {target:?}")))?;
        if actor_row.id != target_row.id && !actor_row.is_admin() {
            return Err(Refusal(
                "a user may only delete their own profile".to_string(),
            ));
        }
        if target_row.is_admin() {
            let admins: i64 = transaction
                .query_row(ADMIN_COUNT_SQL, params![ROLE_ADMIN], read_i64)
                .map_err(|err| Refusal(format!("cannot count admins: {err}")))?;
            if admins <= 1 {
                return Err(Refusal(
                    "the last admin profile cannot be deleted".to_string(),
                ));
            }
        }
        let deleted = transaction
            .execute(DELETE_USER_SQL, params![target])
            .map_err(|err| Refusal(format!("cannot delete the profile: {err}")))?;
        if deleted != 1 {
            return Err(Refusal(format!(
                "the deletion changed {deleted} rows; expected 1"
            )));
        }
        if read_user(&transaction, target)?.is_some() {
            return Err(Refusal(
                "the deleted profile is still present in the transaction".to_string(),
            ));
        }
        super::cleanups::insert_pending_cleanup(&transaction, target, at)?;
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the deletion: {err}")))?;
        Ok(())
    }

    /// Changes a profile role. Only an admin may do it, the last admin can never
    /// be demoted, and promotion makes the login passcode mandatory (the users
    /// CHECK constraints require it) while keeping any stored hash.
    pub fn set_role(
        &mut self,
        actor_id: &str,
        target_id: &str,
        role: &str,
    ) -> Result<UserRow, Refusal> {
        if role != ROLE_ADMIN && role != ROLE_USER {
            return Err(Refusal(format!("the role {role:?} is not admin or user")));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| Refusal(format!("cannot begin the role change: {err}")))?;
        let actor = read_user(&transaction, actor_id)?
            .ok_or_else(|| Refusal(format!("no profile matches {actor_id:?}")))?;
        if !actor.is_admin() {
            return Err(Refusal(
                "only an admin may change a profile role".to_string(),
            ));
        }
        let target = read_user(&transaction, target_id)?
            .ok_or_else(|| Refusal(format!("no profile matches {target_id:?}")))?;
        if target.role == role {
            return Err(Refusal("the profile already has that role".to_string()));
        }
        if target.is_admin() && role == ROLE_USER {
            let admins: i64 = transaction
                .query_row(ADMIN_COUNT_SQL, params![ROLE_ADMIN], read_i64)
                .map_err(|err| Refusal(format!("cannot count admins: {err}")))?;
            if admins <= 1 {
                return Err(Refusal(
                    "the last admin profile cannot be demoted".to_string(),
                ));
            }
        }
        let require_for_login = if role == ROLE_ADMIN {
            true
        } else {
            target.require_for_login
        };
        let must_set_password = if role == ROLE_ADMIN {
            target.passcode_hash.is_none() || target.must_set_password
        } else {
            target.must_set_password
        };
        let changed = transaction
            .execute(
                SET_ROLE_SQL,
                params![
                    target_id,
                    role,
                    require_for_login as i64,
                    must_set_password as i64
                ],
            )
            .map_err(|err| Refusal(format!("cannot change the role: {err}")))?;
        if changed != 1 {
            return Err(Refusal(format!(
                "the role change updated {changed} rows; expected 1"
            )));
        }
        let committed = read_user(&transaction, target_id)?
            .ok_or_else(|| Refusal("the profile disappeared during the role change".to_string()))?;
        if committed.role != role
            || committed.require_for_login != require_for_login
            || committed.must_set_password != must_set_password
        {
            return Err(Refusal(
                "the committed role does not match the requested change".to_string(),
            ));
        }
        transaction
            .commit()
            .map_err(|err| Refusal(format!("cannot commit the role change: {err}")))?;
        Ok(committed)
    }
}

#[cfg(test)]
mod tests;
