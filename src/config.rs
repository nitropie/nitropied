//! Kubernetes-shaped device configuration and runtime layout derivation.
//!
//! The device configuration is one `ProfileConfig` object (`apiVersion: nitropie.sh/v1alpha1`)
//! describing the immutable system roots, the enforced settings policy, the
//! factory `seedDefaults` preset, the per-profile artifact templates and the
//! fixed appliance invariants. Profiles themselves are no longer declared here:
//! they are projected from `R/device.db`, the authoritative store owned by the
//! supervisor.
//!
//! Artifact templates use a token for the profile root
//! (`@NITROPIE_PROFILE_ROOT@`). An artifact whose bytes contain the token is
//! materialized per profile with the token substituted; artifacts without it
//! are linked.

use crate::device::UserRow;
use crate::domain::{
    is_avatar_id, is_display_name, ProfileEntry, SettingValue, AVATAR_MAX, GUEST_AVATAR,
    GUEST_DISPLAY_NAME, GUEST_PROFILE_ID, GUEST_ROLE, NAME_MAX,
};
use crate::error::Refusal;
use crate::layout::{CATALOG_FILE, SETTINGS_BUNDLE_FILE};
use crate::paths;
use crate::protocol;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

pub const API_VERSION: &str = "nitropie.sh/v1alpha1";
pub const KIND: &str = "ProfileConfig";
pub const SETTINGS_BUNDLE_SCHEMA: &str = "nitropie.profile-settings";

/// The token in per-profile artifact templates in place of a
/// concrete `P/<id>` root. Materialization substitutes the real root.
pub const PROFILE_ROOT_TOKEN: &str = "@NITROPIE_PROFILE_ROOT@";

/// Matches the non-profile `splashScreen.progressBarColor` hardcoded in the
/// Home Manager ES-DE module. ES-DE accepts six or eight hex digits without a
/// leading `#`.
const SPLASH_PROGRESS_BAR_COLOR: &str = "c56b1f";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    api_version: String,
    kind: String,
    metadata: Metadata,
    spec: Spec,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    library_root: String,
    profiles_root: String,
    session_root: String,
    backup_root: String,
    #[serde(default)]
    runtime_root: Option<String>,
    exec: Vec<String>,
    #[serde(default)]
    media_root: Option<String>,
    #[serde(default)]
    roms_root: Option<String>,
    #[serde(default)]
    chooser_exec: Option<Vec<String>>,
    #[serde(default)]
    splash_screen: Option<String>,
    #[serde(default)]
    settings_policy: Vec<SettingValue>,
    #[serde(default)]
    seed_defaults: Vec<SettingValue>,
    #[serde(default)]
    templates: Vec<Artifact>,
    migrator_exec: String,
    #[serde(default)]
    display: Option<crate::display::DisplaySpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Artifact {
    pub source: String,
    pub root: String,
    pub path: String,
    #[serde(default = "default_mode")]
    pub mode: u32,
    /// An artifact is linked unless its bytes need per-profile substitution.
    #[serde(default)]
    pub copy: bool,
}

fn default_mode() -> u32 {
    0o644
}

/// A profile projected from `device.db` with its derived canonical paths.
#[derive(Debug, Clone)]
pub struct DerivedProfile {
    pub id: String,
    pub display_name: String,
    pub avatar: String,
    /// The device role (`admin`/`user`) or `guest` for the ephemeral profile.
    pub role: String,
    /// Whether the catalog tells the chooser to collect a login passcode.
    /// Authoritative: `require_for_login && !must_set_password`.
    pub require_for_login: bool,
    /// Whether the profile has a stored passcode (never the hash itself).
    pub has_passcode: bool,
    /// Whether exiting kiosk requires the passcode.
    pub require_for_kiosk: bool,
    /// The first-login passcode setup flag used by the profile environment.
    pub must_set_password: bool,
    /// The profile directory (`P/<id>` for users, `guest/<id>` for Guest).
    pub root: PathBuf,
    pub entry: ProfileEntry,
    /// The factory `seedDefaults` preset; a profile database overrides it later.
    pub settings_seed: Vec<SettingValue>,
    /// The database creation timestamp, used as the stable LRU tie-breaker.
    pub created_at: String,
    /// ISO-8601 UTC of the last start; None until the profile has ever started.
    pub last_used_at: Option<String>,
    /// The device-wide monotonic start counter.
    pub last_used_seq: i64,
}

/// A fully derived runtime layout.
#[derive(Debug, Clone)]
pub struct Derived {
    pub metadata_name: String,
    pub library_root: PathBuf,
    pub profiles_root: PathBuf,
    pub session_root: PathBuf,
    pub runtime_root: PathBuf,
    pub backup_root: PathBuf,
    pub exec: Vec<String>,
    pub media_root: PathBuf,
    pub roms_root: PathBuf,
    pub chooser_exec: Option<Vec<String>>,
    pub splash_screen: Option<PathBuf>,
    pub settings_policy: Vec<SettingValue>,
    pub admin_policy: Vec<SettingValue>,
    pub seed_defaults: Vec<SettingValue>,
    pub migrator_exec: String,
    pub templates: Vec<Artifact>,
    pub display: crate::display::DisplayConfig,
    /// Projected from `device.db` by `bind_users` before preparation runs.
    pub profiles: Vec<DerivedProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedArtifact {
    pub destination: PathBuf,
    pub source: PathBuf,
    /// The `P/<id>` root substituted into the template token.
    pub profile_root: PathBuf,
    pub mode: u32,
    /// The bytes need per-profile token substitution.
    pub substitute: bool,
    /// An explicit copy even without the token.
    pub copy: bool,
}

impl Derived {
    /// Parses and validates a `ProfileConfig` document.
    pub fn from_json(raw: &[u8]) -> Result<Self, Refusal> {
        let value = protocol::strict_json(raw, "profile-config")?;
        let config: Config = protocol::typed(value, "profile-config")?;
        Self::validate(config)
    }

    fn validate(config: Config) -> Result<Self, Refusal> {
        if config.api_version != API_VERSION {
            return Err(Refusal(format!(
                "profile-config apiVersion must be {API_VERSION:?}, got {:?}",
                config.api_version
            )));
        }
        if config.kind != KIND {
            return Err(Refusal(format!(
                "profile-config kind must be {KIND:?}, got {:?}",
                config.kind
            )));
        }
        if !is_dns_subdomain(&config.metadata.name) {
            return Err(Refusal(format!(
                "profile-config metadata.name must be a DNS subdomain: {:?}",
                config.metadata.name
            )));
        }

        let library_root = paths::check_clean_abs(&config.spec.library_root, "libraryRoot")?;
        let profiles_root = paths::check_clean_abs(&config.spec.profiles_root, "profilesRoot")?;
        let session_root = paths::check_clean_abs(&config.spec.session_root, "sessionRoot")?;
        let backup_root = paths::check_clean_abs(&config.spec.backup_root, "backupRoot")?;
        let runtime_root = match &config.spec.runtime_root {
            Some(value) if !value.is_empty() => paths::check_clean_abs(value, "runtimeRoot")?,
            Some(_) => return Err(Refusal("runtimeRoot must not be empty".into())),
            None => session_root.clone(),
        };
        if config.spec.exec.is_empty() || config.spec.exec.iter().any(|arg| arg.is_empty()) {
            return Err(Refusal(
                "profile-config exec must be a non-empty command".into(),
            ));
        }
        let media_root = match &config.spec.media_root {
            Some(value) if !value.is_empty() => paths::check_clean_abs(value, "mediaRoot")?,
            Some(_) => return Err(Refusal("mediaRoot must not be empty".into())),
            None => library_root.join("media"),
        };
        let roms_root = match &config.spec.roms_root {
            Some(value) if !value.is_empty() => paths::check_clean_abs(value, "romsRoot")?,
            Some(_) => return Err(Refusal("romsRoot must not be empty".into())),
            None => library_root.join("roms"),
        };
        if let Some(command) = &config.spec.chooser_exec {
            if command.is_empty() || command.iter().any(|arg| arg.is_empty()) {
                return Err(Refusal(
                    "profile-config chooserExec must be a non-empty command".into(),
                ));
            }
        }
        let splash_screen = match &config.spec.splash_screen {
            Some(value) if !value.is_empty() => {
                Some(paths::check_clean_abs(value, "splashScreen")?)
            }
            Some(_) => return Err(Refusal("splashScreen must not be empty".into())),
            None => None,
        };

        let roots = [
            (&library_root, "libraryRoot"),
            (&profiles_root, "profilesRoot"),
            (&session_root, "sessionRoot"),
            (&backup_root, "backupRoot"),
        ];
        for (index, (root, label)) in roots.iter().enumerate() {
            for (other, other_label) in roots.iter().skip(index + 1) {
                if root.starts_with(other) || other.starts_with(root) {
                    return Err(Refusal(format!(
                        "{label} and {other_label} must not overlap"
                    )));
                }
            }
        }
        for (other, other_label) in [
            (&profiles_root, "profilesRoot"),
            (&library_root, "libraryRoot"),
            (&backup_root, "backupRoot"),
        ] {
            if runtime_root.starts_with(other) || other.starts_with(&runtime_root) {
                return Err(Refusal(format!(
                    "runtimeRoot and {other_label} must not overlap"
                )));
            }
        }

        validate_settings(&config.spec.settings_policy, "settingsPolicy")?;
        validate_settings(&config.spec.seed_defaults, "seedDefaults")?;
        validate_templates(&config.spec.templates)?;
        validate_migrator_exec(&config.spec.migrator_exec)?;
        let display = crate::display::DisplayConfig::from_spec(config.spec.display)?;

        Ok(Self {
            metadata_name: config.metadata.name,
            library_root,
            profiles_root,
            session_root,
            runtime_root,
            backup_root,
            exec: config.spec.exec,
            media_root,
            roms_root,
            chooser_exec: config.spec.chooser_exec,
            splash_screen,
            settings_policy: config.spec.settings_policy,
            admin_policy: Vec::new(),
            seed_defaults: config.spec.seed_defaults,
            migrator_exec: config.spec.migrator_exec,
            templates: config.spec.templates,
            display,
            profiles: Vec::new(),
        })
    }

    /// Projects the authoritative `device.db` users into the runtime layout.
    /// This is the only source of profiles; the configuration never declares
    /// one.
    pub fn bind_users(&mut self, users: &[UserRow]) -> Result<(), Refusal> {
        if !self.profiles.is_empty() {
            return Err(Refusal(
                "profiles are already bound to this layout".to_string(),
            ));
        }
        let mut seen = HashSet::new();
        let mut profiles = Vec::with_capacity(users.len());
        for user in users {
            if !crate::domain::is_uuid4(&user.id) {
                return Err(Refusal(format!(
                    "device profile id is not a canonical UUIDv4: {:?}",
                    user.id
                )));
            }
            if !seen.insert(user.id.clone()) {
                return Err(Refusal(format!(
                    "duplicate device profile id: {:?}",
                    user.id
                )));
            }
            if !is_display_name(&user.display_name) {
                return Err(Refusal(format!(
                    "device profile display name must be 1..{NAME_MAX} trimmed characters without control characters: {:?}",
                    user.display_name
                )));
            }
            if !is_avatar_id(&user.avatar_id) {
                return Err(Refusal(format!(
                    "device profile avatar must match [a-z0-9-]{{1,{AVATAR_MAX}}}: {:?}",
                    user.avatar_id
                )));
            }
            let root = self.profiles_root.join(&user.id);
            profiles.push(DerivedProfile {
                id: user.id.clone(),
                display_name: user.display_name.clone(),
                avatar: user.avatar_id.clone(),
                role: user.role.clone(),
                require_for_login: user.require_for_login,
                has_passcode: user.passcode_hash.is_some(),
                require_for_kiosk: user.require_for_kiosk,
                must_set_password: user.must_set_password,
                entry: derive_entry(&root),
                root,
                settings_seed: self.seed_defaults.clone(),
                created_at: user.created_at.clone(),
                last_used_at: user.last_used_at.clone(),
                last_used_seq: user.last_used_seq,
            });
        }
        self.profiles = profiles;
        // Reject duplicate destinations and unknown artifact roots before the
        // prepare phase; no mutation has happened yet.
        self.planned_artifacts()?;
        self.splash_links()?;
        Ok(())
    }

    /// Appends the ephemeral Guest profile. Guest has no `users` row; its tree
    /// lives under the runtime root's `guest/<id>` so emulators can never read
    /// the device database next to it.
    pub fn bind_guest(&mut self) -> Result<(), Refusal> {
        if self
            .profiles
            .iter()
            .any(|profile| profile.id == GUEST_PROFILE_ID)
        {
            return Err(Refusal("the Guest profile is already bound".to_string()));
        }
        if self.profiles.is_empty() {
            return Err(Refusal(
                "Guest is only available once a permanent profile exists".to_string(),
            ));
        }
        let root = self.guest_root().join(GUEST_PROFILE_ID);
        self.profiles.push(DerivedProfile {
            id: GUEST_PROFILE_ID.to_string(),
            display_name: GUEST_DISPLAY_NAME.to_string(),
            avatar: GUEST_AVATAR.to_string(),
            role: GUEST_ROLE.to_string(),
            require_for_login: false,
            has_passcode: false,
            require_for_kiosk: false,
            must_set_password: false,
            entry: derive_entry(&root),
            root,
            settings_seed: self.seed_defaults.clone(),
            created_at: String::new(),
            last_used_at: None,
            last_used_seq: 0,
        });
        self.planned_artifacts()?;
        self.splash_links()?;
        Ok(())
    }

    /// Binds the one profile a runner is about to start, deriving its root and
    /// paths from this layout alone.
    pub fn bind_planned_profile(
        &mut self,
        id: &str,
        role: &str,
        must_set_password: bool,
    ) -> Result<DerivedProfile, Refusal> {
        if !self.profiles.is_empty() {
            return Err(Refusal(
                "profiles are already bound to this layout".to_string(),
            ));
        }
        let guest = id == GUEST_PROFILE_ID;
        if !guest && !crate::domain::is_uuid4(id) {
            return Err(Refusal(format!(
                "planned profile id is not a canonical UUIDv4: {id:?}"
            )));
        }
        let root = if guest {
            self.guest_root().join(GUEST_PROFILE_ID)
        } else {
            self.profiles_root.join(id)
        };
        let profile = DerivedProfile {
            id: id.to_string(),
            display_name: id.to_string(),
            avatar: String::new(),
            role: role.to_string(),
            require_for_login: false,
            has_passcode: false,
            require_for_kiosk: false,
            must_set_password,
            entry: derive_entry(&root),
            root,
            settings_seed: self.seed_defaults.clone(),
            created_at: String::new(),
            last_used_at: None,
            last_used_seq: 0,
        };
        self.profiles = vec![profile.clone()];
        self.planned_artifacts()?;
        self.splash_links()?;
        Ok(profile)
    }

    pub fn guest_root(&self) -> PathBuf {
        self.runtime_root.join("guest")
    }

    pub fn chooser_home(&self) -> PathBuf {
        self.runtime_root.join("chooser-home")
    }

    pub fn switch_request_path(&self) -> PathBuf {
        self.runtime_root.join(crate::layout::REQUEST_FILE)
    }

    /// Minimal directory inventory. No emulator- or RetroArch-specific trees;
    /// artifact parents are created only when a declared artifact needs them.
    pub fn directories(&self) -> Vec<(PathBuf, u32)> {
        let mut directories = BTreeMap::new();
        for profile in &self.profiles {
            let root = self.profile_root(profile);
            directories.insert(root.clone(), 0o750);
            directories.insert(PathBuf::from(&profile.entry.home), 0o700);
            directories.insert(PathBuf::from(&profile.entry.appdata), 0o700);
            directories.insert(PathBuf::from(&profile.entry.saves), 0o700);
            directories.insert(PathBuf::from(&profile.entry.xdg_config_home), 0o700);
            directories.insert(PathBuf::from(&profile.entry.xdg_data_home), 0o700);
            directories.insert(PathBuf::from(&profile.entry.xdg_state_home), 0o700);
            directories.insert(PathBuf::from(&profile.entry.xdg_cache_home), 0o700);
            directories.insert(
                Path::new(&profile.entry.appdata).join("profile-state"),
                0o700,
            );
        }
        directories.insert(self.chooser_home(), 0o700);
        directories.into_iter().collect()
    }

    /// Every template expanded to an absolute destination per profile.
    pub fn planned_artifacts(&self) -> Result<Vec<PlannedArtifact>, Refusal> {
        let mut seen = HashSet::new();
        let mut planned = Vec::new();
        for profile in &self.profiles {
            for artifact in &self.templates {
                let root = self.artifact_root(profile, &artifact.root)?;
                let relative = clean_relative(&artifact.path, "template path")?;
                let destination = root.join(relative);
                let guest_root = self.guest_root();
                if !strictly_within(&self.profiles_root, &destination)
                    && !strictly_within(&guest_root, &destination)
                {
                    return Err(Refusal(format!(
                        "template destination is outside the profile roots: {}",
                        destination.display()
                    )));
                }
                let settings = Path::new(&profile.entry.appdata).join("settings/es_settings.xml");
                if destination == Path::new(&profile.entry.metadata) || destination == settings {
                    return Err(Refusal(format!(
                        "template destination would replace a supervisor-owned file: {}",
                        destination.display()
                    )));
                }
                if artifact.mode == 0 || artifact.mode > 0o777 {
                    return Err(Refusal(format!(
                        "invalid template mode {} on {}",
                        artifact.mode,
                        destination.display()
                    )));
                }
                if !seen.insert(destination.clone()) {
                    return Err(Refusal(format!(
                        "duplicate template destination: {}",
                        destination.display()
                    )));
                }
                let source = paths::check_clean_abs(&artifact.source, "template source")?;
                planned.push(PlannedArtifact {
                    destination,
                    source,
                    profile_root: self.profile_root(profile),
                    mode: artifact.mode,
                    substitute: false,
                    copy: artifact.copy,
                });
            }
        }
        for (destination, _) in self.splash_links()? {
            if !seen.insert(destination.clone()) {
                return Err(Refusal(format!(
                    "splash destination collides with a template: {}",
                    destination.display()
                )));
            }
        }
        Ok(planned)
    }

    /// Splash links: one per profile appdata and one for the chooser when more
    /// than one profile is bound.
    pub fn splash_links(&self) -> Result<Vec<(PathBuf, PathBuf)>, Refusal> {
        let Some(source) = &self.splash_screen else {
            return Ok(Vec::new());
        };
        let mut links = Vec::with_capacity(self.profiles.len() + 1);
        for profile in &self.profiles {
            links.push((
                Path::new(&profile.entry.appdata).join("resources/graphics/splash.svg"),
                source.clone(),
            ));
        }
        links.push((
            self.chooser_home()
                .join("ES-DE/resources/graphics/splash.svg"),
            source.clone(),
        ));
        Ok(links)
    }

    /// The runtime catalog is written under the session root and exported to
    /// the child as `NITROPIE_PROFILE_CATALOG`.
    pub fn runtime_catalog_path(&self) -> PathBuf {
        self.session_root.join(CATALOG_FILE)
    }

    /// The runtime settings bundle lives only under the session root R, never
    /// under a profile home or any emulator-writable tree.
    pub fn settings_bundle_path(&self) -> PathBuf {
        self.session_root.join(SETTINGS_BUNDLE_FILE)
    }

    /// The device database lives under the session root, outside every profile
    /// home, so emulators cannot read hashes or mutate roles.
    pub fn device_db_path(&self) -> PathBuf {
        crate::device::Device::path_for(&self.session_root)
    }

    /// The runtime settings bundle: the effective policy (spec policy plus the
    /// hardcoded appliance invariants) and every bound profile's seed and
    /// metadata, in database order. A seed entry whose name is a policy name is
    /// dropped: policy wins, matching the XML merge. Compact JSON with a
    /// trailing newline, so the bytes are deterministic.
    pub fn settings_bundle_json(&self) -> Result<Vec<u8>, Refusal> {
        let policy = self.effective_policy();
        let policy_names: HashSet<&str> = policy.iter().map(|entry| entry.name.as_str()).collect();
        let profiles: Vec<BundleProfile> = self
            .profiles
            .iter()
            .map(|profile| BundleProfile {
                id: profile.id.clone(),
                settings_seed: profile
                    .settings_seed
                    .iter()
                    .filter(|entry| !policy_names.contains(entry.name.as_str()))
                    .cloned()
                    .collect(),
                metadata_seed: BundleMetadata {
                    display_name: profile.display_name.clone(),
                    avatar: profile.avatar.clone(),
                },
            })
            .collect();
        let bundle = SettingsBundle {
            schema: SETTINGS_BUNDLE_SCHEMA.to_string(),
            version: 1,
            admin_policy: self
                .admin_policy
                .iter()
                .filter(|entry| !policy_names.contains(entry.name.as_str()))
                .cloned()
                .collect(),
            policy,
            profiles,
        };
        let mut bytes = serde_json::to_vec(&bundle)
            .map_err(|err| Refusal(format!("cannot encode the settings bundle: {err}")))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Policy settings plus the values the supervisor always owns, hardcoded
    /// here and take precedence over configured values: the ROM/media roots,
    /// the splash progress bar colour and the quit menu. ES-DE's quit menu
    /// contains LOGOUT, never a direct QUIT.
    pub fn effective_policy(&self) -> Vec<SettingValue> {
        let mut policy = self.settings_policy.clone();
        for (name, kind, value) in [
            (
                "ROMDirectory",
                "string",
                self.roms_root.to_string_lossy().to_string(),
            ),
            (
                "MediaDirectory",
                "string",
                self.media_root.to_string_lossy().to_string(),
            ),
            (
                "SplashScreenProgressBarColor",
                "string",
                SPLASH_PROGRESS_BAR_COLOR.to_string(),
            ),
            ("ShowQuitMenu", "bool", "true".to_string()),
        ] {
            let setting = SettingValue {
                name: name.to_string(),
                kind: kind.to_string(),
                value,
            };
            match policy.iter_mut().find(|entry| entry.name == name) {
                Some(entry) => *entry = setting,
                None => policy.push(setting),
            }
        }
        policy
    }

    /// The chooser's catalog. It lists the permanent users only: the ephemeral
    /// Guest profile is never an entry (the chooser renders it from
    /// `allowGuestProfile` and selects it with `select-guest`). `role`,
    /// `passcodeRequired` and `mustSetPassword` are the authoritative login
    /// facts the chooser needs; `passcode_hash` is never exposed.
    pub fn catalog_json(
        &self,
        default_id: &str,
        allow_guest_profile: bool,
        allow_self_signup: bool,
    ) -> Result<Vec<u8>, Refusal> {
        let permanent = |profile: &&DerivedProfile| profile.id != GUEST_PROFILE_ID;
        if !self
            .profiles
            .iter()
            .filter(permanent)
            .any(|profile| profile.id == default_id)
        {
            return Err(Refusal(format!(
                "catalog default {default_id:?} is not a bound profile"
            )));
        }
        // The chooser renders the catalog order verbatim: most recently used first
        // (by strictly monotonic last_used_seq, then last_used_at), followed by
        // the oldest unused account by created_at and id.
        let mut ordered: Vec<&DerivedProfile> = self.profiles.iter().filter(permanent).collect();
        ordered.sort_by(|a, b| {
            b.last_used_seq
                .cmp(&a.last_used_seq)
                .then_with(|| b.last_used_at.cmp(&a.last_used_at))
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        let profiles: Vec<_> = ordered
            .into_iter()
            .map(|profile| {
                let entry = &profile.entry;
                json!({
                    "id": entry.id,
                    "displayName": profile.display_name,
                    "avatar": profile.avatar,
                    "metadata": entry.metadata,
                    "home": entry.home,
                    "appdata": entry.appdata,
                    "saves": entry.saves,
                    "xdgConfigHome": entry.xdg_config_home,
                    "xdgDataHome": entry.xdg_data_home,
                    "xdgStateHome": entry.xdg_state_home,
                    "xdgCacheHome": entry.xdg_cache_home,
                    "role": profile.role,
                    "hasPasscode": profile.has_passcode,
                    "requireForLogin": profile.require_for_login,
                    "requireForKiosk": profile.require_for_kiosk,
                    "passcodeRequired": profile.require_for_login && !profile.must_set_password,
                    "mustSetPassword": profile.must_set_password,
                })
            })
            .collect();
        let value = json!({
            "version": 1,
            "default": default_id,
            "libraryRoot": self.library_root.to_string_lossy(),
            "allowGuestProfile": allow_guest_profile,
            "allowSelfSignup": allow_self_signup,
            "profiles": profiles,
        });
        serde_json::to_vec(&value).map_err(|err| Refusal(format!("cannot encode catalog: {err}")))
    }

    pub fn profile_root(&self, profile: &DerivedProfile) -> PathBuf {
        profile.root.clone()
    }

    fn artifact_root(&self, profile: &DerivedProfile, root: &str) -> Result<PathBuf, Refusal> {
        let entry = &profile.entry;
        let path = match root {
            "profile" => self.profile_root(profile),
            "home" => PathBuf::from(&entry.home),
            "appdata" => PathBuf::from(&entry.appdata),
            "saves" => PathBuf::from(&entry.saves),
            "xdgConfigHome" => PathBuf::from(&entry.xdg_config_home),
            "xdgDataHome" => PathBuf::from(&entry.xdg_data_home),
            "xdgStateHome" => PathBuf::from(&entry.xdg_state_home),
            "xdgCacheHome" => PathBuf::from(&entry.xdg_cache_home),
            other => {
                return Err(Refusal(format!(
                    "unknown template root {other:?} on profile {:?}",
                    profile.id
                )))
            }
        };
        Ok(path)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleMetadata {
    pub display_name: String,
    pub avatar: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleProfile {
    pub id: String,
    pub settings_seed: Vec<SettingValue>,
    pub metadata_seed: BundleMetadata,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsBundle {
    pub schema: String,
    pub version: u32,
    pub policy: Vec<SettingValue>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub admin_policy: Vec<SettingValue>,
    pub profiles: Vec<BundleProfile>,
}

fn derive_entry(root: &Path) -> ProfileEntry {
    let home = root.join("home");
    let id = root
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    ProfileEntry {
        id,
        metadata: root.join("profile.json").to_string_lossy().to_string(),
        home: home.to_string_lossy().to_string(),
        appdata: home.join("ES-DE").to_string_lossy().to_string(),
        saves: home.join("saves").to_string_lossy().to_string(),
        xdg_config_home: home.join("config").to_string_lossy().to_string(),
        xdg_data_home: home.join("data").to_string_lossy().to_string(),
        xdg_state_home: home.join("state").to_string_lossy().to_string(),
        xdg_cache_home: home.join("cache").to_string_lossy().to_string(),
    }
}

fn validate_settings(settings: &[SettingValue], label: &str) -> Result<(), Refusal> {
    let mut seen: HashSet<&str> = HashSet::new();
    for setting in settings {
        if setting.name.is_empty() {
            return Err(Refusal(format!("{label} contains an empty setting name")));
        }
        if !matches!(setting.kind.as_str(), "bool" | "float" | "int" | "string") {
            return Err(Refusal(format!(
                "{label} setting {:?} has unsupported type {:?}",
                setting.name, setting.kind
            )));
        }
        if !seen.insert(setting.name.as_str()) {
            return Err(Refusal(format!(
                "{label} contains duplicate setting {:?}",
                setting.name
            )));
        }
    }
    Ok(())
}

fn validate_templates(templates: &[Artifact]) -> Result<(), Refusal> {
    let mut seen = HashSet::new();
    for template in templates {
        if template.source.is_empty() {
            return Err(Refusal("template source must not be empty".into()));
        }
        paths::check_clean_abs(&template.source, "template source")?;
        clean_relative(&template.path, "template path")?;
        if template.mode == 0 || template.mode > 0o777 {
            return Err(Refusal(format!(
                "invalid template mode {} on {:?}",
                template.mode, template.path
            )));
        }
        if !seen.insert((template.root.clone(), template.path.clone())) {
            return Err(Refusal(format!(
                "duplicate template destination {:?}/{:?}",
                template.root, template.path
            )));
        }
    }
    Ok(())
}

fn validate_migrator_exec(value: &str) -> Result<(), Refusal> {
    if value.is_empty() {
        return Err(Refusal(
            "migratorExec must be an absolute path to the migration tool".into(),
        ));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Refusal(
            "migratorExec must be a single path, not a command line".into(),
        ));
    }
    paths::check_clean_abs(value, "migratorExec")?;
    Ok(())
}

fn is_dns_subdomain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.starts_with('.') || value.ends_with('.') {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

fn clean_relative(value: &str, label: &str) -> Result<PathBuf, Refusal> {
    if value.is_empty() {
        return Err(Refusal(format!("{label} must not be empty")));
    }
    let path = Path::new(value);
    if path.is_absolute() {
        return Err(Refusal(format!("{label} must be relative: {value:?}")));
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(Refusal(format!(
                "{label} must not contain '.' or '..': {value:?}"
            )));
        }
    }
    Ok(path.to_path_buf())
}

fn strictly_within(root: &Path, target: &Path) -> bool {
    target != root && target.starts_with(root)
}

#[cfg(test)]
mod tests;
