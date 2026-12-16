//! One settings struct (E-5), read once at start-up and saved atomically (unique temp file +
//! replace) as a flat TOML file with a schema version.
//!
//! Location: `%LOCALAPPDATA%\Shield\settings.toml` (Windows) or `$XDG_CONFIG_HOME/shield/settings.toml`
//! (Linux, usually `~/.config/shield`, folder 0700 / file 0600); portable mode (a `Shield_data` folder
//! next to the exe, or an exe name ending in `_portable`) keeps it next to the exe instead. Never
//! stored: passwords, keys, key files or their paths, container paths, folder paths, recent files.
//! A missing, unreadable or damaged file gives the defaults, which have capture protection ON,
//! updates OFF and secrets on the command line OFF; a damaged value falls back to its own default.
//!
//! The security-relevant ("protected") values can be locked with a settings password and are
//! covered by a MAC (see `settings_auth`): changing them needs the password, and a file edited
//! outside Shield is detected and those values return to their defaults.

use std::path::{Path, PathBuf};

/// 2 (3.0.0): `ui_*` rows (remembered window positions and tab options). A version-1 file is
/// read as is (the new rows take their defaults); unknown rows of a newer version are ignored.
pub const SCHEMA: u32 = 2;
pub const FILE: &str = "settings.toml";
pub const SCALES: [u32; 7] = [90, 100, 110, 120, 130, 140, 150];
pub const LOCK_MINUTES: [u32; 4] = [1, 5, 10, 30];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LangPref {
    System,
    Ko,
    En,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemePref {
    System,
    Light,
    Dark,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DateFmt {
    Iso,
    Dots,
    Us,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartScreen {
    Encrypt,
    Decrypt,
    Manager,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Naming {
    /// report.pdf -> report.pdf.shd
    Append,
    /// report.pdf -> report.shd
    Replace,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartFolder {
    Drives,
    Home,
    Documents,
}
/// Update check / install (both off by default; installing always asks first).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpdateMode {
    Off,
    /// Check at start-up and show a "new version" button.
    Check,
    /// Check, download and verify in the background, then ask before installing.
    Auto,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortBy {
    Name,
    Size,
    Date,
    Kind,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    // General
    pub lang: LangPref,
    pub theme: ThemePref,
    pub ui_scale: u32,
    pub date_fmt: DateFmt,
    pub date_seconds: bool,
    pub start_screen: StartScreen,
    // Security
    pub capture_protect: bool,
    pub mouse_entropy: bool,
    pub auto_lock_min: u32,
    pub lock_on_minimize: bool,
    pub lock_on_focus_loss: bool,
    pub allow_reveal: bool,
    pub clipboard_clear: bool,
    pub recent_files: bool,
    pub strict_motw: bool,
    /// Secrets on the command line (`--password` ...): off unless enabled here or `--allow-arg-secrets`.
    pub allow_arg_secrets: bool,
    /// Entropy sources switched off (codes of `shield_platform::Source`; the OS CSPRNG can't be).
    pub entropy_disabled: Vec<String>,
    pub update: UpdateMode,
    /// Default overwrite passes (3 or 7) offered for shredding, rekey, add and remove.
    pub shred_passes: crate::wipe::Passes,
    /// Secure delete (tab, `shield wipe`) asks for the settings password before it deletes, when a
    /// settings password is set. On by default; switching it off is a protected change.
    pub wipe_needs_pw: bool,
    /// On-disk MAC format flag from 3.4.1. Never use it to decide whether editing is allowed.
    pub protect_encryption: bool,
    /// Only a verified password owner can opt out. All six values stay authenticated.
    pub encryption_needs_pw: bool,
    /// Settings password (salt, verifier); None = no password set.
    pub auth: Option<crate::settings_auth::Auth>,
    /// Runtime only: the protected values failed the MAC check at load and were reset.
    pub tampered: bool,
    // Encryption / compression
    pub strength: crate::compress::Strength,
    pub default_pim: u32,
    pub keyfile_kib: u32,
    pub shred_default: bool,
    pub naming: Naming,
    // Explorer
    pub show_hidden: bool,
    pub start_folder: StartFolder,
    pub sort: SortBy,
    pub confirm_delete: bool,
    /// Remembered window positions and tab options (`ui_prefs.rs`).
    pub ui: crate::ui_prefs::UiPrefs,
    /// Runtime only (3.0.0 §4): features that are switched on in the file but could not work in
    /// this environment. Their value above is `false` (shown and used as off); the file keeps the
    /// user's value (`file_view`), and the next start tries again.
    pub env_off: Vec<EnvOff>,
    /// Runtime only: rows of the file that were damaged or had impossible values (they got their
    /// defaults). Shown once at start-up.
    pub load_issues: Vec<String>,
    /// Runtime only (3.1.0 final, review D): the data folder can't be used (none known, a link,
    /// another user's). The defaults are used and nothing can be saved; shown at start-up.
    pub data_error: Option<String>,
}

/// A feature that depends on the environment (OS, display server, build options).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnvKey {
    CaptureProtect,
    RememberWindowPos,
    /// No release repository was built in: there is nothing to check.
    Update,
}

/// Why a feature is off although the user switched it on, and the value to keep in the file.
#[derive(Clone, PartialEq, Debug)]
pub struct EnvOff {
    pub key: EnvKey,
    pub reason: String,
    /// The value before it was switched off (only `Update` has more than on / off).
    saved_update: UpdateMode,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            lang: LangPref::System,
            theme: ThemePref::System,
            ui_scale: 100,
            date_fmt: DateFmt::Iso,
            date_seconds: false,
            start_screen: StartScreen::Encrypt,
            capture_protect: true,
            mouse_entropy: true,
            auto_lock_min: 5,
            lock_on_minimize: true,
            lock_on_focus_loss: false,
            allow_reveal: true,
            clipboard_clear: true,
            recent_files: false,
            strict_motw: false,
            allow_arg_secrets: false,
            entropy_disabled: Vec::new(),
            update: UpdateMode::Off,
            shred_passes: crate::wipe::Passes::Seven,
            wipe_needs_pw: true,
            protect_encryption: false,
            encryption_needs_pw: true,
            auth: None,
            tampered: false,
            strength: crate::compress::Strength::Auto,
            default_pim: crate::format::DEFAULT_PIM,
            keyfile_kib: crate::keyfile::KF_DEFAULT_KIB,
            shred_default: false,
            naming: Naming::Append,
            show_hidden: false,
            start_folder: StartFolder::Drives,
            sort: SortBy::Name,
            confirm_delete: true,
            ui: crate::ui_prefs::UiPrefs::default(),
            env_off: Vec::new(),
            load_issues: Vec::new(),
            data_error: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    General,
    Security,
    Encryption,
    Explorer,
    /// Update check / install, developer link, release key.
    Update,
}

macro_rules! enum_codec {
    ($t:ty, $($v:ident = $s:literal),+) => {
        impl $t {
            pub fn code(self) -> &'static str { match self { $(<$t>::$v => $s),+ } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($s => Some(<$t>::$v),)+ _ => None } }
        }
    };
}
enum_codec!(LangPref, System = "system", Ko = "ko", En = "en");
enum_codec!(ThemePref, System = "system", Light = "light", Dark = "dark");
enum_codec!(DateFmt, Iso = "iso", Dots = "dots", Us = "us");
enum_codec!(StartScreen, Encrypt = "encrypt", Decrypt = "decrypt", Manager = "manager");
enum_codec!(Naming, Append = "append", Replace = "replace");
enum_codec!(StartFolder, Drives = "drives", Home = "home", Documents = "documents");
enum_codec!(SortBy, Name = "name", Size = "size", Date = "date", Kind = "kind");
enum_codec!(UpdateMode, Off = "off", Check = "check", Auto = "auto");

fn strength_code(s: crate::compress::Strength) -> &'static str {
    use crate::compress::Strength::*;
    match s {
        Auto => "auto",
        Fast => "fast",
        Balanced => "balanced",
        Max => "max",
    }
}
fn strength_parse(s: &str) -> Option<crate::compress::Strength> {
    crate::compress::Strength::ALL.into_iter().find(|x| strength_code(*x) == s)
}

impl Settings {
    fn env_value(&mut self, k: EnvKey) -> &mut bool {
        match k {
            EnvKey::CaptureProtect => &mut self.capture_protect,
            EnvKey::RememberWindowPos => &mut self.ui.remember_window_pos,
            EnvKey::Update => unreachable!("update is not a switch"),
        }
    }

    fn env_is_on(&mut self, k: EnvKey) -> bool {
        match k {
            EnvKey::Update => self.update != UpdateMode::Off,
            _ => *self.env_value(k),
        }
    }

    fn env_switch_off(&mut self, k: EnvKey) {
        match k {
            EnvKey::Update => self.update = UpdateMode::Off,
            _ => *self.env_value(k) = false,
        }
    }

    /// 3.0.0 §4: `k` could not be applied here. The setting becomes off (one value: what is shown
    /// is what is used); the file keeps the value the user chose. Does nothing when it is off.
    pub fn suppress(&mut self, k: EnvKey, reason: impl Into<String>) {
        let reason = reason.into();
        let on = self.env_is_on(k);
        let saved_update = self.update;
        if let Some(e) = self.env_off.iter_mut().find(|e| e.key == k) {
            e.reason = reason;
            if on {
                // switched on again by the user while unavailable: that choice is what the file keeps
                if k == EnvKey::Update {
                    e.saved_update = saved_update;
                }
                self.env_switch_off(k);
            }
            return;
        }
        if !on {
            return;
        }
        self.env_switch_off(k);
        self.env_off.push(EnvOff { key: k, reason, saved_update });
    }

    /// The user changed `k` (or it works now): it is no longer marked as switched off.
    pub fn unsuppress(&mut self, k: EnvKey) {
        self.env_off.retain(|e| e.key != k);
    }

    pub fn off_reason(&self, k: EnvKey) -> Option<&str> {
        self.env_off.iter().find(|e| e.key == k).map(|e| e.reason.as_str())
    }

    /// What the file holds: switched-off features get back the value the user chose.
    pub fn file_view(&self) -> Settings {
        let mut f = self.clone();
        for e in &self.env_off {
            match e.key {
                EnvKey::Update => f.update = e.saved_update,
                k => *f.env_value(k) = true,
            }
        }
        f.env_off.clear();
        f.load_issues.clear();
        f
    }

    /// Restores one category to its defaults.
    pub fn reset(&mut self, c: Category) {
        let d = Settings::default();
        match c {
            Category::General => {
                (self.lang, self.theme, self.ui_scale) = (d.lang, d.theme, d.ui_scale);
                (self.date_fmt, self.date_seconds, self.start_screen) = (d.date_fmt, d.date_seconds, d.start_screen);
                self.ui.remember_window_pos = d.ui.remember_window_pos;
            }
            Category::Security => {
                (self.capture_protect, self.mouse_entropy, self.auto_lock_min) = (d.capture_protect, d.mouse_entropy, d.auto_lock_min);
                (self.lock_on_minimize, self.lock_on_focus_loss, self.allow_reveal) = (d.lock_on_minimize, d.lock_on_focus_loss, d.allow_reveal);
                (self.clipboard_clear, self.recent_files, self.strict_motw) = (d.clipboard_clear, d.recent_files, d.strict_motw);
                let previous = self.clone();
                self.reset_protected();
                self.copy_encryption_from(&previous);
            }
            Category::Encryption => {
                (self.strength, self.default_pim, self.keyfile_kib) = (d.strength, d.default_pim, d.keyfile_kib);
                (self.shred_default, self.naming, self.shred_passes) = (d.shred_default, d.naming, d.shred_passes);
            }
            Category::Update => {
                self.unsuppress(EnvKey::Update);
                self.update = d.update;
            }
            Category::Explorer => {
                (self.show_hidden, self.start_folder, self.sort, self.confirm_delete) = (d.show_hidden, d.start_folder, d.sort, d.confirm_delete);
            }
        }
    }

    /// The security-relevant values back to their (safe) defaults.
    pub fn reset_protected(&mut self) {
        let d = Settings::default();
        self.unsuppress(EnvKey::Update);
        (self.capture_protect, self.mouse_entropy, self.strict_motw) = (d.capture_protect, d.mouse_entropy, d.strict_motw);
        (self.allow_arg_secrets, self.update, self.shred_passes) = (d.allow_arg_secrets, d.update, d.shred_passes);
        (self.auto_lock_min, self.lock_on_minimize, self.allow_reveal, self.clipboard_clear) = (d.auto_lock_min, d.lock_on_minimize, d.allow_reveal, d.clipboard_clear);
        self.lock_on_focus_loss = d.lock_on_focus_loss;
        self.wipe_needs_pw = d.wipe_needs_pw;
        self.encryption_needs_pw = d.encryption_needs_pw;
        self.reset(Category::Encryption);
        self.protect_encryption &= self.auth.is_some();
        self.entropy_disabled.clear();
    }

    /// True when every protected value is its default (what a file without a settings password
    /// may hold: without the password only the defaults can be saved, see `settings_auth`).
    pub fn protected_is_default(&self) -> bool {
        let mut d = Settings::default();
        d.auth.clone_from(&self.auth);
        // A password-protected file may use either MAC format. Its format
        // marker is not an encryption preference and survives a reset.
        d.protect_encryption = self.auth.is_some() && self.protect_encryption;
        d.same_encryption_as(self) && d.mac_text() == self.mac_text()
    }

    pub(crate) fn same_encryption_as(&self, other: &Self) -> bool {
        self.strength == other.strength && self.default_pim == other.default_pim
            && self.keyfile_kib == other.keyfile_kib && self.shred_default == other.shred_default
            && self.shred_passes == other.shred_passes && self.naming == other.naming
    }

    pub fn encryption_editable_without_unlock(&self) -> bool {
        self.auth.is_some() && !self.encryption_needs_pw && !self.tampered && self.data_error.is_none()
    }

    pub(crate) fn copy_encryption_from(&mut self, o: &Self) {
        (self.strength, self.default_pim, self.keyfile_kib) = (o.strength, o.default_pim, o.keyfile_kib);
        (self.shred_default, self.naming, self.shred_passes) = (o.shred_default, o.naming, o.shred_passes);
    }

    /// Takes over the protected values of `o` (used to undo a change the password did not allow).
    pub fn copy_protected_from(&mut self, o: &Settings) {
        self.env_off.retain(|e| e.key == EnvKey::RememberWindowPos);
        self.env_off.extend(o.env_off.iter().filter(|e| e.key != EnvKey::RememberWindowPos).cloned());
        (self.capture_protect, self.mouse_entropy, self.strict_motw) = (o.capture_protect, o.mouse_entropy, o.strict_motw);
        (self.allow_arg_secrets, self.update, self.shred_passes) = (o.allow_arg_secrets, o.update, o.shred_passes);
        (self.auto_lock_min, self.lock_on_minimize, self.allow_reveal, self.clipboard_clear) = (o.auto_lock_min, o.lock_on_minimize, o.allow_reveal, o.clipboard_clear);
        self.lock_on_focus_loss = o.lock_on_focus_loss;
        self.wipe_needs_pw = o.wipe_needs_pw;
        self.encryption_needs_pw = o.encryption_needs_pw;
        self.copy_encryption_from(o);
        self.protect_encryption = o.protect_encryption;
        self.entropy_disabled.clone_from(&o.entropy_disabled);
        self.auth.clone_from(&o.auth);
    }

    /// What the settings MAC covers and what a change without the settings password may not
    /// alter: the 3.0.0 text (`protected_text`, kept as it was so 3.0.0 files keep their MAC) and
    /// the protected values added later, each only while it differs from its default (a file
    /// that never had the value gives the same text). Use this, never `protected_text` alone, for
    /// MACs. Legacy MACs omit encryption defaults, so authorization checks them separately.
    pub fn mac_text(&self) -> String {
        let mut s = self.protected_text();
        if self.protect_encryption {
            s.push_str(&format!("protect_encryption=true\nstrength={}\ndefault_pim={}\nkeyfile_kib={}\nshred_default={}\nnaming={}\n",
                strength_code(self.strength), self.default_pim, self.keyfile_kib, self.shred_default, self.naming.code()));
        }
        if !self.encryption_needs_pw {
            s.push_str("encryption_needs_settings_pw=false\n");
        }
        if !self.wipe_needs_pw {
            s.push_str("wipe_needs_settings_pw=false\n");
        }
        s
    }

    /// Canonical text of the protected values of 3.0.0 (part of `mac_text`).
    pub fn protected_text(&self) -> String {
        if !self.env_off.is_empty() {
            return self.file_view().protected_text();
        }
        let mut dis = self.entropy_disabled.clone();
        dis.sort();
        dis.dedup();
        format!(
            "capture_protect={}\nmouse_entropy={}\nstrict_motw={}\nallow_arg_secrets={}\nupdate={}\nshred_passes={}\nauto_lock_minutes={}\nlock_on_minimize={}\nlock_on_focus_loss={}\nallow_reveal={}\nclipboard_clear={}\nentropy_disabled={}\nauth={}\n",
            self.capture_protect,
            self.mouse_entropy,
            self.strict_motw,
            self.allow_arg_secrets,
            self.update.code(),
            self.shred_passes.count(),
            self.auto_lock_min,
            self.lock_on_minimize,
            self.lock_on_focus_loss,
            self.allow_reveal,
            self.clipboard_clear,
            dis.join(","),
            self.auth.as_ref().map(|a| a.text()).unwrap_or_default(),
        )
    }

    pub fn to_toml(&self) -> String {
        if !self.env_off.is_empty() {
            return self.file_view().to_toml();
        }
        let b = |v: bool| if v { "true" } else { "false" };
        let q = |s: &str| format!("\"{s}\"");
        let rows: Vec<(&str, String)> = vec![
            ("schema", SCHEMA.to_string()),
            ("lang", q(self.lang.code())),
            ("theme", q(self.theme.code())),
            ("ui_scale", self.ui_scale.to_string()),
            ("date_format", q(self.date_fmt.code())),
            ("date_seconds", b(self.date_seconds).into()),
            ("start_screen", q(self.start_screen.code())),
            ("capture_protect", b(self.capture_protect).into()),
            ("mouse_entropy", b(self.mouse_entropy).into()),
            ("auto_lock_minutes", self.auto_lock_min.to_string()),
            ("lock_on_minimize", b(self.lock_on_minimize).into()),
            ("lock_on_focus_loss", b(self.lock_on_focus_loss).into()),
            ("allow_reveal", b(self.allow_reveal).into()),
            ("clipboard_clear", b(self.clipboard_clear).into()),
            ("recent_files", b(self.recent_files).into()),
            ("strict_motw", b(self.strict_motw).into()),
            ("allow_arg_secrets", b(self.allow_arg_secrets).into()),
            ("entropy_disabled", q(&self.entropy_disabled.join(","))),
            ("update", q(self.update.code())),
            ("shred_passes", self.shred_passes.count().to_string()),
            ("wipe_needs_settings_pw", b(self.wipe_needs_pw).into()),
            ("protect_encryption", b(self.protect_encryption).into()),
            ("strength", q(strength_code(self.strength))),
            ("default_pim", self.default_pim.to_string()),
            ("keyfile_kib", self.keyfile_kib.to_string()),
            ("shred_default", b(self.shred_default).into()),
            ("naming", q(self.naming.code())),
            ("show_hidden", b(self.show_hidden).into()),
            ("start_folder", q(self.start_folder.code())),
            ("sort", q(self.sort.code())),
            ("confirm_delete", b(self.confirm_delete).into()),
        ];
        let rows = rows.into_iter().chain(self.ui.rows());
        let mut s = String::from("# Shield settings. Secrets and file locations are never stored here.\n");
        for (k, v) in rows {
            s += &format!("{k} = {v}\n");
        }
        // Keep the canonical TOML (and thus the guard digest) identical for older, locked profiles.
        if !self.encryption_needs_pw {
            s += "encryption_needs_settings_pw = false\n";
        }
        if let Some(a) = &self.auth {
            s += &a.to_toml();
            s += "auth_guard = 1\n";
        }
        s
    }

    /// Parses leniently: unknown keys are ignored (a newer version may have more); a bad or
    /// out-of-range value keeps its default and its key is listed in `load_issues`.
    pub fn from_toml(text: &str) -> Settings {
        // Some(..) = parsed, None = damaged (the default stays)
        fn put<T>(dst: &mut T, v: Option<T>) -> bool {
            v.map(|v| *dst = v).is_some()
        }
        let mut s = Settings::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                s.load_issues.push(line.chars().take(40).collect());
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let sv = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or("");
            let bv = match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            let nv: Option<u32> = v.parse().ok();
            let ok = match k {
                "schema" => nv.is_some(),
                "lang" => put(&mut s.lang, LangPref::parse(sv)),
                "theme" => put(&mut s.theme, ThemePref::parse(sv)),
                "ui_scale" => put(&mut s.ui_scale, nv.filter(|n| SCALES.contains(n))),
                "date_format" => put(&mut s.date_fmt, DateFmt::parse(sv)),
                "date_seconds" => put(&mut s.date_seconds, bv),
                "start_screen" => put(&mut s.start_screen, StartScreen::parse(sv)),
                "capture_protect" => put(&mut s.capture_protect, bv),
                "mouse_entropy" => put(&mut s.mouse_entropy, bv),
                "auto_lock_minutes" => put(&mut s.auto_lock_min, nv.filter(|n| LOCK_MINUTES.contains(n))),
                "lock_on_minimize" => put(&mut s.lock_on_minimize, bv),
                "lock_on_focus_loss" => put(&mut s.lock_on_focus_loss, bv),
                "allow_reveal" => put(&mut s.allow_reveal, bv),
                "clipboard_clear" => put(&mut s.clipboard_clear, bv),
                "recent_files" => put(&mut s.recent_files, bv),
                "strict_motw" => put(&mut s.strict_motw, bv),
                "allow_arg_secrets" => put(&mut s.allow_arg_secrets, bv),
                "entropy_disabled" => {
                    let codes: Vec<&str> = sv.split(',').filter(|c| !c.is_empty()).collect();
                    let good: Vec<String> = codes.iter().filter(|c| shield_platform::Source::from_code(c).is_some_and(|x| x != shield_platform::Source::OsCsprng)).map(|c| c.to_string()).collect();
                    let all_good = good.len() == codes.len();
                    s.entropy_disabled = good;
                    all_good
                }
                "update" => put(&mut s.update, UpdateMode::parse(sv)),
                "shred_passes" => put(&mut s.shred_passes, v.parse().ok().and_then(crate::wipe::Passes::from_count)),
                "wipe_needs_settings_pw" => put(&mut s.wipe_needs_pw, bv),
                k if k.starts_with("auth_") => {
                    crate::settings_auth::Auth::parse_line(&mut s.auth, k, sv);
                    true
                }
                "protect_encryption" => put(&mut s.protect_encryption, bv),
                "encryption_needs_settings_pw" => put(&mut s.encryption_needs_pw, bv),
                "strength" => put(&mut s.strength, strength_parse(sv)),
                "default_pim" => put(&mut s.default_pim, nv.filter(|n| *n <= crate::format::MAX_PIM)),
                "keyfile_kib" => put(&mut s.keyfile_kib, nv.filter(|n| (1..=crate::keyfile::KF_MAX_KIB).contains(n))),
                "shred_default" => put(&mut s.shred_default, bv),
                "naming" => put(&mut s.naming, Naming::parse(sv)),
                "show_hidden" => put(&mut s.show_hidden, bv),
                "start_folder" => put(&mut s.start_folder, StartFolder::parse(sv)),
                "sort" => put(&mut s.sort, SortBy::parse(sv)),
                "confirm_delete" => put(&mut s.confirm_delete, bv),
                k if k.starts_with("ui_") => s.ui.parse_line(k, v) || !UI_KEYS.contains(&k),
                _ => true,
            };
            if !ok {
                s.load_issues.push(k.chars().take(40).collect());
            }
        }
        s
    }

    /// Reads the file and checks the MAC of the protected values (`settings_auth::check`). A file
    /// that exists but can't be used gives the defaults with a `load_issues` entry.
    pub fn load_from(p: &Path) -> Settings {
        let load = || -> Result<Self, String> {
            let s = Self::read_from(p)?;
            // Upgrade a valid legacy profile exactly once, under the same writer lock.
            if s.auth.is_some() && !s.tampered && crate::settings_auth::needs_guard(p)? {
                let _guard = lock_settings(p)?;
                let current = Self::read_from(p)?;
                if current.auth.is_some() && !current.tampered && crate::settings_auth::needs_guard(p)? {
                    crate::settings_auth::enroll(&current, p)?;
                }
                return Ok(current);
            }
            Ok(s)
        };
        load().unwrap_or_else(|_| {
            let mut damaged = Settings { load_issues: vec![FILE.into()], ..Default::default() };
            crate::settings_auth::check(&mut damaged, p, false);
            damaged.data_error = Some(crate::i18n::t("set.guard_failed").into());
            damaged.tampered = true;
            damaged.protect_encryption = true;
            damaged.allow_reveal = false;
            damaged
        })
    }

    // A failed read is recoverable at startup, but a save must never overwrite a file that
    // couldn't be read (e.g. a temporary permissions failure). Use the same MAC policy for both.
    pub(crate) fn read_from(p: &Path) -> Result<Settings, String> {
        let mut legacy = false;
        let mut expects_guard = false;
        // 3.1.0 review 3: the size limit applies to the open handle and to the read itself
        // 3.1.0 final (review D): on Linux a settings file another user owns or may write is not used
        let read = shield_platform::bounded::open_read(p).and_then(|f| {
            if shield_platform::fs::private_file_ok(&f, false) {
                shield_platform::bounded::read_open_limited(&f, MAX_FILE as u64)
            } else {
                Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "settings file of another user or writable by others"))
            }
        });
        let mut s = match read {
            Ok(b) => {
                let text = std::str::from_utf8(&b).map_err(|x| crate::i18n::tf("set.save_failed", &[&x]))?;
                legacy = file_schema(text).is_some_and(|v| v < SCHEMA);
                expects_guard = text.lines().any(|l| l.trim_start().starts_with("auth_guard"));
                Settings::from_toml(text)
            }
            Err(x) if x.kind() == std::io::ErrorKind::NotFound => Settings::default(),
            Err(x) => return Err(crate::i18n::tf("set.save_failed", &[&x])),
        };
        crate::settings_auth::check(&mut s, p, legacy);
        crate::settings_auth::check_guard(&mut s, p, expects_guard)?;
        Ok(s)
    }

    /// Saves what this process changed since `base` (what it loaded or saved last) on top of the
    /// file as it is now, under a lock: two windows (or two Shield processes) that change
    /// different options don't undo each other, and the last change of one option wins (3.0.0
    /// §3). Values switched off by the environment are written as the user chose them (§4).
    /// Returns the settings now on disk (with this process's runtime state), to use as the new
    /// `base` and current settings.
    pub fn save_merged(&self, base: &Settings, p: &Path, unlocked: Option<&crate::settings_auth::Unlocked>) -> Result<Settings, String> {
        let _guard = lock_settings(p)?;
        let disk = Self::read_from(p)?;
        let mine = rows_of(&self.to_toml());
        let before = rows_of(&base.to_toml());
        let mut text = disk.to_toml();
        for (k, v) in &mine {
            let changed = before.iter().find(|(bk, _)| bk == k).map(|(_, bv)| bv) != Some(v);
            if changed && !k.starts_with("auth_") && k != "encryption_needs_settings_pw" {
                text = set_row(&text, k, v);
            }
        }
        let mut merged = Settings::from_toml(&text);
        // A return to the locked default removes its row. Do not overwrite another
        // window's policy when this window only edited a preference.
        if self.encryption_needs_pw != base.encryption_needs_pw {
            merged.encryption_needs_pw = self.encryption_needs_pw;
        }
        // Merge only authenticated protected values, even when the user has unlocked this window.
        merged.auth = if self.auth != base.auth { self.auth.clone() } else { disk.auth };
        merged.tampered = self.tampered || disk.tampered;
        let mut merged = merged.save_locked(p, unlocked)?;
        for e in &self.env_off {
            // Keep the newly merged on-disk value, which another window may have changed.
            merged.suppress(e.key, e.reason.clone());
        }
        Ok(merged)
    }

    /// Saves. Refused when the protected values differ from the file on disk and `unlocked` is
    /// None (the settings password was not given) while a password is set; see `settings_auth`.
    pub fn save_to_with(&self, p: &Path, unlocked: Option<&crate::settings_auth::Unlocked>) -> Result<(), String> {
        let _guard = lock_settings(p)?;
        self.save_locked(p, unlocked).map(|_| ())
    }

    fn save_locked(&self, p: &Path, unlocked: Option<&crate::settings_auth::Unlocked>) -> Result<Settings, String> {
        crate::settings_auth::authorize(self, p, unlocked)?;
        crate::settings_auth::save_authorized(self, p, unlocked)
    }

    /// Applies the entropy source switches (call after loading or changing settings).
    pub fn apply_entropy(&self) {
        crate::entropy::apply_disabled(&self.entropy_disabled);
        if !self.mouse_entropy {
            crate::entropy::set_mouse_enabled(false);
        }
    }

    pub fn save_to(&self, p: &Path) -> Result<(), String> {
        self.save_to_with(p, None)
    }

    pub(crate) fn write_file(&self, p: &Path) -> Result<(), String> {
        let dir = p.parent().ok_or("no folder")?;
        std::fs::create_dir_all(dir).map_err(|x| x.to_string())?;
        let _ = shield_platform::platform().restrict_file_permissions(dir);
        let tmp = dir.join(format!("settings.{}.{}.tmp", std::process::id(), crate::entropy::rand_hex()?));
        let r = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = crate::sysinfo::create_private_file(&tmp)?;
            f.write_all(self.to_toml().as_bytes())?;
            f.sync_all()?;
            drop(f);
            replace_preference(&tmp, p)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r.map_err(|x| crate::i18n::tf("set.save_failed", &[&x]))
    }

    /// The settings of this user. A data folder that can't be used gives the defaults with
    /// `data_error` set (never settings from a folder somebody else controls).
    pub fn load() -> Settings {
        match settings_path() {
            Ok(p) => Settings::load_from(&p),
            Err(e) => Settings { data_error: Some(e), ..Default::default() },
        }
    }
    pub fn save(&self) -> Result<(), String> {
        self.save_to(&settings_path()?)
    }
    pub fn save_unlocked(&self, u: &crate::settings_auth::Unlocked) -> Result<(), String> {
        self.save_to_with(&settings_path()?, Some(u))
    }

    /// Language to use (System = the OS UI language).
    pub fn effective_lang(&self) -> crate::i18n::Lang {
        match self.lang {
            LangPref::Ko => crate::i18n::Lang::Ko,
            LangPref::En => crate::i18n::Lang::En,
            LangPref::System => crate::i18n::system_lang(),
        }
    }
}

/// A settings path to write: absolute (review D: an unusable data folder must never turn into a
/// relative path that writes into the current folder).
fn usable_path(p: &Path) -> Result<(), String> {
    if p.is_absolute() {
        Ok(())
    } else {
        Err(crate::i18n::t("set.no_save_dir").into())
    }
}

pub(crate) fn replace_preference(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    // On Windows a file indexer may briefly hold a non-delete-sharing handle.
    for wait_ms in [15, 35, 80, 150] {
        match crate::sysinfo::rename_replace(tmp, dst) {
            Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
            }
            result => return result,
        }
    }
    crate::sysinfo::rename_replace(tmp, dst)
}

fn lock_settings(p: &Path) -> Result<crate::lock::FileLock, String> {
    usable_path(p)?;
    crate::lock::acquire(&p.with_file_name("settings.lock"), crate::lock::Mode::Exclusive, crate::lock::WAIT)
}

/// Largest settings file that is read (a bigger one is treated as damaged).
const MAX_FILE: usize = 64 * 1024;

/// The `schema = N` line of a settings file (2.x files say 1; they had no settings password).
fn file_schema(text: &str) -> Option<u32> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "schema").then(|| v.trim().parse().ok()).flatten()
    })
}

/// Every `ui_*` key (a `ui_` row with another name comes from a newer version: not damage).
pub(crate) const UI_KEYS: &[&str] = &[
    "ui_remember_window_pos",
    "ui_win_enc",
    "ui_win_mgr",
    "ui_choose_dest",
    "ui_bundle_items",
    "ui_wipe_free_after",
    "ui_include_streams",
    "ui_full_rekey",
    "ui_enc_passes",
    "ui_disk_trim_after_wipe",
    "ui_mgr_passes",
];

/// `key = value` rows of a settings text, in order.
fn rows_of(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect()
}

/// `text` with the row `k` set to `v` (added at the end when missing).
fn set_row(text: &str, k: &str, v: &str) -> String {
    let mut found = false;
    let mut out: Vec<String> = text
        .lines()
        .map(|l| match l.split_once('=') {
            Some((lk, _)) if lk.trim() == k && !l.trim_start().starts_with('#') => {
                found = true;
                format!("{k} = {v}")
            }
            _ => l.to_string(),
        })
        .collect();
    if !found {
        out.push(format!("{k} = {v}"));
    }
    out.join("\n") + "\n"
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

/// Portable mode: `Shield_data` next to the exe, or an exe whose name ends in `_portable`.
pub fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe_dir()?.join("Shield_data");
    let named = exe.file_stem().is_some_and(|s| s.to_string_lossy().to_lowercase().ends_with("_portable"));
    (dir.is_dir() || named).then_some(dir)
}

/// Folder for settings, the staging journal and lock files (Windows `%LOCALAPPDATA%\Shield`, Linux
/// `$XDG_CONFIG_HOME/shield`; 2.x on Linux wrongly used `$HOME/Shield`). Created when missing and
/// checked every time (3.1.0 final, review D): Linux: a real 0700 folder owned by this user (looser
/// permissions are tightened, another owner or a link is an error); Windows: no junction / link.
/// There is no fallback folder: without one, settings are not read or saved (an error).
pub fn data_dir() -> Result<PathBuf, String> {
    let d = match portable_dir() {
        Some(p) => p,
        None => shield_platform::platform().config_dir().map_err(|x| crate::i18n::tf("set.no_data_dir", &[&x]))?,
    };
    shield_platform::fs::ensure_data_dir(&d).map_err(|x| crate::i18n::tf("set.data_dir_bad", &[&x]))?;
    Ok(d)
}

pub fn settings_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join(FILE))
}

/// Delete an unprotected settings file. Protected preferences require the current unlock.
pub fn delete_file() -> Result<(), String> {
    delete_file_with(&settings_path()?, None)
}

/// A different window may have created or changed the password since this window opened.
/// Recheck it under the same lock as the deletion.
pub fn delete_file_with(p: &Path, unlocked: Option<&crate::settings_auth::Unlocked>) -> Result<(), String> {
    let _guard = lock_settings(p)?;
    let mut disk = Settings::read_from(p)?;
    if disk.auth.is_some() {
        let u = unlocked.ok_or_else(|| crate::i18n::coded(crate::settings_auth::C_NEED_PW, "set.pw_needed"))?;
        crate::settings_auth::clear_password(&mut disk, u)?;
    }
    match std::fs::remove_file(p) {
        Ok(()) => {}
        Err(x) if x.kind() == std::io::ErrorKind::NotFound => {}
        Err(x) => return Err(x.to_string()),
    }
    crate::settings_auth::remove_key(p)?;
    crate::settings_auth::remove_guard(p)
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
