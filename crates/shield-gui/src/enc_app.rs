//! Encryption window: state, input checks and dialogs (jobs: enc_jobs.rs).
//! Tabs: encrypt / decrypt / password and key change / disk cleanup / secure delete (wipe_view.rs)
//! / settings / algorithms / help.
//! Browsing and opening containers live in the separate file manager window (mgr_app.rs).

use crate::engine::*;
use crate::progress::R;
use crate::format::MAX_PIM;
use crate::harden::SecretBuf;
use crate::i18n::{has_code, t, tf};
use crate::job::{launch, Job};
use crate::settings::{Settings, StartScreen};
use crate::shell::Shell;
use crate::sysinfo::is_shd;
use crate::wipe::Passes;
use crate::{ui, Start};
use eframe::egui;
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Encrypt,
    Decrypt,
    Rekey,
    Disk,
    /// 3.1.0 final: secure delete of any files and folders (wipe_view.rs).
    Wipe,
    Settings,
    Algo,
    Help,
}

/// Job that overwrites or deletes data and therefore shows the snapshot / storage warning first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShredAction {
    Encrypt,
    Rekey,
}

/// A dialog waiting for the user (B-9 / B-10, 3.0 §2 / §5).
#[derive(Clone, PartialEq, Debug)]
pub enum Pending {
    WeakEncrypt(Vec<String>),
    WeakRekey(Vec<String>),
    Ads(String),
    /// Several items from Explorer: separately or bundled?
    Multi(usize),
    /// Before overwriting: what may survive (snapshots, flash storage), passes to use.
    Shred(ShredAction, Vec<String>),
}

/// Private to one job and discarded on lock. Preserve successful operations'
/// diagnostics too (renames, skipped originals and metadata warnings).
#[derive(Clone, Default)]
pub(crate) struct BatchLog(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl BatchLog {
    pub fn record(&self, path: &Path, result: &R<String>) {
        let message = match result {
            Ok(s) => format!("\u{25CF} {s}"),
            Err(e) => format!("\u{00D7} {e}"),
        };
        let entry = format!("{} · {message}", crate::archive::display_name(&path.display().to_string()));
        self.entries().push(entry);
    }

    pub fn entries(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub struct EncApp {
    pub sh: Shell,
    pub tab: Tab,
    /// Items to encrypt (editable list).
    pub items: Vec<PathBuf>,
    /// Container for decryption / key change.
    pub selected: Option<PathBuf>,
    pub more: Vec<PathBuf>,
    pub recursive: bool,
    pub dec_tree: bool,
    pub check_only: bool,
    pub split: bool,
    pub part_number: String,
    pub part_unit: usize,
    pub generator: ui::Generator,
    pub replacement: ui::Generator,
    pub recent: Vec<PathBuf>,
    pub keyfiles: Vec<PathBuf>,
    pub pw: SecretBuf,
    pub pw2: SecretBuf,
    pub custom_pim: bool,
    pub pim: u32,
    pub kf_only_ack: bool,
    pub serpent: bool,
    pub shred_ack: bool,
    pub keep_original: bool,
    /// Overwrite passes for shredding originals and the old data of a full rekey.
    pub passes: Passes,
    pub new_pw: SecretBuf,
    pub new_pw2: SecretBuf,
    pub new_custom_pim: bool,
    pub new_pim: u32,
    pub new_keyfiles: Vec<PathBuf>,
    pub new_kf_only_ack: bool,
    /// Any folder on the volume to TRIM / wipe.
    pub disk_drive: Option<PathBuf>,
    pub job: Option<Job<String>>,
    pub(crate) batch_results: BatchLog,
    pub show_results: bool,
    pub pending: Option<Pending>,
    pub wipe: crate::wipe_view::WipeTab,
}

pub use crate::outname::{bundle_output, default_output};

pub const GATE_ENCRYPT: u8 = 1;
pub const GATE_DECRYPT: u8 = 2;
pub const GATE_REKEY: u8 = 3;

/// The one password check (`password::check_new`) for a new credential of this window.
pub fn new_cred_check(pw: &SecretBuf, pw2: &SecretBuf, pim: u32, kfs: &[PathBuf]) -> crate::password::Check {
    check_new_password(pw.as_str(), Some(pw.ct_eq(pw2)), pw.overflow || pw2.overflow, pim, !kfs.is_empty())
}

/// What blocks a new credential (encrypt and rekey). Weak but usable passwords are not here:
/// they are listed live under the field and confirmed in a dialog (`request_*`).
fn new_cred_problems(v: &mut Vec<String>, pw: &SecretBuf, pw2: &SecretBuf, pim: u32, kfs: &[PathBuf], kf_ack: bool, new: bool) {
    let k = |a: &'static str, b: &'static str| if new { b } else { a };
    for b in new_cred_check(pw, pw2, pim, kfs).blocks {
        // the window's own wording for "nothing given" mentions key files too
        v.push(if b == t("pw.b_empty") { t(k("p.need_cred", "p.need_new_cred")).into() } else { b });
    }
    if pw.is_empty() && !kfs.is_empty() && !kf_ack {
        v.push(t("p.kf_only_ack").into());
    }
}

impl EncApp {
    pub fn new(set: Settings, start: Start) -> Self {
        let tab = if set.start_screen == StartScreen::Decrypt { Tab::Decrypt } else { Tab::Encrypt };
        let mut a = EncApp {
            tab,
            items: vec![],
            selected: None,
            more: Vec::new(),
            recursive: false,
            dec_tree: false,
            check_only: false,
            split: false,
            part_number: "100".into(),
            part_unit: 1,
            generator: ui::Generator::default(),
            replacement: ui::Generator::default(),
            recent: vec![],
            keyfiles: vec![],
            pw: SecretBuf::new(),
            pw2: SecretBuf::new(),
            custom_pim: false,
            pim: set.default_pim,
            kf_only_ack: false,
            serpent: false,
            shred_ack: false,
            keep_original: false,
            passes: crate::ui_prefs::passes_floor(set.ui.enc_passes, set.shred_passes),
            new_pw: SecretBuf::new(),
            new_pw2: SecretBuf::new(),
            new_custom_pim: false,
            new_pim: set.default_pim,
            new_keyfiles: vec![],
            new_kf_only_ack: false,
            disk_drive: None,
            job: None,
            batch_results: BatchLog::default(),
            show_results: false,
            pending: None,
            wipe: crate::wipe_view::WipeTab::new(set.shred_passes),
            sh: Shell::new(set),
        };
        match start {
            Start::Encrypt { items, dropped } => {
                a.tab = Tab::Encrypt;
                a.add_items(items, false);
                // review F: unusable items of the file manager selection are counted, not lost
                if dropped > 0 {
                    a.sh.msg(false, tf("sd.dropped", &[&dropped]));
                }
                if a.items.len() > 1 {
                    a.pending = Some(Pending::Multi(a.items.len()));
                }
            }
            Start::Decrypt(p) => {
                a.tab = Tab::Decrypt;
                a.add_items(p.into_iter().collect(), true);
            }
            Start::DecryptMany(items) => {
                a.tab = Tab::Decrypt;
                a.add_items(items, true);
            }
            Start::Wipe { items, dropped } => {
                a.tab = Tab::Wipe;
                for p in items {
                    a.wipe.add(p);
                }
                a.wipe.dropped = dropped;
            }
            Start::Settings => a.tab = Tab::Settings,
            _ => {}
        }
        a
    }

    pub fn pim_of(&self, custom: bool, pim: u32) -> u32 {
        if custom { pim.min(MAX_PIM) } else { self.sh.set.default_pim.min(MAX_PIM) }
    }

    pub fn busy(&self) -> bool {
        self.job.is_some() || self.wipe.busy()
    }

    pub fn form_enabled(&self) -> bool {
        !self.busy() && self.pending.is_none() && !self.wipe.confirming() && !self.sh.gate_pending()
    }

    /// A .shd file is the container to decrypt / rekey; anything else joins the items to encrypt.
    pub fn select(&mut self, p: PathBuf) {
        if self.tab == Tab::Disk {
            self.disk_drive = Some(p);
            return;
        }
        // secure delete: only joins that list (not remembered in the recent files)
        if self.tab == Tab::Wipe {
            self.wipe.add(p);
            return;
        }
        let shd = (crate::batch::container_name(&p) && p.is_file()) || (self.tab == Tab::Decrypt && p.is_dir());
        if matches!(self.tab, Tab::Encrypt | Tab::Decrypt | Tab::Algo | Tab::Help | Tab::Settings) {
            self.tab = if shd { Tab::Decrypt } else { Tab::Encrypt };
        }
        if self.sh.set.recent_files && !self.recent.contains(&p) {
            self.recent.insert(0, p.clone());
            self.recent.truncate(8);
        }
        if shd && self.tab != Tab::Encrypt {
            if self.tab == Tab::Decrypt {
                self.add_decrypt(p);
            } else {
                self.more.clear();
                self.selected = Some(p);
            }
        } else if !self.items.contains(&p) {
            self.items.push(p);
            self.shred_ack = false;
        }
    }

    pub fn add_items(&mut self, paths: Vec<PathBuf>, decrypt: bool) {
        if paths.is_empty() {
            return;
        }
        let mut seen: std::collections::HashSet<_> = if decrypt {
            self.selected.iter().chain(&self.more).cloned().collect()
        } else {
            self.items.iter().cloned().collect()
        };
        let mut dropped = 0;
        for p in paths {
            if p.as_os_str().is_empty() {
                dropped += 1;
            } else if seen.insert(p.clone()) {
                if self.sh.set.recent_files && !self.recent.contains(&p) {
                    self.recent.insert(0, p.clone());
                    self.recent.truncate(8);
                }
                if decrypt {
                    self.dec_tree |= p.is_dir();
                    if self.selected.is_none() {
                        self.selected = Some(p);
                    } else {
                        self.more.push(p);
                    }
                } else {
                    self.items.push(p);
                    self.shred_ack = false;
                }
            }
        }
        if dropped > 0 {
            self.sh.msg(false, tf("sd.dropped", &[&dropped]));
        }
    }

    fn drop_items(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        if matches!(self.tab, Tab::Disk | Tab::Wipe | Tab::Rekey) {
            for p in paths {
                self.select(p);
            }
            return;
        }
        let decrypt = |p: &PathBuf| crate::batch::container_name(p) && p.is_file() || (self.tab == Tab::Decrypt && p.is_dir());
        let first = decrypt(&paths[0]);
        if paths.iter().skip(1).any(|p| decrypt(p) != first) {
            self.sh.msg(false, t("batch.mixed"));
            return;
        }
        self.tab = if first { Tab::Decrypt } else { Tab::Encrypt };
        self.add_items(paths, first);
    }

    pub fn add_decrypt(&mut self, path: PathBuf) {
        if path.is_dir() {
            self.dec_tree = true;
        }
        if self.selected.is_none() {
            self.selected = Some(path);
        } else if self.selected.as_ref() != Some(&path) && !self.more.contains(&path) {
            self.more.push(path);
        }
    }

    pub fn split_size(&self) -> R<Option<u64>> {
        if !self.split {
            return Ok(None);
        }
        let unit = crate::volumes::UNITS.get(self.part_unit).ok_or(t("vol.size"))?;
        crate::volumes::parse_size(&format!("{}{unit}", self.part_number.trim())).map(Some)
    }

    pub fn shred_enabled(&self) -> bool {
        self.sh.set.shred_default && !self.recursive && !self.split && !self.keep_original
    }

    pub fn open_manager(&mut self, p: Option<&Path>) {
        let r = match p {
            Some(p) if is_shd(p) => launch(&[OsStr::new("--open"), p.as_os_str()]),
            Some(p) => launch(&[OsStr::new("--manager"), p.as_os_str()]),
            None => launch(&[OsStr::new("--manager")]),
        };
        if let Err(x) = r {
            self.sh.msg(false, x);
        }
    }

    pub fn has_secrets(&self) -> bool {
        !self.batch_results.entries().is_empty() || !(self.pw.is_empty() && self.pw2.is_empty() && self.new_pw.is_empty() && self.new_pw2.is_empty()) || self.wipe.pw.is_some()
    }

    pub fn clear_secrets(&mut self) {
        self.pw.clear();
        self.pw2.clear();
        self.new_pw.clear();
        self.new_pw2.clear();
        self.recent.clear();
        self.batch_results = BatchLog::default();
        self.show_results = false;
        self.generator.reset();
        self.replacement.reset();
        self.pending = None;
        self.shred_ack = false;
        self.kf_only_ack = false;
        self.new_kf_only_ack = false;
    }

    pub(crate) fn spawn(&mut self, title: &'static str, stages: Vec<u8>, f: impl FnOnce(BatchLog) -> R<String> + Send + 'static) {
        self.batch_results = BatchLog::default();
        self.show_results = false;
        let results = self.batch_results.clone();
        self.job = Some(Job::spawn(title, stages, move || f(results)));
        self.sh.msg(true, "");
    }

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        let Some(r) = job.poll() else { return };
        let secs = job.secs();
        self.job = None;
        self.show_results = !self.batch_results.entries().is_empty();
        crate::entropy::clear_pool();
        match r {
            Ok(m) => {
                self.sh.msg(true, m + &secs);
                if self.tab == Tab::Encrypt {
                    self.items.clear();
                    self.keep_original = false;
                } else if matches!(self.tab, Tab::Decrypt | Tab::Rekey) {
                    self.selected = None;
                    self.more.clear();
                }
            }
            Err(m) if has_code(&m, C_ADS) => {
                // the password was used and wiped: the user enters it again after choosing (A-4)
                self.pending = Some(Pending::Ads(m.clone()));
                self.sh.msg(false, m);
            }
            Err(m) => self.sh.msg(false, m),
        }
    }

    // -------------------------------------------------------------- validation (shown live)

    pub fn encrypt_problems(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.items.is_empty() {
            v.push(t("p.pick_target").into());
        }
        // Avoid scanning a large tree on the UI thread on every redraw.
        // All actual inputs are checked again in the worker.
        if let Some(p) = self.items.iter().take(32).find(|p| std::fs::symlink_metadata(p).is_err()) {
            v.push(tf("multi.missing", &[&p.display()]));
        }
        let pim = self.pim_of(self.custom_pim, self.pim);
        new_cred_problems(&mut v, &self.pw, &self.pw2, pim, &self.keyfiles, self.kf_only_ack, false);
        if let Err(x) = self.split_size() {
            v.push(x);
        }
        if self.generator.needs_save() && !self.pw.is_empty() {
            v.push(t("gen.save_first").into());
        }
        if self.shred_enabled() && !self.shred_ack {
            v.push(t("p.shred_ack").into());
        }
        v
    }

    pub fn decrypt_problems(&self) -> Vec<String> {
        let mut v = Vec::new();
        match &self.selected {
            Some(p) if p.is_file() || (self.dec_tree && p.is_dir()) => {}
            _ => v.push(t("p.pick_shd").into()),
        }
        if self.pw.overflow {
            v.push(tf("ui.pw_too_long", &[&crate::harden::SECRET_CAP]));
        }
        if self.pw.is_empty() && self.keyfiles.is_empty() {
            v.push(t("p.need_pw").into());
        }
        v
    }

    pub fn rekey_problems(&self) -> Vec<String> {
        let mut v = self.decrypt_problems();
        if !self.more.is_empty() || self.selected.as_deref().is_some_and(|p| p.is_dir() || crate::volumes::part_info(p).is_some()) {
            v.push(t("batch.rekey").into());
        }
        if self.replacement.needs_save() && !self.new_pw.is_empty() {
            v.push(t("gen.save_first").into());
        }
        let pim = self.pim_of(self.new_custom_pim, self.new_pim);
        new_cred_problems(&mut v, &self.new_pw, &self.new_pw2, pim, &self.new_keyfiles, self.new_kf_only_ack, true);
        v
    }

    // -------------------------------------------------------------- confirmations

    /// B-10: a weak new password needs an explicit confirmation (Cancel is the default).
    pub fn request_encrypt(&mut self) {
        if !self.encrypt_problems().is_empty() {
            return;
        }
        let pim = self.pim_of(self.custom_pim, self.pim);
        let r = new_cred_check(&self.pw, &self.pw2, pim, &self.keyfiles).warnings;
        if r.is_empty() {
            self.confirm_shred(ShredAction::Encrypt);
        } else {
            self.pending = Some(Pending::WeakEncrypt(r));
        }
    }

    pub fn request_rekey(&mut self) {
        if !self.rekey_problems().is_empty() {
            return;
        }
        let pim = self.pim_of(self.new_custom_pim, self.new_pim);
        let r = new_cred_check(&self.new_pw, &self.new_pw2, pim, &self.new_keyfiles).warnings;
        if r.is_empty() {
            self.confirm_shred(ShredAction::Rekey);
        } else {
            self.pending = Some(Pending::WeakRekey(r));
        }
    }

    /// 3.0 §2: before anything is overwritten or deleted, say what may survive (snapshots / VSS,
    /// flash and copy-on-write storage). Jobs that overwrite nothing start right away.
    fn confirm_shred(&mut self, a: ShredAction) {
        let paths: Vec<&Path> = match a {
            ShredAction::Encrypt if self.shred_enabled() => self.items.iter().map(PathBuf::as_path).collect(),
            ShredAction::Rekey => self.selected.iter().map(PathBuf::as_path).collect(),
            ShredAction::Encrypt => return self.start_encrypt(),
        };
        let ex = crate::wipe::exposure(&paths);
        let mut lines = ex.snapshot_lines.clone();
        if ex.not_guaranteed {
            lines.push(t("dlg.shred_flash").into());
        }
        lines.push(t("dlg.shred_body").into());
        self.pending = Some(Pending::Shred(a, lines));
    }

    /// Starts a job after the "protections not in effect" question when needed (3.0.0 §4).
    pub fn gated(&mut self, job: u8) {
        if self.sh.gate(job) {
            self.run_gated(job);
        }
    }

    fn run_gated(&mut self, job: u8) {
        match job {
            GATE_ENCRYPT => self.request_encrypt(),
            GATE_DECRYPT => self.start_decrypt(),
            _ => self.request_rekey(),
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        if let Some(job) = self.sh.gate_dialog(ctx) {
            self.run_gated(job);
        }
        let Some(p) = self.pending.clone() else { return };
        let r = match &p {
            Pending::WeakEncrypt(r) | Pending::WeakRekey(r) => ui::confirm_modal(ctx, "weak", t("dlg.weak_title"), r, t("dlg.weak_use")),
            Pending::Ads(m) => ui::confirm_modal(ctx, "ads", t("dlg.ads_title"), &[m.clone(), t("dlg.ads_body").into()], t("dlg.ads_include")),
            Pending::Multi(n) => ui::choice_modal(ctx, "multi", t("multi.title"), &[tf("multi.body", &[n])], t("multi.bundle"), t("multi.separate")),
            Pending::Shred(a, lines) => {
                let passes = *a == ShredAction::Encrypt || self.sh.set.ui.full_rekey;
                ui::shred_modal(ctx, t("dlg.shred_title"), lines, passes.then_some(&mut self.passes), t("dlg.shred_go"))
            }
        };
        let Some(yes) = r else { return };
        self.pending = None;
        match (p, yes) {
            (Pending::WeakEncrypt(_), true) => self.confirm_shred(ShredAction::Encrypt),
            (Pending::WeakRekey(_), true) => self.confirm_shred(ShredAction::Rekey),
            (Pending::Shred(ShredAction::Encrypt, _), true) => self.start_encrypt(),
            (Pending::Shred(ShredAction::Rekey, _), true) => self.start_rekey(),
            (Pending::Multi(_), b) => self.sh.set.ui.bundle = b,
            (Pending::Ads(_), true) => {
                self.sh.set.ui.include_streams = true;
                self.tab = Tab::Encrypt;
                self.sh.msg(true, t("dlg.ads_reenter"));
            }
            (Pending::Ads(_), false) => self.sh.msg(false, t("dlg.ads_aborted")),
            _ => self.sh.msg(true, t("dlg.cancelled")),
        }
    }
}

impl eframe::App for EncApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ui_frame(ctx);
    }
}

impl EncApp {
    /// One frame of the window (without eframe's `Frame`, so tests can run real frames).
    pub fn ui_frame(&mut self, ctx: &egui::Context) {
        let ev = self.sh.frame(ctx, self.has_secrets());
        if let Some(r) = ev.lock {
            if self.has_secrets() || self.pending.is_some() || self.wipe.confirming() {
                self.clear_secrets();
                // a started secure delete confirmation does not survive a lock (3.1.0 final)
                self.wipe.reset_confirm();
                self.sh.lock_message(r);
            }
        }
        if ev.install && !self.busy() {
            self.clear_secrets();
            self.sh.install_update(ctx);
        }
        if self.form_enabled() && ev.lock.is_none() {
            self.drop_items(ev.dropped);
        }
        if ev.close_requested && self.busy() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.sh.msg(false, t("shell.busy_close"));
        }
        // remembered pass count (3.0.0 §3): only a choice the user made, never below the protected default
        let ui = &mut self.sh.set.ui;
        if self.passes != crate::ui_prefs::passes_floor(ui.enc_passes, self.sh.set.shred_passes) {
            ui.enc_passes = Some(self.passes);
        }
        self.poll_job();
        self.poll_wipe();
        if self.busy() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        crate::enc_views::frame(self, ctx);
        self.dialogs(ctx);
        self.wipe_dialogs(ctx);
        crate::shell::end_frame(ctx);
    }
}
