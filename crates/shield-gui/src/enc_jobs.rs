//! Jobs of the encryption window (worker threads; the UI only polls).

use crate::crypto::Cred;
use crate::enc_app::{bundle_output, default_output, EncApp};
use crate::engine::*;
use crate::i18n::t;
use crate::keyfile::keyfile_opt;
use crate::progress::*;
use crate::wipe;
use std::path::PathBuf;

impl EncApp {
    fn enc_opts(&self, split_bytes: Option<u64>) -> Opts {
        Opts {
            split_bytes,
            serpent: self.serpent,
            shred_src: self.shred_enabled(),
            passes: self.passes,
            wipe_free_after: self.shred_enabled() && self.sh.set.ui.wipe_free_after,
            strength: self.sh.set.strength,
            keyfiles: self.keyfiles.clone(),
            streams: if self.sh.set.ui.include_streams { StreamPolicy::Include } else { StreamPolicy::Ask },
        }
    }

    /// Where the container(s) go: one path per job (bundled or a single item) or one per item.
    pub(crate) fn outputs(&mut self) -> Option<Vec<(Vec<PathBuf>, PathBuf)>> {
        let items = &self.items;
        let together = items.len() == 1 || self.sh.set.ui.bundle;
        let auto = if items.len() == 1 { default_output(&items[0], self.sh.set.naming) } else { bundle_output(items) };
        if together {
            let dst = if self.sh.set.ui.choose_dest || auto.is_none() {
                let name = auto.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Shield.shd".into());
                let mut d = rfd::FileDialog::new().set_title(t("dlg.save_shd")).set_file_name(name);
                if let Some(p) = items[0].parent() {
                    d = d.set_directory(p);
                }
                d.save_file()?
            } else {
                auto?
            };
            return Some(vec![(items.clone(), dst)]);
        }
        let dir = if self.sh.set.ui.choose_dest { Some(rfd::FileDialog::new().set_title(t("dlg.out_folder")).pick_folder()?) } else { None };
        let Some(paths) = crate::outname::separate_outputs(items, dir.as_deref(), self.sh.set.naming) else {
            self.sh.msg(false, t("eng.no_name"));
            return None;
        };
        Some(items.iter().cloned().map(|p| vec![p]).zip(paths).collect())
    }

    pub fn start_encrypt(&mut self) {
        if self.busy() || !self.encrypt_problems().is_empty() {
            return;
        }
        let split = match self.split_size() {
            Ok(v) => v,
            Err(e) => return self.sh.msg(false, e),
        };
        let recursive = self.recursive;
        let mut jobs = if recursive {
            Vec::new()
        } else {
            let Some(jobs) = self.outputs() else { return };
            jobs
        };
        let directory = if recursive && self.sh.set.ui.choose_dest {
            let Some(p) = rfd::FileDialog::new().set_title(t("dlg.out_folder")).pick_folder() else { return };
            Some(p)
        } else {
            None
        };
        let roots = self.items.clone();
        let naming = self.sh.set.naming;
        let pw = match self.pw.take() {
            Ok(p) => p,
            Err(x) => return self.sh.msg(false, x),
        };
        self.pw2.clear();
        self.generator.reset();
        let opts = self.enc_opts(split);
        let kfs = self.keyfiles.clone();
        let pim = self.pim_of(self.custom_pim, self.pim);
        let mut stages = vec![ST_SCAN];
        if opts.shred_src {
            stages.push(ST_ADS);
        }
        stages.extend([ST_COMPRESS, ST_ENCRYPT, ST_VERIFY]);
        if opts.shred_src {
            stages.push(ST_SHRED);
            if opts.wipe_free_after {
                stages.push(ST_WIPE_FREE);
            }
            stages.push(ST_TRIM);
        }
        self.kf_only_ack = false;
        self.shred_ack = false;
        self.spawn(t("job.encrypt"), stages, move |log| {
            let c = Cred { pw, kf: keyfile_opt(&kfs)?, pim };
            for path in &roots {
                check_cancel()?;
                if std::fs::symlink_metadata(path).is_err() {
                    return Err(crate::i18n::tf("multi.missing", &[&path.display()]));
                }
            }
            if recursive {
                crate::keyfile::check_overlap(&kfs, &roots.iter().map(PathBuf::as_path).collect::<Vec<_>>())?;
                let files = crate::batch::collect(&roots, true, true)?;
                let dst = crate::outname::separate_outputs(&files, directory.as_deref(), naming).ok_or(t("eng.no_name"))?;
                jobs = files.into_iter().map(|p| vec![p]).zip(dst).collect();
            }
            if jobs.len() == 1 {
                if recursive {
                    crate::batch::check_file(&jobs[0].0[0])?;
                }
                return do_encrypt_many(&jobs[0].0, &jobs[0].1, &c, &opts);
            }
            // one container per item: go on after a failure, report every item
            let (mut ok, mut fails) = (0usize, Vec::new());
            for (index, (srcs, dst)) in jobs.iter().enumerate() {
                set_batch(index + 1, jobs.len());
                if cancelled() {
                    fails.push(cancelled_msg());
                    break;
                }
                let ready = if recursive { crate::batch::check_file(&srcs[0]) } else { Ok(()) };
                let result = ready.and_then(|()| do_encrypt_many(srcs, dst, &c, &opts));
                log.record(dst, &result);
                match result {
                    Ok(_) => ok += 1,
                    Err(e) => {
                        let stop = is_cancel(&e);
                        fails.push(format!("{}: {e}", crate::archive::display_name(&srcs[0].display().to_string())));
                        if stop {
                            break;
                        }
                    }
                }
            }
            crate::batch::finish(jobs.len(), ok, fails)
        });
    }

    pub fn start_decrypt(&mut self) {
        if self.busy() || !self.decrypt_problems().is_empty() {
            return;
        }
        let roots: Vec<_> = self.selected.iter().chain(&self.more).cloned().collect();
        let recursive = self.dec_tree;
        let check = self.check_only;
        let outdir = if self.sh.set.ui.choose_dest && !check {
            let Some(p) = rfd::FileDialog::new().set_title(t("dlg.out_folder")).pick_folder() else { return };
            Some(p)
        } else {
            None
        };
        let pw = match self.pw.take() {
            Ok(p) => p,
            Err(x) => return self.sh.msg(false, x),
        };
        let kfs = self.keyfiles.clone();
        let pim = self.pim_of(self.custom_pim, self.pim);
        let d = DecOpts { strict_motw: self.sh.set.strict_motw };
        let stages = if check { vec![ST_SCAN, ST_CHECK] } else { vec![ST_SCAN, ST_DECRYPT, ST_EXTRACT] };
        self.spawn(if check { t("batch.check_btn") } else { t("job.decrypt") }, stages, move |log| {
            let c = Cred { pw, kf: keyfile_opt(&kfs)?, pim };
            let files = crate::batch::collect(&roots, recursive, false)?;
            let mut failures = Vec::new();
            let mut completed = 0;
            for (index, p) in files.iter().enumerate() {
                set_batch(index + 1, files.len());
                check_cancel()?;
                let result = if check {
                    crate::volumes::verify(p, &c)
                } else {
                    let dir = outdir.clone().unwrap_or_else(|| parent_dir(p));
                    do_decrypt(p, &dir, &c, d)
                };
                if files.len() == 1 {
                    return result;
                }
                log.record(p, &result);
                match result {
                    Ok(_) => completed += 1,
                    Err(e) => {
                        failures.push(format!("{}: {e}", crate::archive::display_name(&p.display().to_string())));
                        // Avoid repeated costly KDF attempts on a wrong password.
                        break;
                    }
                }
            }
            crate::batch::finish(files.len(), completed, failures)
        });
    }

    pub fn start_rekey(&mut self) {
        if self.busy() || !self.rekey_problems().is_empty() {
            return;
        }
        let Some(src) = self.selected.clone() else { return };
        let (old_pw, new_pw) = match (self.pw.take(), self.new_pw.take()) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(x), _) | (_, Err(x)) => return self.sh.msg(false, x),
        };
        self.replacement.reset();
        self.new_pw2.clear();
        let (okf, nkf) = (self.keyfiles.clone(), self.new_keyfiles.clone());
        let (opim, npim) = (self.pim_of(self.custom_pim, self.pim), self.pim_of(self.new_custom_pim, self.new_pim));
        let (full, passes) = (self.sh.set.ui.full_rekey, self.passes);
        self.new_kf_only_ack = false;
        let (title, stages) = if full {
            (t("job.full_rekey"), vec![ST_DECRYPT, ST_ENCRYPT, ST_VERIFY, ST_REPLACE, ST_SHRED, ST_TRIM])
        } else {
            (t("job.change_pw"), vec![ST_REWRAP])
        };
        self.spawn(title, stages, move |_| {
            crate::keyfile::check_overlap(&nkf, &[&src])?;
            let old = Cred { pw: old_pw, kf: keyfile_opt(&okf)?, pim: opim };
            let new = Cred { pw: new_pw, kf: keyfile_opt(&nkf)?, pim: npim };
            if full { do_full_rekey(&src, &old, &new, passes) } else { do_change_password(&src, &old, &new) }
        });
    }

    pub fn start_trim(&mut self) {
        let Some(d) = self.disk_drive.clone() else {
            return self.sh.msg(false, t("p.pick_drive"));
        };
        self.spawn("TRIM", vec![ST_TRIM], move |_| {
            set_stage(ST_TRIM);
            match wipe::trim(&d) {
                (true, m) => Ok(m),
                (false, m) => Err(m),
            }
        });
    }

    pub fn start_wipe_free(&mut self) {
        let Some(d) = self.disk_drive.clone() else {
            return self.sh.msg(false, t("p.pick_drive"));
        };
        let trim = self.sh.set.ui.disk_trim_after_wipe;
        let mut stages = vec![ST_WIPE_FREE];
        if trim {
            stages.push(ST_TRIM);
        }
        self.spawn(t("job.wipe_free"), stages, move |_| {
            set_stage(ST_WIPE_FREE);
            let mut m = wipe::wipe_free_space(&d)?;
            if trim {
                set_stage(ST_TRIM);
                m += &format!(" \u{00B7} {}", wipe::trim(&d).1);
            }
            Ok(m)
        });
    }
}
