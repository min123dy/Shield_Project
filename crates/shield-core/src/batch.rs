//! Explicit, non-destructive batch selection. Finish scanning all roots before
//! opening any output. Folder traversal uses the same held-directory checks as packing.
use crate::i18n::{t, tf};
use crate::manifest::Manifest;
use crate::progress::*;
use crate::{sysinfo, volumes};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

pub fn container_name(p: &Path) -> bool {
    volumes::is_base(p) || volumes::part_info(p).is_some()
}

pub fn collect(roots: &[PathBuf], recursive: bool, encrypt: bool) -> R<Vec<PathBuf>> {
    set_stage(ST_SCAN);
    let mut seen = HashSet::new();
    let mut jobs = Vec::new();
    let mut m = Manifest::default();
    let mut add = |path: PathBuf| -> R<()> {
        let identity = volumes::part_info(&path).map(|(base, _)| volumes::first(&base)).unwrap_or_else(|| path.clone());
        let parent = crate::engine::parent_dir(&identity).canonicalize().map_err(e)?;
        let key = parent.join(identity.file_name().ok_or(t("eng.no_name"))?);
        if seen.insert(sysinfo::path_key(&key)) {
            jobs.push(path);
        }
        Ok(())
    };
    for p in roots {
        check_cancel()?;
        let md = fs::symlink_metadata(p).map_err(|_| tf("multi.missing", &[&p.display()]))?;
        if sysinfo::is_reparse(&md) || md.is_symlink() {
            return Err(tf("batch.unsupported", &[&p.display()]));
        }
        if md.is_dir() {
            if !recursive {
                return Err(t("batch.need_recursive").into());
            }
            let start = m.files.len();
            Manifest::scan(p, "", &mut m)?;
            m.files[start..].sort_by(|a, b| a.path.cmp(&b.path));
            for rec in &m.files[start..] {
                check_cancel()?;
                if container_name(&rec.path) != encrypt {
                    add(rec.path.clone())?;
                }
            }
        } else if md.is_file() && !(encrypt && container_name(p)) {
            add(p.clone())?;
        } else {
            return Err(tf("batch.unsupported", &[&p.display()]));
        }
    }
    if jobs.is_empty() {
        return Err(t("batch.empty").into());
    }
    Ok(jobs)
}

pub fn check_file(p: &Path) -> R<()> {
    let md = fs::symlink_metadata(p).map_err(e)?;
    if !md.is_file() || md.is_symlink() || sysinfo::is_reparse(&md) {
        return Err(tf("batch.unsupported", &[&p.display()]));
    }
    Ok(())
}

/// Report completed jobs even if an item failed. Never log credentials.
pub fn finish(total: usize, done: usize, failures: Vec<String>) -> R<String> {
    let summary = tf("multi.done", &[&done, &total]);
    if failures.is_empty() {
        Ok(summary)
    } else {
        Err(format!("{summary}\n{}", failures.join("\n")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_inputs_and_volumes_are_selected_once() {
        let dir = crate::engine::tests_support::tmpdir();
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        for n in ["a.txt", "one.shd", "two.SHD.000001", "two.SHD.000002"] {
            fs::write(sub.join(n), b"fixture").unwrap();
        }
        let roots = [dir.clone(), sub.clone()];
        assert_eq!(collect(&roots, true, true).unwrap(), [sub.join("a.txt")]);
        assert_eq!(collect(&roots, true, false).unwrap(), [sub.join("one.shd"), sub.join("two.SHD.000001")]);
        assert!(collect(&roots, false, false).is_err());
        assert!(collect(&[sub.join("one.shd")], true, true).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
