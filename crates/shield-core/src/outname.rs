//! Default output names for new containers (GUI and console use the same rules).

use crate::settings::Naming;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Output next to `src`: "name.ext.shd" or "name.shd" (Settings), "(2)", "(3)"... when taken.
pub fn default_output(src: &Path, naming: Naming) -> Option<PathBuf> {
    free_output(src.parent()?, &base_name(src, naming)?)
}

fn base_name(src: &Path, naming: Naming) -> Option<String> {
    let full = src.file_name()?.to_string_lossy().into_owned();
    Some(match (naming, src.is_dir()) {
        (Naming::Replace, false) => src.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or(full),
        _ => full,
    })
}

fn candidate(dir: &Path, base: &str, i: u32) -> PathBuf {
    if i == 1 { dir.join(format!("{base}.shd")) } else { dir.join(format!("{base} ({i}).shd")) }
}

/// The first "base.shd", "base (2).shd", ... in `dir` that does not exist (not even as a link).
pub fn free_output(dir: &Path, base: &str) -> Option<PathBuf> {
    for i in 1..10_000 {
        let p = candidate(dir, base, i);
        if missing(&p)? && missing(&crate::volumes::first(&p))? {
            return Some(p);
        }
    }
    None
}

fn missing(p: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => Some(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(true),
        // Retrying 9,999 names cannot resolve a permissions or invalid path error.
        Err(_) => None,
    }
}

/// Plan the complete batch before creating files. Different folders can contain
/// equal names, and replacing extensions can collapse two names to one stem.
/// The engine still creates each output exclusively at the time of writing.
pub fn separate_outputs(items: &[PathBuf], destination: Option<&Path>, naming: Naming) -> Option<Vec<PathBuf>> {
    let mut directories = HashMap::new();
    let mut used = HashSet::new();
    let mut next = HashMap::new();
    let mut outputs = Vec::with_capacity(items.len());
    for src in items {
        let dir = destination.or_else(|| src.parent())?;
        let real = directories.entry(dir).or_insert_with(|| {
            let d = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
            d.canonicalize().unwrap_or_else(|_| d.to_path_buf())
        });
        let base = base_name(src, naming)?;
        let index = next.entry((real.clone(), base.clone())).or_insert(1);
        loop {
            if *index >= 10_000 {
                return None;
            }
            let p = candidate(dir, &base, *index);
            *index += 1;
            let name = p.file_name()?.to_str()?;
            let key = real.join(name.to_lowercase());
            if used.insert(key) && missing(&p)? && missing(&crate::volumes::first(&p))? {
                outputs.push(p);
                break;
            }
        }
    }
    Some(outputs)
}

/// One container for several items: next to the first item, named after its folder.
pub fn bundle_output(items: &[PathBuf]) -> Option<PathBuf> {
    let dir = items.first()?.parent()?;
    let base = dir.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| "Shield".into());
    free_output(dir, &base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_reserves_names_and_uses_the_source_type() {
        let dir = std::env::temp_dir().join(format!("shield_batch_{}", crate::entropy::rand_hex().unwrap()));
        let folder = dir.join("source").join("notes.v1");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(dir.join("photo.shd"), b"keep").unwrap();
        let items = [dir.join("A/photo.jpg"), dir.join("B/photo.png"), dir.join("photo (2).jpg"), folder];
        let names = separate_outputs(&items, Some(&dir), Naming::Replace).unwrap();
        assert_eq!(names, ["photo (2).shd", "photo (3).shd", "photo (2) (2).shd", "notes.v1.shd"].map(|n| dir.join(n)));
        assert_eq!(std::fs::read(dir.join("photo.shd")).unwrap(), b"keep");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
