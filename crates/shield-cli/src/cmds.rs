//! Container commands. Each one asks for the credentials itself (never cached between
//! commands) and asks before anything is overwritten or deleted, with the same snapshot / storage
//! warnings as the windows (3.0 §2). `--yes` answers the questions; the warnings still print.

use crate::compress::Strength;
use crate::container;
use crate::cred::Ctx;
use crate::engine::{self, DecOpts, Opts, StreamPolicy};
use crate::i18n::{t, tf};
use crate::outname::{bundle_output, default_output};
use crate::wipe::{self, Passes};
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

type R = Result<(), String>;

pub(crate) fn passes(cx: &Ctx) -> Result<Passes, String> {
    match cx.a.val("passes") {
        None => Ok(cx.set.shred_passes),
        Some("3") => Ok(Passes::Three),
        Some("7") => Ok(Passes::Seven),
        Some(x) => Err(tf("cli.bad_passes", &[&x])),
    }
}

fn strength(cx: &Ctx) -> Result<Strength, String> {
    match cx.a.val("strength") {
        None | Some("auto") => Ok(Strength::Auto),
        Some("fast") => Ok(Strength::Fast),
        Some("balanced") => Ok(Strength::Balanced),
        Some("max") => Ok(Strength::Max),
        Some(x) => Err(tf("cli.bad_strength", &[&x])),
    }
}

fn paths(v: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![];
    for p in v.iter().map(PathBuf::from) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// At most this many originals are named before a shred question (3.1.0 #5).
pub const SHRED_LIST_MAX: usize = 20;

/// "will be overwritten and deleted:" + up to `SHRED_LIST_MAX` paths + "... and N more".
pub fn shred_target_lines(targets: &[&Path]) -> Vec<String> {
    let mut lines = vec![tf("cli.shred_targets", &[&targets.len()])];
    for p in targets.iter().take(SHRED_LIST_MAX) {
        lines.push(format!("  {}", crate::archive::display_name(&p.display().to_string())));
    }
    if targets.len() > SHRED_LIST_MAX {
        lines.push(format!("  {}", tf("cli.shred_more", &[&(targets.len() - SHRED_LIST_MAX)])));
    }
    lines
}

/// Snapshot / storage warnings, then the question. Asked every time something is overwritten.
/// The targets are always printed (also with --yes); without a terminal and without --yes the
/// question is refused (`Out::confirm`).
fn confirm_shred(cx: &Ctx, targets: &[&Path], p: Option<Passes>) -> R {
    let ex = wipe::exposure(targets);
    let mut lines = shred_target_lines(targets);
    lines.extend(ex.snapshot_lines);
    if ex.not_guaranteed {
        lines.push(t("dlg.shred_flash").into());
    }
    if let Some(p) = p {
        lines.push(tf("cli.passes_used", &[&if p == Passes::Three { 3 } else { 7 }]));
    }
    lines.push(t("v.passes_hint").into());
    if cx.o.confirm(&lines, t("dlg.shred_body"))? {
        Ok(())
    } else {
        Err(crate::progress::cancelled_msg())
    }
}

fn run<T>(cx: &Ctx, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    // 3.1.0 #12: temporary files that could not be removed are named in the error
    crate::progress::with_cleanup_warnings(crate::out::with_progress(&cx.o, f))
}

pub fn generate(cx: &Ctx) -> R {
    use std::io::{IsTerminal, Write};
    if cx.o.json || cx.o.quiet || !std::io::stdout().is_terminal() {
        return Err(t("gen.tty").into());
    }
    if !cx.set.allow_reveal {
        return Err(t("gen.off").into());
    }
    let sets = cx.a.val("sets").unwrap_or("ulds");
    if sets.bytes().any(|b| !b"ulds".contains(&b)) {
        return Err(t("gen.invalid").into());
    }
    let opts = crate::generator::Options {
        length: cx.a.val("length").unwrap_or("24").parse().map_err(|_| t("gen.invalid"))?,
        upper: sets.contains('u'),
        lower: sets.contains('l'),
        digits: sets.contains('d'),
        symbols: sets.contains('s'),
        distinct: !cx.a.has("similar"),
    };
    let password = opts.generate()?;
    writeln!(std::io::stdout().lock(), "{}", password.as_str()).map_err(crate::progress::e)
}

pub fn encrypt(cx: &mut Ctx) -> R {
    let roots = paths(&cx.a.items);
    let recursive = cx.a.has("recursive");
    let split_bytes = cx.a.val("split").map(crate::volumes::parse_size).transpose()?;
    if (recursive || split_bytes.is_some()) && (cx.a.has("shred") || cx.a.has("wipe-free")) {
        return Err(t("batch.keep").into());
    }
    let items = if recursive {
        run(cx, || crate::batch::collect(&roots, true, true))?
    } else {
        roots.clone()
    };
    if let Some(m) = items.iter().find(|p| std::fs::symlink_metadata(p).is_err()) {
        return Err(tf("multi.missing", &[&m.display()]));
    }
    let separate = recursive || cx.a.has("separate");
    let outs: Vec<PathBuf> = match (cx.a.val("output"), separate) {
        (Some(o), false) => vec![PathBuf::from(o)],
        (dir, true) => {
            if let Some(d) = dir.filter(|d| !Path::new(d).is_dir()) {
                return Err(tf("cli.need_output_dir", &[&crate::archive::display_name(d)]));
            }
            crate::outname::separate_outputs(&items, dir.map(Path::new), cx.set.naming).ok_or(t("eng.no_name"))?
        }
        (None, false) if items.len() == 1 => vec![default_output(&items[0], cx.set.naming).ok_or(t("eng.no_name"))?],
        (None, false) => vec![bundle_output(&items).ok_or(t("eng.no_name"))?],
    };
    let shred = cx.a.has("shred");
    let p = passes(cx)?;
    let mut o = Opts {
        split_bytes,
        serpent: cx.a.has("serpent"),
        shred_src: shred,
        passes: p,
        wipe_free_after: cx.a.has("wipe-free"),
        strength: strength(cx)?,
        keyfiles: vec![],
        streams: if cx.a.has("include-streams") { StreamPolicy::Include } else { StreamPolicy::Ask },
    };
    if shred {
        confirm_shred(cx, &items.iter().map(PathBuf::as_path).collect::<Vec<_>>(), Some(p))?;
    }
    if let Some(size) = split_bytes {
        for dst in &outs {
            crate::volumes::validate(dst, size)?;
        }
    }
    let s = cx.create(false)?;
    if recursive {
        crate::keyfile::check_overlap(&s.keyfiles, &roots.iter().map(PathBuf::as_path).collect::<Vec<_>>())?;
    }
    o.keyfiles = s.keyfiles.clone();
    let mut done = vec![];
    let mut messages = Vec::new();
    let jobs: Vec<(Vec<PathBuf>, PathBuf)> = if separate { items.iter().cloned().map(|i| vec![i]).zip(outs).collect() } else { vec![(items.clone(), outs[0].clone())] };
    for (src, dst) in jobs {
        let r = run(cx, || {
            if recursive {
                crate::batch::check_file(&src[0])?;
            }
            engine::do_encrypt_many(&src, &dst, &s.cred(), &o)
        });
        match r {
            Ok(m) => {
                cx.o.info(&m);
                if cx.o.json {
                    messages.push(m);
                }
                let output = if split_bytes.is_some() { crate::volumes::first(&dst) } else { dst };
                done.push(output.display().to_string());
            }
            Err(e) => {
                let mut lines = vec![];
                if !done.is_empty() {
                    lines.push(tf("multi.done", &[&done.len(), &items.len()]));
                    lines.push(tf("cli.encrypted", &[&done.join(", ")]));
                    lines.extend(messages);
                }
                if crate::i18n::has_code(&e, engine::C_ADS) {
                    lines.push(t("cli.ads_hint").into());
                }
                // The machine error code must remain at the end for exit_for().
                lines.push(e);
                return Err(lines.join("\n"));
            }
        }
    }
    cx.o.result(&tf("cli.encrypted", &[&done.join(", ")]), json!({ "containers": done, "messages": messages }));
    Ok(())
}

pub fn decrypt(cx: &mut Ctx) -> R {
    let check = cx.a.has("check");
    let dir = cx.a.val("output").map(PathBuf::from);
    if check && dir.is_some() {
        return Err(t("cli.o_check_only").into());
    }
    if let Some(p) = dir.as_ref().filter(|p| !p.is_dir()) {
        return Err(tf("cli.need_output_dir", &[&p.display()]));
    }
    let inputs = run(cx, || crate::batch::collect(&paths(&cx.a.items), cx.a.has("recursive"), false))?;
    let s = cx.existing()?;
    let mut completed = Vec::new();
    let mut messages = Vec::new();
    for src in &inputs {
        let outdir = dir.clone().unwrap_or_else(|| engine::parent_dir(src));
        let r = run(cx, || {
            if check {
                crate::volumes::verify(src, &s.cred()).map(|m| (src.clone(), m))
            } else {
                engine::do_decrypt_with_path(src, &outdir, &s.cred(), DecOpts { strict_motw: cx.set.strict_motw })
            }
        });
        let (path, msg) = r.map_err(|err| {
            if inputs.len() == 1 { err } else {
                let prior = if messages.is_empty() { String::new() } else { format!("{}\n", messages.join("\n")) };
                format!("{prior}{} · {}\n{}: {err}", tf("multi.done", &[&completed.len(), &inputs.len()]), t("batch.saved"), crate::archive::display_name(&src.display().to_string()))
            }
        })?;
        if inputs.len() == 1 {
            let data = if check { json!({ "verified": [path] }) } else { json!({ "output": outdir.display().to_string(), "path": path.display().to_string() }) };
            cx.o.result(&msg, data);
            return Ok(());
        }
        cx.o.info(&msg);
        if cx.o.json {
            messages.push(msg);
        }
        completed.push(path.display().to_string());
    }
    let data = if check { json!({ "verified": completed, "messages": messages }) } else { json!({ "paths": completed, "messages": messages }) };
    cx.o.result(&tf("multi.done", &[&completed.len(), &inputs.len()]), data);
    Ok(())
}

pub fn list(cx: &mut Ctx) -> R {
    let src = PathBuf::from(&cx.a.items[0]);
    let s = cx.existing()?;
    let opened = run(cx, || container::open(&src, s.cred()))?;
    let (entries, total, version) = (opened.entries, opened.total, opened.meta.version);
    let suite = opened.meta.suite()?.name();
    if cx.o.json {
        let e: Vec<_> = entries
            .iter()
            .map(|e| json!({ "name": e.name.as_str(), "dir": e.is_dir, "size": e.size, "mtime": e.mtime.and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()) }))
            .collect();
        cx.o.result("", json!({ "entries": e, "total": total, "format": version, "cipher": suite }));
    } else {
        for e in &entries {
            let size = if e.is_dir { "-".to_string() } else { crate::ui_fmt::human(e.size) };
            // the listing is the result: printed also with --quiet
            // 3.1.0 #4: direction-control characters printed as <U+202E> (the JSON keeps the real name)
            println!("{size:>10}  {}{}", crate::archive::display_name(e.name.as_str()), if e.is_dir { "/" } else { "" });
        }
        cx.o.info(&format!("Shield v{version} · {suite}"));
        cx.o.info(&tf("cli.list_total", &[&entries.len(), &crate::ui_fmt::human(total)]));
    }
    Ok(())
}

pub fn add(cx: &mut Ctx) -> R {
    let target = PathBuf::from(&cx.a.items[0]);
    let adds = paths(&cx.a.items[1..]);
    if let Some(m) = adds.iter().find(|p| std::fs::symlink_metadata(p).is_err()) {
        return Err(tf("multi.missing", &[&m.display()]));
    }
    let prefix = cx.a.val("into").unwrap_or("").trim_matches(['/', '\\']).replace('\\', "/");
    let p = passes(cx)?;
    let shred = cx.a.has("shred");
    let mut targets = vec![target.as_path()];
    if shred {
        targets.extend(adds.iter().map(PathBuf::as_path));
    }
    confirm_shred(cx, &targets, Some(p))?;
    let s = cx.existing()?;
    let mut o = run(cx, || container::open(&target, s.cred()))?;
    let clash = container::conflicts(&o, &adds, &prefix);
    if !clash.is_empty() && !cx.a.has("overwrite") {
        return Err(tf("cli.conflicts", &[&clash.join(", ")]));
    }
    let ao = container::AddOpts { overwrite: cx.a.has("overwrite"), shred_src: shred, passes: p, strength: strength(cx)?, keyfiles: s.keyfiles.clone() };
    let m = run(cx, || container::add_files(&mut o, s.cred(), &adds, &prefix, &ao))?;
    cx.o.result(&m, json!({ "container": target.display().to_string(), "added": adds.len() }));
    Ok(())
}

pub fn remove(cx: &mut Ctx) -> R {
    let target = PathBuf::from(&cx.a.items[0]);
    let want: Vec<String> = cx.a.items[1..].iter().map(|n| n.trim_matches(['/', '\\']).replace('\\', "/")).collect();
    let p = passes(cx)?;
    confirm_shred(cx, &[target.as_path()], Some(p))?;
    let s = cx.existing()?;
    let mut o = run(cx, || container::open(&target, s.cred()))?;
    let have: HashSet<&str> = o.entries.iter().map(|e| e.name.as_str()).collect();
    if let Some(m) = want.iter().find(|w| !have.contains(w.as_str())) {
        return Err(tf("cli.not_in_container", &[m]));
    }
    let sel: HashSet<String> = want.into_iter().collect();
    let st = strength(cx)?;
    let m = run(cx, || container::remove_entries(&mut o, s.cred(), &sel, st, p))?;
    cx.o.result(&m, json!({ "container": target.display().to_string(), "removed": sel.len() }));
    Ok(())
}

pub fn change_password(cx: &mut Ctx) -> R {
    let target = PathBuf::from(&cx.a.items[0]);
    let old = cx.existing()?;
    let new = cx.create(true)?;
    crate::keyfile::check_overlap(&new.keyfiles, &[&target])?;
    let m = run(cx, || crate::rekey::do_change_password(&target, &old.cred(), &new.cred()))?;
    cx.o.result(&m, json!({ "container": target.display().to_string() }));
    Ok(())
}

pub fn rekey(cx: &mut Ctx) -> R {
    let target = PathBuf::from(&cx.a.items[0]);
    let p = passes(cx)?;
    confirm_shred(cx, &[target.as_path()], Some(p))?;
    let old = cx.existing()?;
    let new = cx.create(true)?;
    crate::keyfile::check_overlap(&new.keyfiles, &[&target])?;
    let m = run(cx, || crate::rekey::do_full_rekey(&target, &old.cred(), &new.cred(), p))?;
    cx.o.result(&m, json!({ "container": target.display().to_string() }));
    Ok(())
}
