//! GUI behaviour added in 3.0: multi-item encryption, shred confirmations, settings categories.

use crate::enc_app::{bundle_output, EncApp, Pending, ShredAction, Tab};
use crate::settings::{Category, Settings};
use crate::Start;
use eframe::egui;
use std::path::PathBuf;

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("shield_gv3_{}", crate::entropy::rand_hex().unwrap())).join("Reports");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn draw(a: &mut EncApp, frames: usize) {
    let ctx = egui::Context::default();
    crate::theme::apply(&ctx, &a.sh.set);
    for _ in 0..frames {
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1040.0, 700.0))), ..Default::default() };
        let _ = ctx.run(input, |ctx| crate::enc_views::frame(a, ctx));
    }
}

#[test]
fn update_check_sits_left_of_the_manager_at_multiple_widths() {
    let ctx = egui::Context::default();
    crate::theme::load_fonts(&ctx);
    let mut a = EncApp::new(Settings::default(), Start::Default);
    crate::theme::apply(&ctx, &a.sh.set);
    for width in [1040.0, 800.0, 590.0, 420.0] {
        for _ in 0..3 {
            let screen_rect = Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 560.0)));
            let _ = ctx.run(egui::RawInput { screen_rect, ..Default::default() }, |ctx| crate::enc_views::frame(&mut a, ctx));
        }
        let (update, manager): (egui::Rect, egui::Rect) = ctx.data(|d| d.get_temp(egui::Id::new("top_actions"))).unwrap();
        assert!(update.left() > 0.0 && update.right() < manager.left() && manager.right() <= width);
        assert!((manager.top() - update.top()).abs() < 1.0);
        assert!(update.top() < 32.0);
        let tabs: Vec<(String, egui::Rect)> = ctx.data(|d| d.get_temp(egui::Id::new("tab_bounds"))).unwrap();
        assert_eq!(tabs.len(), 8);
        for pair in tabs.windows(2) {
            let (first, next) = (pair[0].1, pair[1].1);
            assert!(first.bottom() <= next.top() || first.right() < next.left(), "{width} {pair:?}");
        }
        for (_, rect) in tabs {
            assert!(rect.left() >= 0.0 && !rect.intersects(update) && !rect.intersects(manager), "{width} {rect:?}");
        }
    }
}

#[test]
fn explicit_decryption_keeps_all_paths_including_renamed_files() {
    let mut app = EncApp::new(Settings::default(), Start::decrypt(vec!["renamed.bin".into(), "second.shd".into(), "second.shd".into()]));
    assert_eq!(app.tab, Tab::Decrypt);
    assert_eq!(app.selected, Some("renamed.bin".into()));
    assert_eq!(app.more, vec![PathBuf::from("second.shd")]);
    assert!(app.items.is_empty());
    app.add_items((0..4_000).map(|i| PathBuf::from(format!("{i}.shd"))).collect(), true);
    draw(&mut app, 2);
    assert_eq!(app.more.len(), 4_001);
}

#[test]
fn locked_encryption_defaults_survive_reset_and_dont_force_removal() {
    let set = Settings { protect_encryption: true, default_pim: 26, keyfile_kib: 45, shred_default: true, ..Settings::default() };
    let mut app = EncApp::new(set, Start::Settings);
    app.sh.set_cat = Category::Encryption;
    assert!(app.sh.encryption_locked());
    app.sh.reset_preferences(Some(Category::Encryption));
    app.sh.reset_preferences(None);
    assert!(app.sh.set.protect_encryption && app.sh.set.shred_default);
    assert_eq!((app.sh.set.default_pim, app.sh.set.keyfile_kib), (26, 45));
    app.keep_original = true;
    assert!(!app.shred_enabled());
    assert!(app.sh.set.shred_default);
    draw(&mut app, 2);
}

#[test]
fn completed_batch_items_keep_diagnostics_until_lock() {
    let mut app = EncApp::new(Settings::default(), Start::Default);
    let path = std::path::Path::new("sample.shd");
    app.batch_results.record(path, &Ok("completed with warnings".into()));
    app.batch_results.record(path, &Err("interrupted".into()));
    assert!(app.batch_results.entries()[0].contains("completed with warnings"));
    assert!(app.batch_results.entries()[1].contains("interrupted"));
    app.show_results = true;
    draw(&mut app, 2);
    app.clear_secrets();
    assert!(app.batch_results.entries().is_empty());
    assert!(!app.show_results);
}

#[test]
fn explorer_multi_selection_defaults_to_one_container_without_a_prompt() {
    let d = tmpdir();
    let (f1, f2) = (d.join("a.txt"), d.join("b.txt"));
    std::fs::write(&f1, b"1").unwrap();
    std::fs::write(&f2, b"2").unwrap();
    let mut a = EncApp::new(Settings::default(), Start::Encrypt { items: vec![f1.clone(), f2.clone(), f1.clone()], dropped: 0 });
    draw(&mut a, 2);
    assert_eq!(a.items, vec![f1.clone(), f2.clone()], "duplicates are dropped");
    assert!(a.form_enabled() && a.sh.set.ui.bundle && !a.recursive);
    assert_eq!(a.tab, Tab::Encrypt);
    // one container named after the folder, next to the items
    assert_eq!(bundle_output(&a.items).unwrap(), d.join("Reports.shd"));
    std::fs::write(d.join("Reports.shd"), b"taken").unwrap();
    assert_eq!(bundle_output(&a.items).unwrap(), d.join("Reports (2).shd"));
    let _ = std::fs::remove_dir_all(d.parent().unwrap());
}

#[test]
fn unusable_selection_items_are_reported_in_the_encrypt_window() {
    // review F: the spool's dropped count reaches the window instead of being lost
    let a = EncApp::new(Settings::default(), Start::Encrypt { items: vec![], dropped: 3 });
    assert!(!a.sh.ok && a.sh.status.contains('3'), "{}", a.sh.status);
    let b = EncApp::new(Settings::default(), Start::Encrypt { items: vec![], dropped: 0 });
    assert!(b.sh.status.is_empty(), "{}", b.sh.status);
}

#[test]
fn a_container_goes_to_decryption_and_other_items_to_the_list() {
    let d = tmpdir();
    let shd = d.join("x.shd");
    std::fs::write(&shd, b"not really").unwrap();
    let mut a = EncApp::new(Settings::default(), Start::Default);
    a.select(shd.clone());
    assert_eq!((a.tab, a.selected.clone()), (Tab::Decrypt, Some(shd)));
    a.tab = Tab::Encrypt;
    a.select(d.clone());
    assert_eq!(a.items, vec![d.clone()]);
    assert!(a.pending.is_none(), "a single item needs no question");
    let _ = std::fs::remove_dir_all(d.parent().unwrap());
}

#[test]
fn every_tab_and_settings_category_draws() {
    let mut a = EncApp::new(Settings::default(), Start::Default);
    for tab in [Tab::Encrypt, Tab::Decrypt, Tab::Rekey, Tab::Disk, Tab::Algo, Tab::Help] {
        a.tab = tab;
        draw(&mut a, 2);
    }
    a.tab = Tab::Settings;
    for c in [Category::General, Category::Security, Category::Encryption, Category::Explorer, Category::Update] {
        a.sh.set_cat = c;
        draw(&mut a, 2);
    }
    // the shred confirmation renders too
    a.pending = Some(Pending::Shred(ShredAction::Encrypt, vec!["line".into()]));
    draw(&mut a, 1);
}

#[test]
fn shred_confirmation_lists_storage_limits() {
    let d = tmpdir();
    let f = d.join("a.txt");
    std::fs::write(&f, b"1").unwrap();
    let mut a = EncApp::new(Settings::default(), Start::Encrypt { items: vec![f], dropped: 0 });
    a.sh.set.shred_default = true;
    a.shred_ack = true;
    a.pw.push_str("correct horse battery staple 1");
    a.pw2.push_str("correct horse battery staple 1");
    a.request_encrypt();
    let Some(Pending::Shred(ShredAction::Encrypt, lines)) = &a.pending else { panic!("{:?}", a.pending) };
    assert_eq!(lines.last().map(String::as_str), Some(crate::i18n::t("dlg.shred_body")));
    let _ = std::fs::remove_dir_all(d.parent().unwrap());
}

#[test]
fn short_password_is_a_warning_and_low_pim_still_blocks() {
    // 3.0.0 §1: the same checker as the settings password; a short password asks, never blocks
    let d = tmpdir();
    let f = d.join("a.txt");
    std::fs::write(&f, b"1").unwrap();
    let mut a = EncApp::new(Settings::default(), Start::Encrypt { items: vec![f], dropped: 0 });
    a.pw.push_str("Zk#9vQ!x");
    a.pw2.push_str("Zk#9vQ!x");
    assert!(a.encrypt_problems().is_empty(), "{:?}", a.encrypt_problems());
    a.request_encrypt();
    let Some(Pending::WeakEncrypt(r)) = &a.pending else { panic!("{:?}", a.pending) };
    assert!(r.contains(&crate::i18n::tf("pw.r_short", &[&8usize])), "{r:?}");
    // below the default PIM the longer minimum compensates for the cheaper KDF: still a block
    a.pending = None;
    a.custom_pim = true;
    a.pim = 0;
    assert!(!a.encrypt_problems().is_empty());
    // the mismatch is a block
    a.custom_pim = false;
    a.pw2.push_str("x");
    assert!(a.encrypt_problems().contains(&crate::i18n::t("pw.b_confirm").to_string()));
    let _ = std::fs::remove_dir_all(d.parent().unwrap());
}

#[test]
fn split_and_recursive_modes_protect_originals_and_accept_multiple_drops() {
    let dir = tmpdir();
    let part = dir.join("sample.shd.000003");
    let other = dir.join("other.shd");
    std::fs::write(&part, b"test").unwrap();
    std::fs::write(&other, b"test").unwrap();
    let mut a = EncApp::new(Settings::default(), Start::Default);
    a.sh.set.shred_default = true;
    a.split = true;
    assert!(!a.shred_enabled());
    assert_eq!(a.split_size(), Ok(Some(100 << 20)));
    a.part_number = "0".into();
    assert!(a.split_size().is_err());
    a.split = false;
    a.recursive = true;
    assert!(!a.shred_enabled());
    a.select(part.clone());
    a.select(other.clone());
    a.select(other.clone());
    assert_eq!(a.tab, Tab::Decrypt);
    assert_eq!(a.selected.as_ref(), Some(&part));
    assert_eq!(a.more, [other]);
    assert_eq!(crate::parse_args(&[part.to_string_lossy().into_owned()]), Start::Decrypt(Some(part)));
    a.check_only = true;
    draw(&mut a, 2);
    a.generator.fill(&mut a.pw, &mut a.pw2).unwrap();
    assert!(a.pw.ct_eq(&a.pw2));
    assert!(a.generator.needs_save());
    a.clear_secrets();
    assert!(!a.generator.needs_save());
    assert!(!a.has_secrets());
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}

#[test]
fn encryption_preferences_are_locked_before_password_setup_and_after_relock() {
    let mut app = EncApp::new(Settings::default(), Start::Settings);
    app.sh.set_cat = Category::Encryption;
    assert!(app.sh.encryption_locked());
    draw(&mut app, 2);
    let u = crate::settings_auth::set_password(&mut app.sh.set, b"settings owner", None).unwrap();
    app.sh.unlocked = Some(u);
    assert!(!app.sh.encryption_locked());
    app.sh.set.default_pim = 25;
    app.sh.set.shred_passes = crate::wipe::Passes::Three;
    app.sh.unlocked = None;
    app.sh.set.protect_encryption = false;
    assert!(app.sh.encryption_locked());
    app.sh.reset_preferences(None);
    assert_eq!(app.sh.set.default_pim, 25);
    assert_eq!(app.sh.set.shred_passes, crate::wipe::Passes::Three);
}

#[test]
fn opting_out_allows_only_encryption_reset_while_security_is_locked() {
    let mut app = EncApp::new(Settings::default(), Start::Settings);
    let s = &mut app.sh.set;
    crate::settings_auth::set_password(s, b"owner", None).unwrap();
    s.encryption_needs_pw = false;
    s.default_pim = 25;
    s.allow_reveal = false;
    assert!(!app.sh.encryption_locked());
    app.sh.set_cat = Category::Security;
    draw(&mut app, 2);
    app.sh.set_cat = Category::Encryption;
    draw(&mut app, 2);
    app.sh.reset_preferences(Some(Category::Encryption));
    assert_eq!(app.sh.set.default_pim, Settings::default().default_pim);
    assert!(!app.sh.set.allow_reveal && !app.sh.encryption_locked());
    app.sh.set.default_pim = 29;
    app.sh.reset_preferences(None);
    assert_eq!(app.sh.set.default_pim, Settings::default().default_pim);
    assert!(!app.sh.set.encryption_needs_pw && !app.sh.set.allow_reveal);
    app.sh.set.tampered = true;
    assert!(app.sh.encryption_locked());
}
