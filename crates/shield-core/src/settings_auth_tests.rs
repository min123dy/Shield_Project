use super::*;
use crate::i18n::has_code;
use crate::settings::UpdateMode;

fn file() -> PathBuf {
    let d = std::env::temp_dir().join(format!("shield_auth_{}", crate::entropy::rand_hex().unwrap()));
    std::fs::create_dir_all(&d).unwrap();
    d.join("settings.toml")
}

#[test]
fn unprotected_changes_save_freely_but_protected_ones_need_a_password() {
    let p = file();
    let mut s = Settings { ui_scale: 120, ..Default::default() };
    s.save_to(&p).unwrap();
    assert_eq!(Settings::load_from(&p).ui_scale, 120);
    s.allow_arg_secrets = true;
    let e = s.save_to(&p).unwrap_err();
    assert!(has_code(&e, C_NEED_PW), "first protected change must set a password: {e}");
    let u = set_password(&mut s, b"settings secret 1", None).unwrap();
    s.save_to_with(&p, Some(&u)).unwrap();
    let back = Settings::load_from(&p);
    assert!(back.allow_arg_secrets && back.auth.is_some() && !back.tampered);
    assert!(!std::fs::read_to_string(&p).unwrap().contains("settings secret"), "no plaintext password");
    // without the password: theme may change, protected values may not
    let mut t = back.clone();
    t.ui_scale = 90;
    t.save_to(&p).unwrap();
    t.update = UpdateMode::Auto;
    assert!(has_code(&t.save_to(&p).unwrap_err(), C_NEED_PW));
    // going back to the safe defaults needs no password (and keeps the password entry)
    t.reset_protected();
    t.save_to(&p).unwrap();
    let back = Settings::load_from(&p);
    assert!(!back.allow_arg_secrets && back.auth.is_some() && !back.tampered);
    // dropping the password entry without the password is refused
    let mut t = back.clone();
    t.auth = None;
    assert!(has_code(&t.save_to(&p).unwrap_err(), C_NEED_PW));
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn edits_outside_shield_reset_the_protected_values() {
    let p = file();
    let mut s = Settings::default();
    let u = set_password(&mut s, b"settings secret 2", None).unwrap();
    s.shred_passes = crate::wipe::Passes::Three;
    s.save_to_with(&p, Some(&u)).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, text.replace("allow_arg_secrets = false", "allow_arg_secrets = true")).unwrap();
    let t = Settings::load_from(&p);
    assert!(t.tampered && !t.allow_arg_secrets && t.auth.is_some());
    assert_eq!(t.shred_passes, crate::wipe::Passes::Seven, "protected values back to defaults");
    // removing the password lines while the key file exists is noticed too
    s.save_to_with(&p, Some(&u)).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    let stripped: String = text.lines().filter(|l| !l.starts_with("auth_")).map(|l| format!("{l}\n")).collect();
    std::fs::write(&p, stripped).unwrap();
    assert!(Settings::load_from(&p).tampered);
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn wrong_password_is_refused_and_delays_the_next_try() {
    let mut s = Settings::default();
    let _ = set_password(&mut s, b"right password", None).unwrap();
    assert!(has_code(&unlock(&s, b"wrong password").err().unwrap(), C_WRONG_PW));
    assert!(retry_delay() >= Duration::from_secs(1));
    let u = unlock(&s, b"right password").unwrap();
    assert_eq!(retry_delay(), Duration::ZERO);
    // replacing needs the current unlock
    assert!(set_password(&mut s.clone(), b"another one", None).is_err());
    let mut s2 = s.clone();
    set_password(&mut s2, b"another one", Some(&u)).unwrap();
    // 3.0.0 §1: a short password is a warning confirmed in the window, only empty is refused here
    assert!(set_password(&mut s.clone(), b"", Some(&u)).is_err(), "empty");
    assert!(set_password(&mut s.clone(), b"short", Some(&u)).is_ok(), "short, after the warning");
    clear_password(&mut s, &u).unwrap();
    assert!(s.auth.is_none());
}

#[test]
fn deleting_the_profile_pair_preserves_the_password_gate() {
    let p = file();
    let mut s = Settings::default();
    let u = set_password(&mut s, b"settings secret 3", None).unwrap();
    s.save_to_with(&p, Some(&u)).unwrap();
    assert!(key_path(&p).exists());
    forget_key(&p);
    std::fs::remove_file(&p).unwrap();
    let d = Settings::load_from(&p);
    assert!(d.auth.is_some() && d.tampered);
    assert!(d.save_to(&p).is_err());
    let recovered = unlock(&d, b"settings secret 3").unwrap();
    d.save_to_with(&p, Some(&recovered)).unwrap();
    assert!(!Settings::load_from(&p).tampered);
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

/// A file with a password whose protected values were set with it (not the defaults).
fn protected_file() -> (PathBuf, String) {
    let p = file();
    let mut s = Settings::default();
    let u = set_password(&mut s, b"owner settings password", None).unwrap();
    (s.allow_arg_secrets, s.capture_protect, s.lock_on_focus_loss, s.shred_passes) = (false, true, true, crate::wipe::Passes::Seven);
    s.save_to_with(&p, Some(&u)).unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    (p, text)
}

#[test]
fn deleting_the_password_entry_and_key_file_gives_only_the_defaults() {
    // security review 2026-11-08: dropping the auth_* lines and settings.key used to be taken as
    // "no password ever set" and the values written into the file were used
    let (p, text) = protected_file();
    let edited: String = text
        .lines()
        .filter(|l| !l.starts_with("auth_"))
        .map(|l| match l {
            "allow_arg_secrets = false" => "allow_arg_secrets = true",
            "capture_protect = true" => "capture_protect = false",
            "update = \"off\"" => "update = \"auto\"",
            _ => l,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(edited.lines().count(), text.lines().count(), "auth lines were there");
    std::fs::write(&p, edited).unwrap();
    std::fs::remove_file(key_path(&p)).unwrap();
    let a = Settings::load_from(&p);
    assert!(a.tampered, "reported");
    assert!(a.auth.is_some() && !a.allow_reveal && a.wipe_needs_pw);
    assert!(!a.allow_arg_secrets && a.capture_protect && a.update == UpdateMode::Off);
    // deleting only the key file, or only the auth lines, is caught by the MAC rule as before
    let (p2, text2) = protected_file();
    std::fs::remove_file(key_path(&p2)).unwrap();
    assert!(Settings::load_from(&p2).tampered);
    let (p3, text3) = protected_file();
    std::fs::write(&p3, text3.lines().filter(|l| !l.starts_with("auth_")).collect::<Vec<_>>().join("\n")).unwrap();
    assert!(Settings::load_from(&p3).tampered);
    let _ = text2;
    for f in [p, p2, p3] {
        let _ = std::fs::remove_dir_all(f.parent().unwrap());
    }
}

#[test]
fn lock_on_focus_loss_is_protected() {
    let (p, text) = protected_file();
    assert!(Settings::load_from(&p).lock_on_focus_loss);
    std::fs::write(&p, text.replace("lock_on_focus_loss = true", "lock_on_focus_loss = false")).unwrap();
    let a = Settings::load_from(&p);
    assert!(a.tampered, "an edit is noticed");
    // and without the password it can't be switched on
    let mut s = Settings::default();
    let q = file();
    s.save_to(&q).unwrap();
    s.lock_on_focus_loss = true;
    assert!(has_code(&s.save_to(&q).unwrap_err(), C_NEED_PW));
    for f in [p, q] {
        let _ = std::fs::remove_dir_all(f.parent().unwrap());
    }
}

#[test]
fn a_3_0_0_mac_without_lock_on_focus_loss_still_opens() {
    let (p, text) = protected_file();
    let s = Settings::load_from(&p);
    let key = read_key(&p).unwrap();
    let old = hex(&mac_of_v1(&key, &s));
    let new = hex(&s.auth.as_ref().unwrap().mac);
    assert_ne!(old, new);
    remove_guard(&p).unwrap();
    let text = text.replace("auth_guard = 1\n", "");
    std::fs::write(&p, text.replace(&new, &old)).unwrap();
    let back = Settings::load_from(&p);
    assert!(!back.tampered && back.auth.is_some(), "the MAC 3.0.0 wrote is accepted");
    std::fs::write(&p, text.replace(&new, &old).replace("allow_arg_secrets = false", "allow_arg_secrets = true")).unwrap();
    assert!(Settings::load_from(&p).tampered, "but still covers the other values");
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn removing_the_password_returns_the_defaults_without_a_warning() {
    let (p, _) = protected_file();
    let mut s = Settings::load_from(&p);
    assert!(!s.protected_is_default());
    let u = unlock(&s, b"owner settings password").unwrap();
    clear_password(&mut s, &u).unwrap();
    assert!(s.protected_is_default());
    s.save_to_with(&p, Some(&u)).unwrap();
    let back = Settings::load_from(&p);
    assert!(!back.tampered && back.auth.is_none() && !key_path(&p).exists());
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn failed_settings_replacement_keeps_the_previous_key() {
    let p = file();
    std::fs::create_dir(&p).unwrap(); // cannot replace a directory with the settings file
    let prior = [7; 32];
    write_key(&p, &prior).unwrap();
    let u = Unlocked { key: Zeroizing::new([8; 32]), verifier: [9; 32], prev: None };
    let mut next = Settings { auth: Some(Auth { salt: [4; 16], verifier: u.verifier, mac: [0; 64] }), ..Default::default() };
    assert!(save_authorized(&next, &p, Some(&u)).is_err());
    assert!(read_key(&p).is_some_and(|k| *k == prior));
    next.auth = None;
    assert!(save_authorized(&next, &p, Some(&u)).is_err());
    assert!(read_key(&p).is_some_and(|k| *k == prior));
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn unlocked_ui_save_does_not_reseal_edits_from_an_unverified_file() {
    let p = file();
    let mut s = Settings::default();
    let u = set_password(&mut s, b"settings owner", None).unwrap();
    s.save_to_with(&p, Some(&u)).unwrap();
    let base = Settings::load_from(&p);
    let text = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, text.replace("allow_arg_secrets = false", "allow_arg_secrets = true")).unwrap();
    let mut ui = base.clone();
    ui.show_hidden = true;
    let saved = ui.save_merged(&base, &p, Some(&u)).unwrap();
    assert!(!saved.tampered && !saved.allow_arg_secrets && saved.auth.is_some());
    assert!(!Settings::load_from(&p).allow_arg_secrets);
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn a_2_x_file_goes_to_the_defaults_quietly() {
    // 2.x had no settings password: its protected values are not used by 3.0 (migration)
    let p = file();
    std::fs::write(&p, "schema = 1\nlang = \"en\"\nallow_arg_secrets = true\nshred_passes = 3\n").unwrap();
    let s = Settings::load_from(&p);
    assert!(!s.tampered && s.protected_is_default() && s.lang == crate::settings::LangPref::En);
    // the same values in a 3.0 file without a password were written by someone else
    std::fs::write(&p, "schema = 2\nlang = \"en\"\nallow_arg_secrets = true\n").unwrap();
    let s = Settings::load_from(&p);
    assert!(s.tampered && s.protected_is_default());
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

// ---- 3.1.0 review 3: settings.key and the settings file are read with a limit ----

#[test]
fn oversized_key_and_settings_files_are_not_read() {
    let p = file();
    let s = Settings { ui_scale: 120, ..Default::default() };
    s.save_to(&p).unwrap();
    let kp = key_path(&p);
    if kp.exists() {
        assert!(std::fs::metadata(&kp).unwrap().len() <= MAX_KEY_FILE, "a real key file fits the limit");
    }
    // a huge settings.key (length without data) is "no usable key", found quickly
    let _ = std::fs::remove_file(&kp);
    std::fs::File::create(&kp).unwrap().set_len(512 << 20).unwrap();
    let t = std::time::Instant::now();
    assert!(read_key(&p).is_none());
    // exactly at the limit is read (and is no valid key), one more byte is refused
    std::fs::write(&kp, vec![0u8; MAX_KEY_FILE as usize]).unwrap();
    assert!(read_key(&p).is_none());
    // a huge settings file loads as "damaged" (defaults + load issue), it is not read
    let _ = std::fs::remove_file(&kp);
    std::fs::File::create(&p).unwrap().set_len(512 << 20).unwrap();
    let back = Settings::load_from(&p);
    assert!(!back.load_issues.is_empty() && back.ui_scale != 120, "{:?}", back.load_issues);
    assert!(t.elapsed().as_secs() < 10, "nothing large was read");
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn the_secure_delete_password_switch_is_protected() {
    let (p, _) = protected_file();
    let s = Settings::load_from(&p);
    assert!(s.wipe_needs_pw && !s.mac_text().contains("wipe_needs_settings_pw"), "the default adds no extra MAC line");
    // switching it off is a protected change: refused without the password, also through
    // "reset" (on is the default, so a reset can only switch it on)
    let mut off = s.clone();
    off.wipe_needs_pw = false;
    assert!(has_code(&off.save_to(&p).unwrap_err(), C_NEED_PW));
    let mut reset = off.clone();
    reset.reset(crate::settings::Category::Security);
    assert!(reset.wipe_needs_pw);
    let u = unlock(&s, b"owner settings password").unwrap();
    off.save_to_with(&p, Some(&u)).unwrap();
    let back = Settings::load_from(&p);
    assert!(!back.tampered && !back.wipe_needs_pw, "saved with the password");
    // "reset security" (every protected value to its default) needs no password: it switches it on
    let mut on = back.clone();
    on.reset(crate::settings::Category::Security);
    on.save_to(&p).unwrap();
    assert!(Settings::load_from(&p).wipe_needs_pw);
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn switching_secure_delete_off_by_editing_the_file_is_noticed() {
    let (p, text) = protected_file();
    assert!(text.contains("wipe_needs_settings_pw = true"));
    std::fs::write(&p, text.replace("wipe_needs_settings_pw = true", "wipe_needs_settings_pw = false")).unwrap();
    let t = Settings::load_from(&p);
    assert!(t.tampered && t.wipe_needs_pw, "v2 MAC");
    // nor with the 3.0.0 (v1) MAC, which never covered this value: a line 3.0.0 never wrote
    // must not slip past it
    std::fs::write(&p, &text).unwrap();
    let s = Settings::load_from(&p);
    let key = read_key(&p).unwrap();
    let (old, new) = (hex(&mac_of_v1(&key, &s)), hex(&s.auth.as_ref().unwrap().mac));
    remove_guard(&p).unwrap();
    let v1 = text.replace(&new, &old).replace("auth_guard = 1\n", "");
    std::fs::write(&p, &v1).unwrap();
    assert!(!Settings::load_from(&p).tampered, "the 3.0.0 MAC itself is accepted");
    std::fs::write(&p, v1.replace("wipe_needs_settings_pw = true", "wipe_needs_settings_pw = false")).unwrap();
    let t = Settings::load_from(&p);
    assert!(t.tampered && t.wipe_needs_pw, "v1 MAC");
    // a 3.0.0 file has no such line at all: it opens, and the switch is on
    std::fs::write(&p, v1.lines().filter(|l| !l.starts_with("wipe_needs_settings_pw")).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
    let t = Settings::load_from(&p);
    assert!(!t.tampered && t.wipe_needs_pw && t.auth.is_some());
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn default_encryption_lock_covers_defaults_and_rejects_unauthorized_reset() {
    let (p, _) = protected_file();
    let mut s = Settings::load_from(&p);
    s.default_pim = 8;
    assert!(s.save_to(&p).is_err());
    let u = unlock(&s, b"owner settings password").unwrap();
    s.save_to_with(&p, Some(&u)).unwrap();
    let s = Settings::load_from(&p);
    for field in 0..8 {
        let mut t = s.clone();
        match field {
            0 => t.strength = crate::compress::Strength::Fast,
            1 => t.default_pim = 1,
            2 => t.keyfile_kib += 1,
            3 => t.shred_default = true,
            4 => t.naming = crate::settings::Naming::Replace,
            5 => t.protect_encryption = false,
            6 => t.shred_passes = crate::wipe::Passes::Three,
            _ => t.reset_protected(),
        }
        assert!(t.save_to(&p).is_err(), "field {field}");
    }
    let mut ui = s.clone();
    ui.ui_scale = 130;
    assert_eq!(ui.save_merged(&s, &p, None).unwrap().default_pim, 8);
    assert!(!Settings::load_from(&p).tampered);
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn replay_and_replacement_of_both_files_require_the_previous_owner() {
    let (p, first) = protected_file();
    let mut s = Settings::load_from(&p);
    let u = unlock(&s, b"owner settings password").unwrap();
    s.protect_encryption = true;
    s.default_pim = 20;
    s.save_to_with(&p, Some(&u)).unwrap();
    std::fs::write(&p, first).unwrap();
    let replay = Settings::load_from(&p);
    assert!(replay.tampered && replay.protect_encryption);
    let q = file();
    let mut other = Settings::default();
    let v = set_password(&mut other, b"different settings", None).unwrap();
    other.allow_arg_secrets = true;
    other.save_to_with(&q, Some(&v)).unwrap();
    std::fs::copy(&q, &p).unwrap();
    std::fs::copy(key_path(&q), key_path(&p)).unwrap();
    let locked = Settings::load_from(&p);
    assert!(locked.tampered && locked.protect_encryption && !locked.allow_arg_secrets);
    assert!(locked.save_to(&p).is_err());
    assert!(other.save_to_with(&p, Some(&v)).is_err());
    assert!(crate::settings::delete_file_with(&p, Some(&v)).is_err());
    let recovered = unlock(&locked, b"owner settings password").unwrap();
    let saved = locked.save_merged(&locked, &p, Some(&recovered)).unwrap();
    assert!(saved.protect_encryption && !saved.tampered);
    assert_eq!(saved, Settings::load_from(&p));
    std::fs::write(guard::path(&p).unwrap(), b"corrupt").unwrap();
    assert!(Settings::load_from(&p).data_error.is_some());
    assert!(saved.save_to_with(&p, Some(&recovered)).is_err());
    for f in [p, q] {
        std::fs::remove_dir_all(f.parent().unwrap()).unwrap();
    }
}

#[test]
fn no_password_cannot_change_any_encryption_default_even_through_merge() {
    let p = file();
    let base = Settings::default();
    base.save_to(&p).unwrap();
    for i in 0..6 {
        let mut s = base.clone();
        match i {
            0 => s.strength = crate::compress::Strength::Fast,
            1 => s.default_pim = 1,
            2 => s.keyfile_kib += 1,
            3 => s.shred_default = true,
            4 => s.naming = crate::settings::Naming::Replace,
            _ => s.shred_passes = crate::wipe::Passes::Three,
        }
        assert!(s.save_to(&p).is_err());
        assert!(s.save_merged(&base, &p, None).is_err());
        s.write_file(&p).unwrap();
        let back = Settings::load_from(&p);
        assert!(back.tampered && back.same_encryption_as(&base));
    }
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn legacy_unlocked_policy_is_read_only_and_migrates_on_save() {
    let (p, _) = protected_file();
    let mut old = Settings::load_from(&p);
    old.protect_encryption = false;
    old.default_pim = 24;
    let mac = mac_of(&read_key(&p).unwrap(), &old);
    old.auth.as_mut().unwrap().mac = mac;
    old.write_file(&p).unwrap();
    enroll(&old, &p).unwrap();
    let loaded = Settings::load_from(&p);
    assert!(!loaded.tampered && loaded.default_pim == 24);
    let mut changed = loaded.clone();
    changed.default_pim = 26;
    assert!(changed.save_to(&p).is_err());
    let mut ui = loaded.clone();
    ui.show_hidden = true;
    let saved = ui.save_merged(&loaded, &p, None).unwrap();
    assert!(saved.protect_encryption && saved.default_pim == 24);
    let u = unlock(&saved, b"owner settings password").unwrap();
    let changed = changed.save_merged(&loaded, &p, Some(&u)).unwrap();
    assert!(changed.protect_encryption && changed.default_pim == 26);
    assert_eq!(Settings::load_from(&p), changed);
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn encryption_opt_out_is_authenticated_and_limited_to_six_defaults() {
    let (p, original) = protected_file();
    // The default adds no row to the 3.4.4 guard digest or MAC.
    assert!(!original.contains("encryption_needs_settings_pw"));
    let base = Settings::load_from(&p);
    assert!(base.encryption_needs_pw && !base.tampered);
    let mut opt = base.clone();
    opt.encryption_needs_pw = false;
    assert!(opt.save_merged(&base, &p, None).is_err());
    let u = unlock(&base, b"owner settings password").unwrap();
    let opted = opt.save_merged(&base, &p, Some(&u)).unwrap();
    let mut user = Settings::load_from(&p);
    assert_eq!(user, opted);
    assert!(user.encryption_editable_without_unlock());
    user.strength = crate::compress::Strength::Fast;
    user.default_pim = 22;
    user.keyfile_kib = 41;
    user.shred_default = true;
    user.shred_passes = crate::wipe::Passes::Three;
    user.naming = crate::settings::Naming::Replace;
    let saved = user.save_merged(&opted, &p, None).unwrap();
    assert!(saved.same_encryption_as(&user) && saved.protect_encryption && saved.lock_on_focus_loss);
    assert_eq!(saved, Settings::load_from(&p));
    for i in 0..7 {
        let mut forbidden = saved.clone();
        match i {
            0 => forbidden.encryption_needs_pw = true,
            1 => forbidden.capture_protect = false,
            2 => forbidden.wipe_needs_pw = false,
            3 => forbidden.allow_arg_secrets = true,
            4 => forbidden.protect_encryption = false,
            5 => forbidden.auth = None,
            _ => forbidden.update = UpdateMode::Auto,
        }
        forbidden.default_pim += 1;
        assert!(forbidden.save_merged(&saved, &p, None).is_err(), "field {i}");
    }
    let mut owner = saved.clone();
    owner.encryption_needs_pw = true;
    let locked = owner.save_merged(&saved, &p, Some(&u)).unwrap();
    assert!(locked.encryption_needs_pw && locked.same_encryption_as(&saved));
    assert_eq!(Settings::load_from(&p), locked);
    let mut stale = saved.clone();
    stale.default_pim = 31;
    assert!(stale.save_merged(&saved, &p, None).is_err());
    // Replaying the opt-out file after the owner re-locked must not reopen the defaults.
    saved.write_file(&p).unwrap();
    let invalid = Settings::load_from(&p);
    assert!(invalid.tampered && invalid.encryption_needs_pw && !invalid.encryption_editable_without_unlock());
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn editing_lock_row_cannot_opt_out_with_or_without_a_password() {
    let p = file();
    let mut s = Settings { encryption_needs_pw: false, ..Settings::default() };
    assert!(s.save_to(&p).is_err());
    s.write_file(&p).unwrap();
    let reset = Settings::load_from(&p);
    assert!(reset.encryption_needs_pw && reset.tampered);
    s.encryption_needs_pw = true;
    let u = set_password(&mut s, b"test settings", None).unwrap();
    s.save_to_with(&p, Some(&u)).unwrap();
    let mut fake = Settings::load_from(&p);
    fake.encryption_needs_pw = false;
    assert_ne!(s.mac_text(), fake.mac_text());
    fake.write_file(&p).unwrap();
    let guarded = Settings::load_from(&p);
    assert!(guarded.tampered && guarded.encryption_needs_pw && !guarded.encryption_editable_without_unlock());
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}
