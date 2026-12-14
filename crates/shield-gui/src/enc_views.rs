//! Screens of the encryption window (A-5): top tabs, a bottom bar with the main button and the
//! status line (always visible), and the form in two columns when the window is wide enough.
//! Advanced options are collapsed. Only the form area scrolls, and only when it must (small
//! window or a large UI scale).

use crate::compress::Strength;
use crate::enc_app::{EncApp, Tab, GATE_DECRYPT, GATE_ENCRYPT, GATE_REKEY};
use crate::i18n::{t, tf};
use crate::sysinfo::{self, is_shd, roots};
use crate::theme::pal;
use crate::ui::*;
use crate::{help, wipe};
use eframe::egui::{self, RichText};
use std::path::PathBuf;

#[derive(PartialEq)]
enum Pick {
    Any,
    Shd,
}

/// Two columns from 760 logical px on, one column below.
fn columns(ui: &mut egui::Ui, left: impl FnOnce(&mut egui::Ui), right: impl FnOnce(&mut egui::Ui)) {
    if ui.available_width() >= 760.0 {
        ui.columns(2, |c| {
            left(&mut c[0]);
            right(&mut c[1]);
        });
    } else {
        left(ui);
        right(ui);
    }
}

/// Selected target with its size and pick buttons. Returns a newly picked path.
fn target_card(ui: &mut egui::Ui, sel: &Option<PathBuf>, recent: &[PathBuf], pick: Pick) -> Option<PathBuf> {
    match sel {
        Some(p) => {
            let md = std::fs::metadata(p).ok();
            let kind = match &md {
                Some(m) if m.is_dir() => t("v.folder").to_string(),
                Some(m) => tf("v.file_size", &[&human(m.len())]),
                None => t("v.not_found").to_string(),
            };
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string());
            let w = ui.available_width();
            crate::ui_table::clipped_label(ui, &name, w).on_hover_text(p.display().to_string());
            hint(ui, kind);
        }
        None => hint(ui, t("v.nothing_selected")),
    }
    let mut out = None;
    ui.horizontal_wrapped(|ui| {
        if pick == Pick::Any {
            if ui.button(t("v.pick_file")).clicked() {
                out = rfd::FileDialog::new().set_title(t("v.pick_file")).pick_file();
            }
            if ui.button(t("v.pick_folder")).clicked() {
                out = rfd::FileDialog::new().set_title(t("v.pick_folder")).pick_folder();
            }
        } else if ui.button(t("v.pick_shd")).clicked() {
            out = rfd::FileDialog::new().set_title(t("v.pick_shd")).add_filter("Shield", &["shd"]).pick_file();
        }
        if !recent.is_empty() {
            egui::ComboBox::from_id_source("recent").selected_text(t("v.recent")).show_ui(ui, |ui| {
                for r in recent {
                    let n = r.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if ui.selectable_label(false, n).on_hover_text(r.display().to_string()).clicked() {
                        out = Some(r.clone());
                    }
                }
            });
        }
    });
    out
}

/// The editable list of items to encrypt (3.0 §5). Returns newly picked paths.
fn items_card(ui: &mut egui::Ui, items: &mut Vec<PathBuf>, bundle: &mut bool, recursive: bool) -> Vec<PathBuf> {
    let mut remove = None;
    let total = (items.len() <= 32).then(|| items.iter().filter_map(|p| std::fs::symlink_metadata(p).ok())
        .filter(|m| m.is_file()).fold(0u64, |sum, m| sum.saturating_add(m.len())));
    if items.is_empty() {
        hint(ui, t("v.nothing_selected"));
    }
    egui::ScrollArea::vertical().id_source("items").max_height(150.0).show_rows(ui, ui.spacing().interact_size.y, items.len(), |ui, rows| {
        for i in rows {
            let p = &items[i];
            let md = std::fs::symlink_metadata(p).ok();
            let kind = match &md {
                Some(m) if m.is_dir() => t("v.folder").to_string(),
                Some(m) => human(m.len()),
                None => t("v.not_found").to_string(),
            };
            ui.horizontal(|ui| {
                if ui.small_button("\u{00D7}").on_hover_text(t("multi.remove")).clicked() {
                    remove = Some(i);
                }
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string());
                let w = (ui.available_width() - 90.0).max(60.0);
                crate::ui_table::clipped_label(ui, &name, w).on_hover_text(p.display().to_string());
                hint(ui, kind);
            });
        }
    });
    if let Some(i) = remove {
        items.remove(i);
    }
    let mut out = Vec::new();
    ui.horizontal_wrapped(|ui| {
        if ui.button(t("multi.add_files")).clicked() {
            out.extend(rfd::FileDialog::new().set_title(t("multi.add_files")).pick_files().unwrap_or_default());
        }
        if ui.button(t("v.pick_folder")).clicked() {
            out.extend(rfd::FileDialog::new().set_title(t("v.pick_folder")).pick_folder());
        }
        if items.len() > 1 && ui.button(t("multi.clear")).clicked() {
            items.clear();
        }
    });
    if items.len() > 1 {
        let summary = match total {
            Some(bytes) => tf("multi.count", &[&items.len(), &human(bytes)]),
            None => tf("batch.files", &[&items.len()]),
        };
        hint(ui, summary);
        if !recursive {
            ui.horizontal_wrapped(|ui| {
                ui.radio_value(bundle, true, t("multi.bundle"));
                ui.radio_value(bundle, false, t("multi.separate"));
            });
        }
    }
    out
}

fn kf_only_check(ui: &mut egui::Ui, ack: &mut bool) {
    ui.checkbox(ack, RichText::new(t("v.kf_only")).color(pal().warn));
}

pub fn frame(a: &mut EncApp, ctx: &egui::Context) {
    egui::TopBottomPanel::top("tabs").show(ctx, |ui| {
        ui.add_space(3.0);
        // Reserve only one row for the actions. Let the tabs wrap independently
        // so that a narrow panel does not take the full height of the window.
        let size = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(size, egui::Layout::right_to_left(egui::Align::Min), |ui| {
            let manager = ui.button(t("tab.manager")).on_hover_text(t("v.manager_hover"));
            if manager.clicked() {
                a.open_manager(None);
            }
            let update = a.sh.updater.top_button(ui);
            if cfg!(test) {
                ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new("top_actions"), (update, manager.rect)));
            }
            // The right-aligned actions must not reverse the reading order of the tabs.
            let row = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
            let layout = egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true);
            ui.allocate_ui_with_layout(row, layout, |ui| {
                if ui.available_width() > 710.0 {
                    ui.label(RichText::new("Shield").strong().size(17.0));
                    ui.separator();
                }
                ui.set_enabled(a.form_enabled());
                tabs(
                    ui,
                    &mut a.tab,
                    &[
                        (Tab::Encrypt, t("tab.encrypt")),
                        (Tab::Decrypt, t("tab.decrypt")),
                        (Tab::Rekey, t("tab.rekey")),
                        (Tab::Disk, t("tab.disk")),
                        (Tab::Wipe, t("tab.wipe")),
                        (Tab::Settings, t("tab.settings")),
                        (Tab::Algo, t("tab.algo")),
                        (Tab::Help, t("tab.help")),
                    ],
                );
            });
        });
        ui.add_space(2.0);
    });
    egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
        ui.add_space(3.0);
        if let Some(job) = &mut a.job {
            progress_view(ui, job);
        } else if let Some(job) = &mut a.wipe.scan {
            progress_view(ui, job);
        } else if let Some(job) = &mut a.wipe.run {
            progress_view(ui, job);
        } else {
            ui.add_enabled_ui(a.form_enabled(), |ui| action_bar(a, ui));
            if !a.batch_results.entries().is_empty() && ui.button(t("batch.details")).clicked() {
                a.show_results = true;
            }
            if status_line(ui, a.sh.ok, &a.sh.status, t("v.drop_hint")) {
                a.sh.msg(true, t("v.retry_hint"));
            }
        }
        ui.add_space(2.0);
    });
    if a.show_results {
        egui::Window::new(t("batch.details")).open(&mut a.show_results).default_width(600.0).show(ctx, |ui| {
            hint(ui, t("batch.detail_hint"));
            let results = a.batch_results.entries();
            egui::ScrollArea::both().max_height(350.0).show_rows(ui, ui.spacing().interact_size.y, results.len(), |ui, rows| {
                for i in rows {
                    ui.horizontal(|ui| {
                        ui.add(egui::Label::new(&results[i]).wrap(false));
                    });
                }
            });
        });
    }
    egui::CentralPanel::default().show(ctx, |ui| {
        let m = leftover_banner(ui, &mut a.sh.leftovers);
        a.sh.apply_msg(m);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_enabled_ui(a.form_enabled(), |ui| match a.tab {
                Tab::Encrypt => view_encrypt(a, ui),
                Tab::Decrypt => view_decrypt(a, ui),
                Tab::Rekey => view_rekey(a, ui),
                Tab::Disk => view_disk(a, ui),
                Tab::Wipe => crate::wipe_view::view(a, ui),
                Tab::Settings => crate::settings_view::view(ui, &mut a.sh),
                Tab::Algo => view_algo(ui),
                Tab::Help => usage_view(ui, t("help.enc_title"), help::enc_usage()),
            });
        });
    });
}

/// The main button of the current tab, always visible at the bottom.
fn action_bar(a: &mut EncApp, ui: &mut egui::Ui) {
    let (problems, label) = match a.tab {
        Tab::Encrypt => (a.encrypt_problems(), t("v.start_encrypt")),
        Tab::Decrypt => (a.decrypt_problems(), if a.check_only { t("batch.check_btn") } else { t("v.start_decrypt") }),
        Tab::Rekey => (a.rekey_problems(), if a.sh.set.ui.full_rekey { t("v.start_full_rekey") } else { t("v.start_change_pw") }),
        Tab::Wipe => {
            // a scan only: the three confirmations come before anything is changed
            if action_button(ui, &a.wipe_problems(), t("sd.start")) && !a.wipe.confirming() {
                a.start_wipe_scan();
            }
            return;
        }
        _ => return,
    };
    if action_button(ui, &problems, label) {
        match a.tab {
            Tab::Encrypt => a.gated(GATE_ENCRYPT),
            Tab::Decrypt => a.gated(GATE_DECRYPT),
            _ => a.gated(GATE_REKEY),
        }
    }
}

fn pick(a: &mut EncApp, p: Option<PathBuf>) {
    if let Some(p) = p {
        a.select(p);
    }
}

fn view_encrypt(a: &mut EncApp, ui: &mut egui::Ui) {
    ui.heading(t("v.enc_title"));
    hint(ui, t("v.enc_desc"));
    let (mut picked, mut msg) = (Vec::new(), None);
    let allow = a.sh.set.allow_reveal;
    let dpim = a.sh.set.default_pim;
    let locked = a.sh.encryption_locked();
    columns(
        ui,
        |ui| {
            let count = a.items.len();
            section(ui, t("v.s_target"), |ui| {
                picked = items_card(ui, &mut a.items, &mut a.sh.set.ui.bundle, a.recursive);
                if ui.checkbox(&mut a.recursive, t("batch.enc")).changed() {
                    a.shred_ack = false;
                }
                if a.recursive {
                    hint(ui, t("batch.enc_hint"));
                }
            });
            if a.items.len() != count || !picked.is_empty() {
                a.shred_ack = false;
            }
            section(ui, t("v.s_options"), |ui| {
                ui.checkbox(&mut a.sh.set.ui.choose_dest, t("v.choose_dest"));
                if ui.checkbox(&mut a.split, t("vol.split")).changed() {
                    a.shred_ack = false;
                }
                if a.split {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut a.part_number).desired_width(94.0).char_limit(20));
                        for (i, unit) in crate::volumes::UNITS.iter().enumerate() {
                            ui.selectable_value(&mut a.part_unit, i, *unit);
                        }
                    });
                    hint(ui, t("vol.hint"));
                }
                if a.split || a.recursive {
                    hint(ui, t("batch.keep"));
                } else if locked {
                    // Lock persistent preferences, never force removal of a user's original.
                    let mut shred = a.sh.set.shred_default && !a.keep_original;
                    if ui.add_enabled(a.sh.set.shred_default, egui::Checkbox::new(&mut shred, t("v.shred"))).changed() {
                        a.keep_original = !shred;
                        a.shred_ack = false;
                    }
                    hint(ui, t("set.enc_locked"));
                } else {
                    let mut shred = a.sh.set.shred_default && !a.keep_original;
                    if ui.checkbox(&mut shred, t("v.shred")).changed() {
                        a.sh.set.shred_default = shred;
                        a.keep_original = false;
                        a.shred_ack = false;
                    }
                }
                if !a.recursive && !a.split && a.sh.set.shred_default && !a.keep_original {
                    ui.checkbox(&mut a.shred_ack, RichText::new(t("v.shred_ack")).color(pal().err));
                    passes_picker(ui, &mut a.passes);
                    warn(ui, t("v.shred_limits"));
                }
                ui.checkbox(&mut a.serpent, t("v.serpent"));
                if a.serpent {
                    warn(ui, t("v.serpent_hint"));
                }
                advanced(ui, "enc_adv", |ui| {
                    ui.add_enabled_ui(!locked, |ui| ui.horizontal(|ui| {
                        ui.label(t("v.compression"));
                        egui::ComboBox::from_id_source("strength").selected_text(a.sh.set.strength.label()).show_ui(ui, |ui| {
                            for s in Strength::ALL {
                                ui.selectable_value(&mut a.sh.set.strength, s, s.label());
                            }
                        });
                    }));
                    hint(ui, t("v.compression_hint"));
                    if !a.recursive && !a.split && a.sh.set.shred_default && !a.keep_original {
                        ui.checkbox(&mut a.sh.set.ui.wipe_free_after, t("v.wipe_after"));
                        ui.checkbox(&mut a.sh.set.ui.include_streams, t("v.include_streams"));
                        hint(ui, t("v.shred_hint"));
                    }
                });
            });
        },
        |ui| {
            section(ui, t("v.s_password"), |ui| {
                a.generator.show(ui, "pw", &mut a.pw, &mut a.pw2, allow);
                secret_field(ui, "pw", &mut a.pw, t("v.pw_ph"), allow);
                strength_bar(ui, &a.pw);
                secret_field(ui, "pw2", &mut a.pw2, t("v.pw2_ph"), allow);
                match_label(ui, &a.pw, &a.pw2);
                pim_picker(ui, &mut a.custom_pim, &mut a.pim, false, dpim);
                if !(a.pw.is_empty() && a.pw2.is_empty()) {
                    let pim = if a.custom_pim { a.pim } else { dpim }.min(crate::format::MAX_PIM);
                    password_report(ui, &crate::enc_app::new_cred_check(&a.pw, &a.pw2, pim, &a.keyfiles));
                }
            });
            section(ui, t("v.s_keyfiles"), |ui| {
                msg = keyfile_list(ui, &mut a.keyfiles, Some((&mut a.sh.set.keyfile_kib, locked)));
                if a.pw.is_empty() && !a.keyfiles.is_empty() {
                    kf_only_check(ui, &mut a.kf_only_ack);
                }
            });
            mouse_meter(ui, true);
            memory_warnings(ui);
        },
    );
    a.add_items(picked, false);
    a.sh.apply_msg(msg);
}

fn view_decrypt(a: &mut EncApp, ui: &mut egui::Ui) {
    ui.heading(t("v.dec_title"));
    hint(ui, t("v.dec_desc"));
    let (mut picked, mut msg, mut mgr) = (Vec::new(), None, None);
    let allow = a.sh.set.allow_reveal;
    let dpim = a.sh.set.default_pim;
    columns(
        ui,
        |ui| {
            section(ui, t("v.s_shd"), |ui| {
                let mut remove = None;
                if a.selected.is_none() {
                    hint(ui, t("v.nothing_selected"));
                } else {
                    hint(ui, tf("batch.files", &[&(1 + a.more.len())]));
                    egui::ScrollArea::vertical().id_source("decrypt_items").max_height(145.0).show_rows(ui, ui.spacing().interact_size.y, 1 + a.more.len(), |ui, rows| {
                        for i in rows {
                            let p = if i == 0 {
                                let Some(p) = &a.selected else { continue };
                                p
                            } else {
                                &a.more[i - 1]
                            };
                            ui.horizontal(|ui| {
                                if ui.small_button("\u{00D7}").on_hover_text(t("multi.remove")).clicked() {
                                    remove = Some(i);
                                }
                                let name = p.file_name().unwrap_or_default().to_string_lossy();
                                let label = crate::archive::display_name(&name);
                                crate::ui_table::clipped_label(ui, &label, ui.available_width()).on_hover_text(p.display().to_string());
                            });
                        }
                    });
                }
                if let Some(i) = remove {
                    if i == 0 {
                        a.selected = if a.more.is_empty() { None } else { Some(a.more.remove(0)) };
                    } else {
                        a.more.remove(i - 1);
                    }
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button(t("multi.add_files")).clicked() {
                        picked.extend(rfd::FileDialog::new().set_title(t("v.pick_shd")).pick_files().unwrap_or_default());
                    }
                    if ui.button(t("v.pick_folder")).clicked() {
                        picked.extend(rfd::FileDialog::new().pick_folder());
                    }
                    if a.selected.is_some() && ui.button(t("multi.clear")).clicked() {
                        a.selected = None;
                        a.more.clear();
                    }
                    if !a.recent.is_empty() {
                        egui::ComboBox::from_id_source("recent_dec").selected_text(t("v.recent")).show_ui(ui, |ui| {
                            for r in a.recent.iter().filter(|p| crate::batch::container_name(p)) {
                                let n = r.file_name().unwrap_or_default().to_string_lossy();
                                if ui.selectable_label(false, n).clicked() {
                                    picked.push(r.clone());
                                }
                            }
                        });
                    }
                });
                ui.checkbox(&mut a.dec_tree, t("batch.dec"));
                hint(ui, t("batch.dec_hint"));
                hint(ui, t("vol.hint"));
                if let Some(p) = a.selected.clone().filter(|p| is_shd(p) && a.more.is_empty()) {
                    if ui.button(t("v.view_in_manager")).clicked() {
                        mgr = Some(p);
                    }
                }
            });
            section(ui, t("v.s_dest"), |ui| {
                ui.checkbox(&mut a.check_only, t("batch.check"));
                if !a.check_only {
                    ui.checkbox(&mut a.sh.set.ui.choose_dest, t("v.choose_folder"));
                    hint(ui, t("v.dest_hint"));
                }
            });
        },
        |ui| {
            section(ui, t("v.s_password_used"), |ui| {
                secret_field(ui, "pw", &mut a.pw, t("v.pw_plain"), allow);
                pim_picker(ui, &mut a.custom_pim, &mut a.pim, true, dpim);
            });
            section(ui, t("v.s_keyfiles_used"), |ui| msg = keyfile_list(ui, &mut a.keyfiles, None));
            memory_warnings(ui);
        },
    );
    a.add_items(picked, true);
    a.sh.apply_msg(msg);
    if let Some(p) = mgr {
        a.open_manager(Some(&p));
    }
}

fn view_rekey(a: &mut EncApp, ui: &mut egui::Ui) {
    ui.heading(t("v.rekey_title"));
    hint(ui, t("v.rekey_desc"));
    let (mut picked, mut m1, mut m2) = (None, None, None);
    let allow = a.sh.set.allow_reveal;
    let dpim = a.sh.set.default_pim;
    let locked = a.sh.encryption_locked();
    // The method sits above the columns in a compact form so it is visible at the default
    // window size without scrolling; the other method's explanation is on hover.
    let method = section(ui, t("v.s_method"), |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.radio_value(&mut a.sh.set.ui.full_rekey, false, t("v.rewrap")).on_hover_text(t("v.rewrap_hint"));
            ui.radio_value(&mut a.sh.set.ui.full_rekey, true, t("v.full")).on_hover_text(t("v.full_hint"));
        });
        hint(ui, if a.sh.set.ui.full_rekey { t("v.full_hint") } else { t("v.rewrap_hint") });
        if a.sh.set.ui.full_rekey {
            passes_picker(ui, &mut a.passes);
        }
        warn(ui, t("v.backups_warn"));
    });
    if cfg!(test) {
        let clip = ui.clip_rect();
        ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new("rekey_method"), (method, clip)));
    }
    columns(
        ui,
        |ui| {
            section(ui, t("v.s_target_shd"), |ui| picked = target_card(ui, &a.selected, &a.recent, Pick::Shd));
            section(ui, t("v.s_current"), |ui| {
                secret_field(ui, "pw", &mut a.pw, t("v.pw_current"), allow);
                pim_picker(ui, &mut a.custom_pim, &mut a.pim, true, dpim);
                m1 = keyfile_list(ui, &mut a.keyfiles, None);
            });
        },
        |ui| {
            section(ui, t("v.s_new"), |ui| {
                a.replacement.show(ui, "npw", &mut a.new_pw, &mut a.new_pw2, allow);
                secret_field(ui, "npw", &mut a.new_pw, t("v.pw_new"), allow);
                strength_bar(ui, &a.new_pw);
                secret_field(ui, "npw2", &mut a.new_pw2, t("v.pw_new2"), allow);
                match_label(ui, &a.new_pw, &a.new_pw2);
                pim_picker(ui, &mut a.new_custom_pim, &mut a.new_pim, false, dpim);
                if !(a.new_pw.is_empty() && a.new_pw2.is_empty()) {
                    let pim = if a.new_custom_pim { a.new_pim } else { dpim }.min(crate::format::MAX_PIM);
                    password_report(ui, &crate::enc_app::new_cred_check(&a.new_pw, &a.new_pw2, pim, &a.new_keyfiles));
                }
                m2 = keyfile_list(ui, &mut a.new_keyfiles, Some((&mut a.sh.set.keyfile_kib, locked)));
                if a.new_pw.is_empty() && !a.new_keyfiles.is_empty() {
                    kf_only_check(ui, &mut a.new_kf_only_ack);
                }
            });
            mouse_meter(ui, true);
            memory_warnings(ui);
        },
    );
    pick(a, picked);
    a.sh.apply_msg(m1);
    a.sh.apply_msg(m2);
}

fn view_disk(a: &mut EncApp, ui: &mut egui::Ui) {
    ui.heading(t("v.disk_title"));
    hint(ui, t("v.disk_desc"));
    if a.disk_drive.is_none() {
        a.disk_drive = a.items.first().or(a.selected.as_ref()).and_then(|p| p.parent()).map(PathBuf::from);
    }
    let (mut trim, mut wipe_free) = (false, false);
    section(ui, t("v.s_drive"), |ui| {
        let cur = a.disk_drive.as_deref().map(wipe::volume_label).unwrap_or_else(|| t("v.choose").into());
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_source("drive").selected_text(cur).show_ui(ui, |ui| {
                for r in roots() {
                    let s = r.display().to_string();
                    ui.selectable_value(&mut a.disk_drive, Some(r), s);
                }
            });
            if ui.button(t("v.pick_volume")).clicked() {
                if let Some(d) = rfd::FileDialog::new().set_title(t("v.pick_volume")).pick_folder() {
                    a.disk_drive = Some(d);
                }
            }
        });
        if let Some(d) = &a.disk_drive {
            hint(ui, tf("v.volume_kind", &[&wipe::volume_label(d), &disk_kind(wipe::detect_disk(d))]));
        }
    });
    columns(
        ui,
        |ui| {
            section(ui, t("v.s_trim"), |ui| {
                hint(ui, t("v.trim_hint"));
                trim = ui.add_enabled(a.disk_drive.is_some(), egui::Button::new(t("v.run_trim"))).clicked();
            });
        },
        |ui| {
            section(ui, t("v.s_wipe"), |ui| {
                hint(ui, t("v.wipe_hint"));
                ui.checkbox(&mut a.sh.set.ui.disk_trim_after_wipe, t("v.trim_after_wipe"));
                wipe_free = ui.add_enabled(a.disk_drive.is_some(), egui::Button::new(t("v.run_wipe"))).clicked();
            });
        },
    );
    if trim {
        a.start_trim();
    }
    if wipe_free {
        a.start_wipe_free();
    }
}

fn disk_kind(d: wipe::Disk) -> &'static str {
    match d {
        wipe::Disk::Hdd => "HDD",
        wipe::Disk::Ssd => "SSD",
        _ => t("v.disk_unknown"),
    }
}

fn yes_no(ui: &mut egui::Ui, ok: bool, what: &str) {
    let (icon, c) = if ok { ("\u{25CF}", pal().ok) } else { ("\u{25CB}", pal().warn) };
    ui.label(RichText::new(format!("{icon} {what}")).color(c));
}

/// Algorithms tab: what Shield uses, and what this process actually managed to apply.
pub fn view_algo(ui: &mut egui::Ui) {
    use std::sync::atomic::Ordering;
    ui.heading(t("algo.title"));
    hint(ui, format!("Shield {} \u{00B7} {} {} / {}", env!("CARGO_PKG_VERSION"), t("algo.format"), crate::format::FORMAT_VERSION, crate::format::SERPENT_VERSION));
    columns(
        ui,
        |ui| {
            section(ui, t("algo.s_crypto"), |ui| {
                egui::Grid::new("algo").num_columns(2).striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                    for (k, v) in help::algo_rows() {
                        ui.label(RichText::new(*k).strong());
                        ui.add(egui::Label::new(*v).wrap(true));
                        ui.end_row();
                    }
                });
            });
        },
        |ui| {
            section(ui, t("algo.s_pim"), |ui| {
                let d = crate::format::DEFAULT_PIM;
                let m = crate::format::MAX_PIM;
                ui.label(tf("algo.pim_line", &[&d, &(3 + d), &m, &(3 + m)]));
                hint(ui, t("algo.pim_hint"));
            });
            section(ui, t("algo.s_applied"), |ui| {
                use crate::harden::HardenItem;
                let rep = crate::harden::REPORT.lock().map(|r| r.clone()).unwrap_or_default().unwrap_or_default();
                for (item, ok) in &rep.items {
                    let k = match item {
                        HardenItem::ProcessDacl => "algo.dacl",
                        HardenItem::DllSearch => "algo.dll",
                        HardenItem::ImageLoadPolicy => "algo.image",
                        HardenItem::NoCoreDumps => "algo.crash",
                        HardenItem::NotDumpable => "algo.dumpable",
                    };
                    yes_no(ui, *ok, t(k));
                }
                yes_no(ui, !crate::harden::LOCK_FAILED.load(Ordering::Relaxed), t("algo.vlock"));
                yes_no(ui, !crate::harden::KDF_LOCK_FAILED.load(Ordering::Relaxed), t("algo.kdf_lock"));
                hint(ui, tf("algo.machine", &[&sysinfo::cores(), &human(sysinfo::avail_mem())]));
            });
        },
    );
    section(ui, t("algo.s_limits"), |ui| {
        for n in help::algo_notes() {
            ui.label(*n);
        }
    });
}

#[cfg(test)]
#[path = "enc_views_tests.rs"]
mod tests;
