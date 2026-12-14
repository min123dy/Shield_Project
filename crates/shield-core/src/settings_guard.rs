//! A second, profile-bound record outside the live settings directory.
//! Protects against replacing the TOML and its local MAC key together, including
//! replay of an old pair. Same-account control of *all* state is outside this model.
use super::{ct_eq, Auth, Settings};
use sha3::{Digest, Sha3_256};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const PREFIX: &[u8; 8] = b"SHGUARD1";
const LIMIT: u64 = 8192;

fn error() -> String {
    crate::i18n::t("set.guard_failed").into()
}

fn profile(p: &Path) -> [u8; 32] {
    #[cfg(windows)]
    let path = p.to_string_lossy().to_lowercase();
    #[cfg(windows)]
    let name = path.as_bytes();
    #[cfg(not(windows))]
    let name = p.as_os_str().as_encoded_bytes();
    Sha3_256::digest(name).into()
}

pub(super) fn path(p: &Path) -> Result<PathBuf, String> {
    let dir = p.parent().ok_or_else(error)?;
    // The installed and portable profiles must not share one record. Explicit
    // library/test paths have their own, isolated state directory.
    let regular = shield_platform::platform().config_dir().ok();
    let portable = crate::settings::portable_dir();
    let state = if regular.as_deref() == Some(dir) || portable.as_deref() == Some(dir) {
        dirs::data_local_dir().filter(|d| d.is_absolute()).ok_or_else(error)?.join("Shield-Guards")
    } else {
        dir.join(".settings-guard")
    };
    Ok(state.join(format!("{}.bin", super::hex(&profile(p)))))
}

fn digest(s: &Settings) -> [u8; 32] {
    Sha3_256::digest(s.to_toml().as_bytes()).into()
}

fn read(p: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let guard = path(p)?;
    let dir = guard.parent().ok_or_else(error)?;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(error()),
        Ok(_) => shield_platform::fs::ensure_data_dir(dir).map_err(|_| error())?,
    }
    let f = match shield_platform::bounded::open_read(&guard) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(error()),
    };
    if !shield_platform::fs::private_file_ok(&f, true) {
        return Err(error());
    }
    let b = Zeroizing::new(shield_platform::bounded::read_open_limited(&f, LIMIT).map_err(|_| error())?);
    let raw = Zeroizing::new(shield_platform::sys::unseal(&b).map_err(|_| error())?);
    if raw.len() != 8 + 32 + 16 + 32 + 1 + 32 + 32
        || !raw.starts_with(PREFIX)
        || !ct_eq(&raw[8..40], &profile(p))
        || !ct_eq(&raw[121..], &Sha3_256::digest(&raw[..121]))
    {
        return Err(error());
    }
    Ok(Some(raw))
}

pub(super) fn save(s: &Settings, p: &Path) -> Result<(), String> {
    let a = s.auth.as_ref().ok_or_else(error)?;
    let guard = path(p)?;
    let dir = guard.parent().ok_or_else(error)?;
    shield_platform::fs::ensure_data_dir(dir).map_err(|_| error())?;
    let mut data = Zeroizing::new(Vec::with_capacity(153));
    data.extend_from_slice(PREFIX);
    data.extend_from_slice(&profile(p));
    data.extend_from_slice(&a.salt);
    data.extend_from_slice(&a.verifier);
    data.push(u8::from(s.protect_encryption));
    data.extend_from_slice(&digest(s));
    let check = Sha3_256::digest(&data[..]);
    data.extend_from_slice(&check);
    let bytes = Zeroizing::new(shield_platform::sys::seal(&data).map_err(|_| error())?.bytes);
    let tmp = dir.join(format!("{}.tmp", crate::entropy::rand_hex()?));
    let mut file = crate::sysinfo::create_private_file(&tmp).map_err(|_| error())?;
    let result = (|| -> io::Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        crate::settings::replace_preference(&tmp, &guard)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|_| error())
}

pub(super) fn remove(p: &Path) -> Result<(), String> {
    match std::fs::remove_file(path(p)?) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(error()),
    }
}

pub(super) fn check(s: &mut Settings, p: &Path, required: bool) -> Result<(), String> {
    let Some(raw) = read(p)? else {
        return if required { Err(error()) } else { Ok(()) };
    };
    if !s.tampered && s.auth.is_some() && ct_eq(&raw[89..121], &digest(s)) {
        return Ok(());
    }
    // Never use the replacement's salt, verifier, key or unsafe preferences.
    // The previous password can authorize recovery even if settings.key was lost.
    let a = Auth {
        salt: raw[40..56].try_into().map_err(|_| error())?,
        verifier: raw[56..88].try_into().map_err(|_| error())?,
        mac: [0; 64],
    };
    *s = Settings {
        auth: Some(a),
        tampered: true,
        protect_encryption: raw[88] == 1,
        allow_reveal: false,
        ..Settings::default()
    };
    Ok(())
}
