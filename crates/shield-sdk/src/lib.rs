//! Small, synchronous C ABI. The only unsafe operations borrow caller-owned
//! inputs for the duration of a call. No Rust allocation crosses the ABI by ownership.
#![deny(unsafe_op_in_unsafe_fn)]
use shield_core::{
    container, crypto, engine, format, harden, i18n, keyfile, lock, password, progress,
};
use std::{
    cell::RefCell,
    ffi::{c_char, CStr, CString},
    path::PathBuf,
    sync::Mutex,
};

const INVALID: i32 = 1;
const POLICY: i32 = 2;
const BUSY: i32 = 3;
const AUTH: i32 = 4;
const FAILED: i32 = 5;
const INTERNAL: i32 = 6;
type Error = (i32, String);
type Result<T> = std::result::Result<T, Error>;

// The engine shares progress and cancellation state. Never allow an operation
// on one thread to clear another operation's diagnostics or cancel flag.
static ACTIVE: Mutex<()> = Mutex::new(());
thread_local! {
    static LAST: RefCell<(CString, CString)> = RefCell::default();
}

#[repr(C)]
pub struct Credentials {
    pub password: *const u8,
    pub password_len: usize,
    pub pim: u32,
    pub key_file: *const c_char,
}

#[no_mangle]
pub extern "C" fn shield_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn shield_abi_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn shield_last_message() -> *const c_char {
    LAST.try_with(|r| r.borrow().0.as_ptr())
        .unwrap_or(c"".as_ptr())
}

#[no_mangle]
pub extern "C" fn shield_last_output() -> *const c_char {
    LAST.try_with(|r| r.borrow().1.as_ptr())
        .unwrap_or(c"".as_ptr())
}

fn finish(code: i32, message: String, output: PathBuf) -> i32 {
    let _ = LAST.try_with(|r| {
        *r.borrow_mut() = (
            CString::new(message.replace('\0', "�")).unwrap_or_default(),
            CString::new(output.to_string_lossy().as_bytes()).unwrap_or_default(),
        )
    });
    code
}

fn failure(message: String) -> Error {
    let code = if lock::is_busy(&message) {
        BUSY
    } else if [format::C_BAD, format::C_SIZE, container::C_OPEN_BAD]
        .iter()
        .any(|c| i18n::has_code(&message, c))
    {
        AUTH
    } else {
        FAILED
    };
    (code, message)
}

fn invalid(reason: &str) -> Error {
    (INVALID, reason.into())
}

unsafe fn path(raw: *const c_char) -> Result<PathBuf> {
    if raw.is_null() {
        return Err(invalid("A required path is null."));
    }
    // SAFETY: the caller supplies a readable NUL-terminated string.
    let s = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .map_err(|_| invalid("Paths must be UTF-8."))?;
    if s.is_empty() || s.len() > 131072 {
        return Err(invalid("Empty path or path too long."));
    }
    std::path::absolute(s).map_err(|e| invalid(&e.to_string()))
}

unsafe fn credentials(
    raw: *const Credentials,
    encrypt: bool,
) -> Result<(crypto::Cred, Vec<PathBuf>)> {
    // SAFETY: the caller supplies a valid, aligned record and immutable buffers.
    let c = unsafe { raw.as_ref() }.ok_or_else(|| invalid("Missing credentials."))?;
    if c.pim > format::MAX_PIM
        || c.password_len > harden::SECRET_CAP
        || (c.password.is_null() && c.password_len != 0)
    {
        return Err(invalid("Check the PIM and password buffer length."));
    }
    let bytes = if c.password_len == 0 {
        &[][..]
    } else {
        // SAFETY: checked for null and bounded above, readable by contract.
        unsafe { std::slice::from_raw_parts(c.password, c.password_len) }
    };
    let s = std::str::from_utf8(bytes).map_err(|_| invalid("Password must be UTF-8."))?;
    if s.contains(['\0', '\r', '\n']) || (s.is_empty() && c.key_file.is_null()) {
        return Err(invalid("Provide credentials without NUL or line breaks."));
    }
    let files = if c.key_file.is_null() {
        vec![]
    } else {
        // SAFETY: the key path has the same contract as the data paths.
        vec![unsafe { path(c.key_file)? }]
    };
    let pw = password::normalize(s);
    if pw.len() > harden::SECRET_CAP {
        return Err(invalid("Normalized password exceeds 256 bytes."));
    }
    if encrypt {
        // Preserve legacy input for recovery. GUI and CLI omit control characters.
        if s.chars().any(char::is_control) {
            return Err(invalid("New passwords cannot include control characters."));
        }
        let check = engine::check_new_password(s, None, false, c.pim, !files.is_empty());
        let reason = check.all().next().cloned();
        if let Some(reason) = reason {
            return Err((POLICY, reason));
        }
    }
    let kf = keyfile::keyfile_opt(&files).map_err(failure)?;
    Ok((crypto::Cred { pw, kf, pim: c.pim }, files))
}

fn run(job: impl FnOnce() -> Result<(PathBuf, String)>) -> i32 {
    let Ok(_guard) = ACTIVE.try_lock() else {
        return finish(BUSY, "Shield is already working.".into(), PathBuf::new());
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        shield_core::entropy::disable_background();
        i18n::set_lang(i18n::system_lang());
        let (status, mut message, output) = match job() {
            Ok((out, msg)) => (0, msg, out),
            Err((code, msg)) => (code, msg, PathBuf::new()),
        };
        for warning in progress::take_cleanup_warnings() {
            message.push_str(" · ");
            message.push_str(&warning);
        }
        finish(status, message, output)
    }));
    outcome.unwrap_or_else(|_| {
        progress::take_cleanup_warnings();
        finish(
            INTERNAL,
            "Shield operation interrupted by an internal error.".into(),
            PathBuf::new(),
        )
    })
}

/// Create a new container without changing the input.
///
/// # Safety
/// Paths must point to live NUL-terminated UTF-8 strings. The credentials
/// record and its indicated buffers must be readable and immutable until return.
#[no_mangle]
pub unsafe extern "C" fn shield_encrypt_utf8(
    src: *const c_char,
    dst: *const c_char,
    raw: *const Credentials,
) -> i32 {
    // SAFETY: the caller provides the same pointer guarantees as encrypt().
    unsafe { encrypt(src, dst, raw, false, None) }
}

/// Encrypt the payload with Serpent-256-CTR inside XChaCha20-Poly1305.
/// The resulting container requires Shield 3.3.0 or later.
///
/// # Safety
/// All pointers have the same requirements as [shield_encrypt_utf8].
#[no_mangle]
pub unsafe extern "C" fn shield_encrypt_serpent_utf8(
    src: *const c_char,
    dst: *const c_char,
    raw: *const Credentials,
) -> i32 {
    // SAFETY: the caller provides the same pointer guarantees as encrypt().
    unsafe { encrypt(src, dst, raw, true, None) }
}

/// Write numbered parts of at most part_bytes bytes. The destination is the
/// .shd base path. shield_last_output returns the first part.
///
/// # Safety
/// All pointers have the same requirements as [shield_encrypt_utf8].
#[no_mangle]
pub unsafe extern "C" fn shield_encrypt_parts_utf8(
    src: *const c_char,
    dst: *const c_char,
    raw: *const Credentials,
    part_bytes: u64,
    serpent: u32,
) -> i32 {
    if serpent > 1 || part_bytes < 1024 || !part_bytes.is_multiple_of(1024) {
        return run(|| Err(invalid("Expected whole KiB and a Serpent flag of 0 or 1.")));
    }
    // SAFETY: the caller provides the same pointer guarantees as encrypt().
    unsafe { encrypt(src, dst, raw, serpent == 1, Some(part_bytes)) }
}

unsafe fn encrypt(
    src: *const c_char,
    dst: *const c_char,
    raw: *const Credentials,
    serpent: bool,
    split_bytes: Option<u64>,
) -> i32 {
    run(|| {
        // SAFETY: borrowed only within this synchronous call.
        let (src, dst, (cred, files)) =
            unsafe { (path(src)?, path(dst)?, credentials(raw, true)?) };
        let opts = engine::Opts {
            split_bytes,
            serpent,
            shred_src: false,
            wipe_free_after: false,
            passes: shield_core::wipe::Passes::Three,
            streams: engine::StreamPolicy::Ask,
            keyfiles: files,
            strength: shield_core::compress::Strength::Auto,
        };
        let msg = engine::do_encrypt(&src, &dst, &cred, &opts).map_err(failure)?;
        let output = if split_bytes.is_some() {
            shield_core::volumes::first(&dst)
        } else {
            dst
        };
        Ok((output, msg))
    })
}

/// Extract into an existing directory and return the actual path via shield_last_output.
///
/// # Safety
/// All pointers have the same requirements as [shield_encrypt_utf8].
#[no_mangle]
pub unsafe extern "C" fn shield_decrypt_utf8(
    src: *const c_char,
    dir: *const c_char,
    raw: *const Credentials,
) -> i32 {
    run(|| {
        // SAFETY: borrowed only within this synchronous call.
        let (src, dir, (cred, _)) = unsafe { (path(src)?, path(dir)?, credentials(raw, false)?) };
        if !dir.is_dir() {
            return Err(invalid("The output directory must already exist."));
        }
        engine::do_decrypt_with_path(&src, &dir, &cred, engine::DecOpts::default()).map_err(failure)
    })
}

/// Authenticate the header and every encrypted chunk without extraction.
///
/// # Safety
/// All pointers have the same requirements as [shield_encrypt_utf8].
#[no_mangle]
pub unsafe extern "C" fn shield_verify_utf8(src: *const c_char, raw: *const Credentials) -> i32 {
    run(|| {
        // SAFETY: borrowed only within this synchronous call.
        let (src, (cred, _)) = unsafe { (path(src)?, credentials(raw, false)?) };
        let message = shield_core::volumes::verify(&src, &cred).map_err(failure)?;
        Ok((PathBuf::new(), message))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null;

    #[test]
    fn input_contract() {
        let mut c = Credentials {
            password: null(),
            password_len: 1,
            pim: 12,
            key_file: null(),
        };
        unsafe {
            assert!(credentials(null(), false).is_err());
            assert!(credentials(&c, false).is_err());
            c.password = b"x".as_ptr();
            c.password_len = 257;
            assert!(credentials(&c, false).is_err());
            c.password_len = 1;
            assert_eq!(credentials(&c, true).err().unwrap().0, POLICY);
            assert!(credentials(&c, false).is_ok());
            let tabbed = b"Violet9!Harbor37=\tMaple#Kite";
            c.password = tabbed.as_ptr();
            c.password_len = tabbed.len();
            assert_eq!(credentials(&c, true).err().unwrap().0, 1);
            assert!(credentials(&c, false).is_ok());
            c.pim = 65;
            assert!(credentials(&c, false).is_err());
            assert!(path(null()).is_err());
            assert!(path(c"".as_ptr()).is_err());
            assert!(path(c"\xff".as_ptr()).is_err());
        }
    }

    #[test]
    fn abi_and_diagnostics() {
        assert_eq!(shield_abi_version(), 1);
        assert_eq!(
            unsafe { CStr::from_ptr(shield_version()) }
                .to_str()
                .unwrap(),
            env!("CARGO_PKG_VERSION")
        );
        let _guard = ACTIVE.lock().unwrap();
        finish(0, "main".into(), PathBuf::from("result"));
        std::thread::spawn(|| {
            assert_eq!(run(|| unreachable!()), BUSY);
            assert_eq!(unsafe { CStr::from_ptr(shield_last_output()) }, c"");
        })
        .join()
        .unwrap();
        assert_eq!(unsafe { CStr::from_ptr(shield_last_output()) }, c"result");
        drop(_guard);
        assert_eq!(run(|| panic!("test panic")), INTERNAL);
        assert_eq!(unsafe { CStr::from_ptr(shield_last_output()) }, c"");
        assert_eq!(unsafe { shield_verify_utf8(null(), null()) }, INVALID);
    }
}
