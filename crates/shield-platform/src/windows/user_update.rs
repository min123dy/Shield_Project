//! Per-user Windows Installer updates. No elevation, no machine helper and no caller-supplied paths.
use super::{fs, install};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    MsiEnumRelatedProductsW, MsiGetComponentPathExW, MsiGetProductInfoExW, INSTALLSTATE_LOCAL, MSIINSTALLCONTEXT_USERUNMANAGED,
};

pub const ARG: &str = "--install-user-update";
const RUNNER: &str = "shield-user-update.exe";
const FAMILY: &str = "{6B1E5C0A-3D7F-4C52-9A1B-0F8E2D4C7A91}";
const GUI: &str = "{2149D7DF-3449-5EC9-9F05-D5D77B0E8A13}";
const CLI: &str = "{50338B79-36DE-5605-9117-ED7A4F0FD500}";

fn component(product: &[u16; 39], guid: &str) -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // MSI buffers include room for NUL on input. On success the length excludes it.
    let state = unsafe {
        MsiGetComponentPathExW(product.as_ptr(), fs::wstr(guid).as_ptr(), std::ptr::null(), MSIINSTALLCONTEXT_USERUNMANAGED, buf.as_mut_ptr(), &mut len)
    };
    (state == INSTALLSTATE_LOCAL).then(|| PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

fn same_path(a: &Path, b: &Path) -> bool {
    fs::path_key(a) == fs::path_key(b)
}

fn matching_product(product: &[u16; 39], dir: &Path, version: &str) -> Option<PathBuf> {
    let mut buf = [0u16; 64];
    let mut len = buf.len() as u32;
    let status = unsafe {
        MsiGetProductInfoExW(product.as_ptr(), std::ptr::null(), MSIINSTALLCONTEXT_USERUNMANAGED, fs::wstr("VersionString").as_ptr(), buf.as_mut_ptr(), &mut len)
    };
    if status != 0 || !buf[..len as usize].iter().copied().eq(version.encode_utf16()) {
        return None;
    }
    let gui = component(product, GUI)?;
    let cli = component(product, CLI)?;
    if !same_path(&gui, &dir.join("shield-gui.exe")) || !same_path(&cli, &dir.join("shield.exe")) {
        return None;
    }
    for path in [&gui, &cli] {
        let m = std::fs::symlink_metadata(path).ok()?;
        if !m.is_file() || fs::is_reparse(&m) {
            return None;
        }
    }
    Some(cli)
}

/// Both key paths must belong to the same current-user Shield MSI. A folder name or
/// an uninstall registry entry alone is insufficient. Never accept an unknown token.
fn registered_cli(version: &str) -> Option<PathBuf> {
    if install::elevation() != Some(false) {
        return None;
    }
    let root = install::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_UserProgramFiles)?;
    let dir = root.join("Shield");
    let _root = fs::open_dir_held(&root).ok()?;
    let _dir = fs::open_dir_held(&dir).ok()?;
    let family = fs::wstr(FAMILY);
    for i in 0..64 {
        let mut product = [0u16; 39];
        if unsafe { MsiEnumRelatedProductsW(family.as_ptr(), 0, i, product.as_mut_ptr()) } != 0 {
            break;
        }
        if let Some(cli) = matching_product(&product, &dir, version) {
            return Some(cli);
        }
    }
    None
}

fn installed_path(me: &Path, cli: &Path) -> bool {
    same_path(me, cli) || same_path(me, &cli.with_file_name("shield-gui.exe"))
}

pub fn current_install() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let cli = registered_cli(env!("CARGO_PKG_VERSION"))?;
    installed_path(&me, &cli).then_some(cli)
}

/// Deny writes and replacement through the complete verification and MSI run.
pub fn pin(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
    let f = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let id = fs::file_id(&f)?;
    if id.special || id.nlink != 1 || !f.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular update file"));
    }
    Ok(f)
}

fn private_download(dir: &Path) -> io::Result<(File, File)> {
    let root = std::env::temp_dir().join("shield-update");
    let id = dir.file_name().and_then(|s| s.to_str()).and_then(|s| s.strip_prefix("dl-")).unwrap_or("");
    if !dir.is_absolute() || !dir.parent().is_some_and(|p| same_path(p, &root)) || id.len() != 24 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("invalid update directory"));
    }
    let locks = (fs::open_dir_held(&root)?, fs::open_dir_held(dir)?);
    if !fs::is_private_dir(&root) || !fs::is_private_dir(dir) {
        return Err(io::Error::other("untrusted update directory"));
    }
    Ok(locks)
}

/// Start a verified copy of the installed console outside the installation directory.
/// Confirm only once the second process holds the package and has verified it again.
pub fn start(dir: &Path, version: &str, bytes: &[u8], expected: &[u8; 32]) -> io::Result<()> {
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    if current_install().is_none() {
        return Err(io::Error::other("not a per-user Shield installation"));
    }
    let _dirs = private_download(dir)?;
    let exe = dir.join(RUNNER);
    fs::create_private_file(&exe)?.write_all(bytes)?;
    let guard = pin(&exe)?;
    if crate::bounded::read_limited(&guard, bytes.len() as u64)? != bytes {
        return Err(io::Error::other("installer helper changed"));
    }
    let mut child = Command::new(&exe)
        .arg(ARG).arg(version).arg(std::process::id().to_string())
        .current_dir(fs::system_dir().ok_or_else(|| io::Error::other("System32"))?)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let mut input = child.stdin.take().ok_or_else(|| io::Error::other("no confirmation pipe"))?;
    input.write_all(expected)?;
    let mut output = child.stdout.take().ok_or_else(|| io::Error::other("no update handshake"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut ready = [0u8];
        let _ = tx.send(output.read_exact(&mut ready).is_ok() && ready == [1]);
    });
    if rx.recv_timeout(Duration::from_secs(45)) != Ok(true) {
        return Err(io::Error::other("per-user update verification failed"));
    }
    input.write_all(&[1])
}

fn installer(msi: &Path) -> io::Result<Command> {
    let mut command = Command::new(fs::system_dir().ok_or_else(|| io::Error::other("System32"))?.join("msiexec.exe"));
    command.arg("/i").arg(msi).args(["ALLUSERS=2", "MSIINSTALLPERUSER=1", "/qb", "/norestart"]);
    Ok(command)
}

/// Called in the copied console only. Supply no arbitrary installer path or command.
/// The confirmation channel and process handle are live before the parent may exit.
pub fn run(args: &[String], name: impl Fn(&str) -> Option<String>, check: impl Fn(&Path, &str, &[u8; 32]) -> Result<(), String>) -> io::Result<i32> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    let bad = || io::Error::other("invalid update handoff");
    let [version, pid] = args else { return Err(bad()) };
    let me = std::env::current_exe()?;
    let dir = me.parent().ok_or_else(bad)?;
    let _dirs = private_download(dir)?;
    if !same_path(&me, &dir.join(RUNNER)) || registered_cli(env!("CARGO_PKG_VERSION")).is_none() {
        return Err(bad());
    }
    let pid = pid.parse::<u32>().map_err(|_| bad())?;
    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if h == 0 {
        return Err(io::Error::last_os_error());
    }
    let parent = unsafe { OwnedHandle::from_raw_handle(h as _) };
    let pkg = dir.join(name(version).ok_or_else(bad)?);
    if pkg.parent() != Some(dir) || pkg.extension().is_none_or(|e| e != "msi") {
        return Err(bad());
    }
    let lock = pin(&pkg)?;
    let mut expected = [0u8; 32];
    io::stdin().read_exact(&mut expected)?;
    check(dir, version, &expected).map_err(io::Error::other)?;
    io::stdout().write_all(&[1])?;
    io::stdout().flush()?;
    let mut confirm = [0u8];
    io::stdin().read_exact(&mut confirm)?;
    if confirm != [1] {
        return Err(bad());
    }
    let result = (|| {
        if unsafe { WaitForSingleObject(parent.as_raw_handle() as _, 60_000) } != WAIT_OBJECT_0
            || registered_cli(env!("CARGO_PKG_VERSION")).is_none() {
            return Err(bad());
        }
        check(dir, version, &expected).map_err(io::Error::other)?;
        Ok(installer(&pkg)?.status()?.code().unwrap_or(1))
    })();
    drop(lock);
    let _ = std::fs::remove_file(pkg);
    // The main window has exited. Surface a failed launch or MSI error to the user.
    if !matches!(result, Ok(0 | 1602 | 1641 | 3010)) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let code = result.as_ref().copied().unwrap_or(1);
        let text = fs::wstr(&format!("Shield 업데이트 실패 / Update failed ({code})\n다른 Shield 창을 닫고 다시 시도하세요.\nClose other Shield windows and retry."));
        unsafe { MessageBoxW(0, text.as_ptr(), fs::wstr("Shield").as_ptr(), MB_OK | MB_ICONERROR) };
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_installed_program_names_can_use_a_user_msi() {
        let cli = Path::new(r"C:\User Programs\Shield\shield.exe");
        assert!(installed_path(cli, cli));
        assert!(installed_path(Path::new(r"C:\USER Programs\Shield\shield-gui.exe"), cli));
        for p in [r"C:\Downloads\shield.exe", r"C:\User Programs\Shield\shield_portable.exe", r"C:\User Programs\Shield2\shield-gui.exe"] {
            assert!(!installed_path(Path::new(p), cli));
        }
        assert!(current_install().is_none());
        let pkg = Path::new(r"C:\My Temp\Shield update.msi");
        let command = installer(pkg).unwrap();
        assert!(Path::new(command.get_program()).is_absolute());
        assert_eq!(command.get_args().collect::<Vec<_>>(), ["/i", pkg.to_str().unwrap(), "ALLUSERS=2", "MSIINSTALLPERUSER=1", "/qb", "/norestart"]);
    }

    #[test]
    fn package_cannot_be_written_or_replaced_while_pinned() {
        let file = std::env::temp_dir().join(format!("shield-update-pin-{}.msi", std::process::id()));
        fs::create_private_file(&file).unwrap().write_all(b"data").unwrap();
        let guard = pin(&file).unwrap();
        assert!(std::fs::write(&file, b"other").is_err());
        assert!(std::fs::remove_file(&file).is_err());
        drop(guard);
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    #[ignore = "requires a real per-user installation matching the supplied version"]
    fn registered_user_msi_matches_both_installed_components() {
        let v = std::env::var("SHIELD_TEST_MSI_VERSION").unwrap();
        let cli = registered_cli(&v).expect("unmanaged user MSI");
        assert!(installed_path(&cli, &cli));
        assert!(registered_cli("0.0.0").is_none());
        assert!(current_install().is_none());
    }
}
