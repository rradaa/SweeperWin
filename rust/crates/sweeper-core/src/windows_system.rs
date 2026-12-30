//! Native Windows runtime detection, privilege inspection, NTFS-safe file
//! helpers, and OS shell/dialog integrations.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use sysinfo::{Pid, ProcessRefreshKind, RefreshKind, System};

use crate::types::{EngineProfileTier, EnvironmentMode};

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Hardens the current process DLL search order on Windows by restricting default
/// searches to `System32` and clearing the current working directory from the DLL
/// search path (`SEC-01`). Safe no-op on non-Windows platforms.
pub fn harden_process_dll_search_order() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
            fn SetDllDirectoryW(lp_path_name: *const u16) -> i32;
        }
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
        unsafe {
            let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
            let empty_w: [u16; 1] = [0];
            let _ = SetDllDirectoryW(empty_w.as_ptr());
        }
    }
}

/// Sets the Windows console input and output code pages to UTF-8 (`65001`).
/// Safe no-op on non-Windows platforms.
pub fn set_console_utf8() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetConsoleOutputCP(w_code_page_id: u32) -> i32;
            fn SetConsoleCP(w_code_page_id: u32) -> i32;
        }
        const CP_UTF8: u32 = 65001;
        unsafe {
            let _ = SetConsoleOutputCP(CP_UTF8);
            let _ = SetConsoleCP(CP_UTF8);
        }
    }
}

#[cfg(windows)]
fn get_windows_directory() -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    } else if len as usize >= buf.len() {
        let mut big = vec![0u16; len as usize + 1];
        let len2 = unsafe { GetWindowsDirectoryW(big.as_mut_ptr(), big.len() as u32) };
        if len2 > 0 && (len2 as usize) < big.len() {
            let s = String::from_utf16_lossy(&big[..len2 as usize]);
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    PathBuf::from(r"C:\Windows")
}

#[cfg(windows)]
fn get_system32_directory() -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    } else if len as usize >= buf.len() {
        let mut big = vec![0u16; len as usize + 1];
        let len2 = unsafe { GetSystemDirectoryW(big.as_mut_ptr(), big.len() as u32) };
        if len2 > 0 && (len2 as usize) < big.len() {
            let s = String::from_utf16_lossy(&big[..len2 as usize]);
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    get_windows_directory().join("System32")
}

/// Returns the root directory of the active Windows OS volume (e.g. `D:\`) using
/// `GetWindowsDirectoryW` instead of hardcoding `C:\`.
pub fn get_system_drive_root() -> PathBuf {
    #[cfg(windows)]
    {
        let win_dir = get_windows_directory();
        let s = win_dir.to_string_lossy();
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(format!("{}:\\", bytes[0] as char));
        }
        PathBuf::from(r"C:\")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

/// Resolves a known Windows system binary name to its verified absolute path under
/// `System32` / `WindowsDir` via Win32 `GetSystemDirectoryW` and `GetWindowsDirectoryW`
/// without consulting `%PATH%`, `%SystemRoot%`, or the current working directory.
pub fn resolve_system32_binary(name: &str) -> PathBuf {
    let trimmed = name.trim();
    #[cfg(windows)]
    {
        let win_dir = get_windows_directory();
        let sys32 = get_system32_directory();

        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.contains('\0')
        {
            return sys32.join("__invalid_system_binary__.exe");
        }

        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "powershell" | "powershell.exe" => {
                let ps = sys32
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe");
                if ps.is_file() {
                    ps
                } else {
                    sys32.join("powershell.exe")
                }
            }
            "regedit" | "regedit.exe" => {
                let win_regedit = win_dir.join("regedit.exe");
                if win_regedit.is_file() {
                    win_regedit
                } else {
                    sys32.join("regedit.exe")
                }
            }
            "explorer" | "explorer.exe" => {
                let win_explorer = win_dir.join("explorer.exe");
                if win_explorer.is_file() {
                    win_explorer
                } else {
                    sys32.join("explorer.exe")
                }
            }
            "reg" | "reg.exe" => sys32.join("reg.exe"),
            "net" | "net.exe" => sys32.join("net.exe"),
            "icacls" | "icacls.exe" => sys32.join("icacls.exe"),
            "cmd" | "cmd.exe" => sys32.join("cmd.exe"),
            "sc" | "sc.exe" => sys32.join("sc.exe"),
            "schtasks" | "schtasks.exe" => sys32.join("schtasks.exe"),
            "taskkill" | "taskkill.exe" => sys32.join("taskkill.exe"),
            "msiexec" | "msiexec.exe" => sys32.join("msiexec.exe"),
            "rundll32" | "rundll32.exe" => sys32.join("rundll32.exe"),
            "wscript" | "wscript.exe" => sys32.join("wscript.exe"),
            "cscript" | "cscript.exe" => sys32.join("cscript.exe"),
            "mmc" | "mmc.exe" => sys32.join("mmc.exe"),
            "rstrui" | "rstrui.exe" => sys32.join("rstrui.exe"),
            "control" | "control.exe" => sys32.join("control.exe"),
            "notepad" | "notepad.exe" => sys32.join("notepad.exe"),
            _ => {
                let exe_name = if lower.ends_with(".exe") {
                    trimmed.to_string()
                } else {
                    format!("{trimmed}.exe")
                };
                sys32.join(exe_name)
            }
        }
    }
    #[cfg(not(windows))]
    {
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.contains('\0')
        {
            return PathBuf::from("/usr/bin/__invalid_system_binary__");
        }
        PathBuf::from("/usr/bin").join(trimmed)
    }
}

/// Returns `true` if Windows file attributes mark a reparse point (symlink/junction/mount)
/// or an offline/cloud-only placeholder (e.g. OneDrive Files On-Demand).
pub fn is_windows_reparse_or_offline(attrs: u32) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    (attrs
        & (FILE_ATTRIBUTE_REPARSE_POINT
            | FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        != 0
}

/// Checks via `symlink_metadata` whether `path` is a symlink, NTFS junction/mount point,
/// or offline/OneDrive cloud placeholder without following links or triggering hydration.
pub fn is_path_reparse_or_offline(path: &Path) -> bool {
    #[cfg(windows)]
    let check_path = if path.as_os_str().len() >= 240 && path.is_absolute() {
        to_windows_verbatim_path(path)
    } else {
        path.to_path_buf()
    };
    #[cfg(not(windows))]
    let check_path = path.to_path_buf();

    let Ok(meta) = std::fs::symlink_metadata(&check_path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        is_windows_reparse_or_offline(meta.file_attributes())
    }
    #[cfg(not(windows))]
    false
}

/// Returns `true` if `path` or any existing ancestor directory is a symlink,
/// NTFS junction/mount point, or offline/cloud-only reparse point.
pub fn has_reparse_ancestor_or_file(path: &Path) -> bool {
    let clean = crate::security::strip_windows_verbatim_prefix(path);
    for anc in clean.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if is_path_reparse_or_offline(anc) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
#[allow(dead_code)]
#[repr(C)]
struct WinFileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(windows)]
#[allow(dead_code)]
#[repr(C)]
struct WinByHandleFileInformation {
    dw_file_attributes: u32,
    ft_creation_time: WinFileTime,
    ft_last_access_time: WinFileTime,
    ft_last_write_time: WinFileTime,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

/// Returns the NTFS/filesystem hard-link count for `path` without following reparse points,
/// or `None` if the count cannot be determined.
pub fn file_link_count(path: &Path) -> Option<u32> {
    file_identity(path).map(|(_, _, count)| count)
}

/// Volume, object index and link count from the same non-following handle.
pub(crate) fn file_identity(path: &Path) -> Option<(u64, u64, u32)> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileW(
                lp_file_name: *const u16,
                dw_desired_access: u32,
                dw_share_mode: u32,
                lp_security_attributes: *const c_void,
                dw_creation_disposition: u32,
                dw_flags_and_attributes: u32,
                h_template_file: *mut c_void,
            ) -> *mut c_void;
            fn GetFileInformationByHandle(
                h_file: *mut c_void,
                lp_file_information: *mut WinByHandleFileInformation,
            ) -> i32;
            fn CloseHandle(h_object: *mut c_void) -> i32;
        }

        const INVALID_HANDLE_VALUE: isize = -1;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_SHARE_ALL: u32 = 0x0001 | 0x0002 | 0x0004;
        const OPEN_EXISTING: u32 = 3;

        let clean = crate::security::strip_windows_verbatim_prefix(path);
        let open_path = if clean.as_os_str().len() >= 240 && clean.is_absolute() {
            to_windows_verbatim_path(&clean)
        } else {
            clean
        };
        let mut wide: Vec<u16> = open_path.as_os_str().encode_wide().collect();
        wide.push(0);

        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_ALL,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || (handle as isize) == INVALID_HANDLE_VALUE {
            return None;
        }

        let mut info = WinByHandleFileInformation {
            dw_file_attributes: 0,
            ft_creation_time: WinFileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            ft_last_access_time: WinFileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            ft_last_write_time: WinFileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            dw_volume_serial_number: 0,
            n_file_size_high: 0,
            n_file_size_low: 0,
            n_number_of_links: 0,
            n_file_index_high: 0,
            n_file_index_low: 0,
        };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        unsafe {
            CloseHandle(handle);
        }
        if ok != 0 {
            Some((
                u64::from(info.dw_volume_serial_number),
                (u64::from(info.n_file_index_high) << 32) | u64::from(info.n_file_index_low),
                info.n_number_of_links,
            ))
        } else {
            None
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .ok()
            .and_then(|m| Some((m.dev(), m.ino(), u32::try_from(m.nlink()).ok()?)))
    }
    #[cfg(all(not(windows), not(unix)))]
    {
        let _ = path;
        None
    }
}

/// Generates a collision-free temporary file path in the same directory as `target`
/// using the current PID and a process-wide monotonic atomic counter.
pub fn unique_temp_path(target: &Path, suffix: &str) -> PathBuf {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stem = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    target.with_file_name(format!("{stem}.{pid}.{seq}.{suffix}"))
}

/// Atomically creates an exclusive temporary file next to `target` using a CSPRNG hex
/// suffix (`rand::thread_rng()`), `create_new(true)`, and `FILE_FLAG_OPEN_REPARSE_POINT`
/// on Windows, retrying up to 8 times on `AlreadyExists`. Rejects reparse/symlink ancestors.
pub fn create_exclusive_temp_file(
    target: &Path,
    suffix: &str,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    use rand::RngCore;

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() && has_reparse_ancestor_or_file(parent) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Geçici dosya hedefinde sembolik bağlantı veya reparse noktası tespit edildi.",
            ));
        }
    }

    let pid = std::process::id();
    let stem = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    let clean_suffix = suffix.trim_start_matches('.');

    for _attempt in 0..8 {
        let mut rnd = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut rnd);
        let hex_tok = hex::encode(rnd);
        let candidate = target.with_file_name(format!("{stem}.{pid}.{hex_tok}.{clean_suffix}"));
        #[cfg(windows)]
        let open_candidate = if candidate.as_os_str().len() >= 240 && candidate.is_absolute() {
            to_windows_verbatim_path(&candidate)
        } else {
            candidate.clone()
        };
        #[cfg(not(windows))]
        let open_candidate = candidate.clone();

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        match opts.open(&open_candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "Benzersiz geçici dosya oluşturulamadı.",
    ))
}

/// Resolves the active environment mode (`windows-native` on Windows unless disabled).
pub fn resolve_environment_mode(platform: &str, env_override: Option<&str>) -> EnvironmentMode {
    if platform == "win32" || platform == "windows" {
        if env_override
            .map(|v| v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(false)
        {
            EnvironmentMode::WindowsSandbox
        } else {
            EnvironmentMode::WindowsNative
        }
    } else {
        EnvironmentMode::WindowsSandbox
    }
}

pub fn get_environment_mode() -> EnvironmentMode {
    #[cfg(any(test, debug_assertions))]
    let override_val = std::env::var("SWEEPER_NATIVE_WINDOWS").ok();
    #[cfg(not(any(test, debug_assertions)))]
    let override_val: Option<String> = None;

    resolve_environment_mode(std::env::consts::OS, override_val.as_deref())
}

#[cfg(windows)]
fn get_known_roaming_appdata_dir() -> Option<PathBuf> {
    use std::ffi::c_void;
    use win_com::Guid;

    // FOLDERID_RoamingAppData = {3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}
    const FOLDERID_ROAMING_APPDATA: Guid = Guid {
        data1: 0x3eb6_85db,
        data2: 0x65f9,
        data3: 0x4cf6,
        data4: [0xa0, 0x3a, 0xe3, 0xef, 0x65, 0x72, 0x9f, 0x3d],
    };

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    let mut ptr: *mut u16 = std::ptr::null_mut();
    let hr = unsafe {
        SHGetKnownFolderPath(&FOLDERID_ROAMING_APPDATA, 0, std::ptr::null_mut(), &mut ptr)
    };
    if hr < 0 || ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let s = String::from_utf16_lossy(slice);
        CoTaskMemFree(ptr as *mut c_void);
        if s.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }
}

/// Resolves the persistent per-user configuration & app-data root directory.
pub fn get_persistent_data_dir() -> PathBuf {
    #[cfg(any(test, debug_assertions))]
    if let Ok(custom) = std::env::var("SWEEPER_DATA_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(windows)]
    {
        if let Ok(app_data) = std::env::var("APPDATA") {
            let trimmed = app_data.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_absolute() {
                    return p.join("SweeperWin");
                }
            }
        }
        if let Some(roaming) = get_known_roaming_appdata_dir() {
            return roaming.join("SweeperWin");
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join("AppData")
                    .join("Roaming")
                    .join("SweeperWin");
            }
        }
        #[cfg(not(any(test, debug_assertions)))]
        return get_system_drive_root()
            .join("ProgramData")
            .join("SweeperWin");
        #[cfg(any(test, debug_assertions))]
        return std::env::temp_dir().join("SweeperWin");
    }

    #[cfg(not(windows))]
    {
        #[cfg(target_os = "macos")]
        {
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("SweeperWin");
            }
        }

        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("SweeperWin");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("SweeperWin");
        }

        #[cfg(any(test, debug_assertions))]
        {
            std::env::temp_dir().join("SweeperWin")
        }
        #[cfg(not(any(test, debug_assertions)))]
        {
            PathBuf::from("/var/lib/SweeperWin")
        }
    }
}

/// Checks whether the current process has Administrator privileges on Windows.
/// Uses `<System32>\net.exe session` (zero UAC prompt) and caches the result for the process lifetime.
pub async fn detect_windows_elevation() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    if let Some(val) = CACHED.get() {
        return *val;
    }

    #[cfg(windows)]
    let elevated = {
        let net_bin = resolve_system32_binary("net.exe");
        let mut cmd = tokio::process::Command::new(net_bin);
        cmd.arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        tokio::time::timeout(Duration::from_secs(2), cmd.status())
            .await
            .map(|res| res.map(|s| s.success()).unwrap_or(false))
            .unwrap_or(false)
    };

    #[cfg(not(windows))]
    let elevated = false;

    *CACHED.get_or_init(|| elevated)
}

/// Clears the Windows Read-Only attribute on a file so unlink or overwrite does not fail.
pub async fn clear_read_only_if_needed(abs_path: &Path) {
    #[cfg(windows)]
    {
        if let Ok(meta) = tokio::fs::symlink_metadata(abs_path).await {
            if meta.file_type().is_symlink() {
                return;
            }
            let mut perms = meta.permissions();
            if perms.readonly() {
                // On Windows, `set_readonly(false)` clears the NTFS read-only attribute only.
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = tokio::fs::set_permissions(abs_path, perms).await;
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = abs_path;
    }
}

/// Performs `rename` with short backoff retries on Windows (antivirus/indexer handles).
pub async fn rename_atomic_windows_safe(src: &Path, dest: &Path) -> std::io::Result<()> {
    let max_attempts = if cfg!(windows) { 4 } else { 1 };
    let mut last_err = None;

    for attempt in 0..max_attempts {
        match tokio::fs::rename(src, dest).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                let retryable = err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(5)
                    || err.raw_os_error() == Some(32);
                last_err = Some(err);
                if !retryable || attempt + 1 == max_attempts {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40 * (attempt as u64 + 1))).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

/// Opens a directory in Windows File Explorer without invoking a shell.
pub async fn open_folder_in_explorer(dir_path: &Path) -> bool {
    #[cfg(windows)]
    {
        if has_reparse_ancestor_or_file(dir_path) {
            return false;
        }
        if tokio::fs::create_dir_all(dir_path).await.is_err() {
            return false;
        }
        std::process::Command::new(resolve_system32_binary("explorer.exe"))
            .arg(dir_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        let _ = dir_path;
        false
    }
}

/// Converts an absolute Windows path to extended-length verbatim form (`\\?\...` or `\\?\UNC\...`).
pub fn to_windows_verbatim_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") {
        path.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{rest}"))
    } else if path.is_absolute() {
        PathBuf::from(format!(r"\\?\{raw}"))
    } else {
        path.to_path_buf()
    }
}

/// Panic-safe RAII guard that initializes COM as Single-Threaded Apartment (STA).
/// Only calls `CoUninitialize()` when `CoInitializeEx` returned `S_OK` or `S_FALSE`.
/// Never calls `CoUninitialize()` on `RPC_E_CHANGED_MODE` or failure HRESULTs.
pub struct ComStaGuard {
    #[cfg(windows)]
    should_uninit: bool,
}

impl ComStaGuard {
    pub fn enter() -> Self {
        #[cfg(windows)]
        {
            use std::ffi::c_void;
            #[link(name = "ole32")]
            extern "system" {
                fn CoInitializeEx(pv_reserved: *mut c_void, dw_coinit: u32) -> i32;
            }
            const COINIT_APARTMENTTHREADED: u32 = 0x2;
            const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
            const S_OK: i32 = 0;
            const S_FALSE: i32 = 1;
            const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

            let hr = unsafe {
                CoInitializeEx(
                    std::ptr::null_mut(),
                    COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
                )
            };
            let should_uninit = hr == S_OK || hr == S_FALSE;
            if !should_uninit && hr != RPC_E_CHANGED_MODE {
                // Keep thread apartment untouched on unexpected errors.
            }
            Self { should_uninit }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.should_uninit {
            #[link(name = "ole32")]
            extern "system" {
                fn CoUninitialize();
            }
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Returns `true` if `path` is a UNC network share (`\\server\share`, `\\?\UNC\...`)
/// or resides on a mapped remote network drive (`DRIVE_REMOTE`).
pub fn is_unc_or_network_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.len() >= 8
        && trimmed
            .get(..8)
            .map(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"))
            .unwrap_or(false)
    {
        return true;
    }
    if trimmed.starts_with(r"\\") && !trimmed.starts_with(r"\\?\") {
        return true;
    }
    if trimmed.starts_with("//") {
        return true;
    }
    #[cfg(windows)]
    {
        let clean = crate::security::strip_windows_verbatim_prefix(path);
        let s = clean.to_string_lossy();
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            use std::os::windows::ffi::OsStrExt;
            #[link(name = "kernel32")]
            extern "system" {
                fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
            }
            const DRIVE_REMOTE: u32 = 4;
            let root = format!("{}:\\", bytes[0] as char);
            let mut root_w: Vec<u16> = std::ffi::OsStr::new(&root).encode_wide().collect();
            root_w.push(0);
            let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
            if drive_type == DRIVE_REMOTE {
                return true;
            }
        }
    }
    false
}

/// Resolves Windows `subst` virtual drives (`\??\...`) to their real physical paths.
/// Rejects `subst` targets that point to UNC shares or form cycles.
pub fn resolve_subst_path(path: &Path) -> std::result::Result<PathBuf, String> {
    let mut current = crate::security::strip_windows_verbatim_prefix(path);
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn QueryDosDeviceW(
                lp_device_name: *const u16,
                lp_target_path: *mut u16,
                ucch_max: u32,
            ) -> u32;
        }
        const MAX_HOPS: usize = 8;
        for _ in 0..MAX_HOPS {
            let s = current.to_string_lossy().into_owned();
            let bytes = s.as_bytes();
            if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
                return Ok(current);
            }
            let dev = format!("{}:", bytes[0] as char);
            let mut dev_w: Vec<u16> = std::ffi::OsStr::new(&dev).encode_wide().collect();
            dev_w.push(0);
            let mut buf = vec![0u16; 1024];
            let len =
                unsafe { QueryDosDeviceW(dev_w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if len == 0 {
                return Ok(current);
            }
            let end = buf.iter().position(|&u| u == 0).unwrap_or(len as usize);
            let target = String::from_utf16_lossy(&buf[..end]);
            let target_lower = target.to_ascii_lowercase();
            if target_lower.starts_with(r"\??\unc\") {
                return Err("Sanal sürücü (subst) bir ağ paylaşımına işaret ediyor.".into());
            }
            if let Some(real_prefix) = target.strip_prefix(r"\??\") {
                let tail = s.get(2..).unwrap_or("").trim_start_matches(['\\', '/']);
                let base_clean = real_prefix.trim_end_matches(['\\', '/']);
                let next = if tail.is_empty() {
                    PathBuf::from(base_clean)
                } else {
                    PathBuf::from(format!(r"{base_clean}\{tail}"))
                };
                if next.to_string_lossy().eq_ignore_ascii_case(&s) {
                    return Err("Sanal sürücü (subst) döngüsel hedef içeriyor.".into());
                }
                current = crate::security::strip_windows_verbatim_prefix(&next);
                continue;
            }
            return Ok(current);
        }
        Err("Sanal sürücü (subst) çözümleme derinliği sınırı aşıldı.".into())
    }
    #[cfg(not(windows))]
    {
        Ok(current)
    }
}

/// Returns the system idle duration in seconds since last keyboard/mouse input.
/// Returns `None` on non-Windows platforms or if Win32 `GetLastInputInfo` fails.
pub fn get_system_idle_duration_secs() -> Option<u64> {
    #[cfg(windows)]
    {
        #[allow(dead_code)]
        #[repr(C)]
        struct LastInputInfo {
            cb_size: u32,
            dw_time: u32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetLastInputInfo(plii: *mut LastInputInfo) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetTickCount64() -> u64;
        }
        let mut lii = LastInputInfo {
            cb_size: std::mem::size_of::<LastInputInfo>() as u32,
            dw_time: 0,
        };
        let ok = unsafe { GetLastInputInfo(&mut lii) };
        if ok == 0 {
            return None;
        }
        let now_tick32 = (unsafe { GetTickCount64() }) as u32;
        let elapsed_ms = now_tick32.wrapping_sub(lii.dw_time) as u64;
        Some(elapsed_ms / 1000)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn resolve_volume_root_for_path(clean_path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetVolumePathNameW(
            lpsz_file_name: *const u16,
            lpsz_volume_path_name: *mut u16,
            cch_buffer_length: u32,
        ) -> i32;
    }

    let mut path_w: Vec<u16> = clean_path.as_os_str().encode_wide().collect();
    path_w.push(0);
    let mut vol_buf = vec![0u16; 512];
    let ok =
        unsafe { GetVolumePathNameW(path_w.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    if ok != 0 {
        let end = vol_buf.iter().position(|&c| c == 0).unwrap_or(0);
        if end > 0 {
            let mut vol = String::from_utf16_lossy(&vol_buf[..end]);
            if !vol.ends_with('\\') {
                vol.push('\\');
            }
            return Some(vol);
        }
    }

    let s = clean_path.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some(format!("{}:\\", bytes[0] as char));
    }
    None
}

#[cfg(windows)]
fn check_recycle_bin_supported_for_path(clean_path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn GetVolumeNameForVolumeMountPointW(
            lpsz_volume_mount_point: *const u16,
            lpsz_volume_name: *mut u16,
            cch_buffer_length: u32,
        ) -> i32;
        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
    }

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;

    let effective = resolve_subst_path(clean_path).unwrap_or_else(|_| clean_path.to_path_buf());
    let Some(vol_root) = resolve_volume_root_for_path(&effective) else {
        return Ok(());
    };
    let mut root_w: Vec<u16> = std::ffi::OsStr::new(&vol_root).encode_wide().collect();
    root_w.push(0);

    let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
    if drive_type == DRIVE_REMOVABLE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Çıkarılabilir sürücülerde Geri Dönüşüm Kutusu desteklenmiyor; kalıcı silmeyi önlemek için işlem reddedildi.",
        ));
    }
    if drive_type == DRIVE_CDROM {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Optik sürücülerde (CD/DVD) Geri Dönüşüm Kutusu desteklenmiyor.",
        ));
    }
    if drive_type == DRIVE_REMOTE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Ağ yolları Geri Dönüşüm Kutusu'na taşınamaz.",
        ));
    }

    let mut fs_name_buf = [0u16; 64];
    let fs_ok = unsafe {
        GetVolumeInformationW(
            root_w.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name_buf.as_mut_ptr(),
            fs_name_buf.len() as u32,
        )
    };
    if fs_ok != 0 {
        let end = fs_name_buf.iter().position(|&c| c == 0).unwrap_or(0);
        let fs_name = String::from_utf16_lossy(&fs_name_buf[..end]).to_ascii_uppercase();
        if matches!(fs_name.as_str(), "FAT" | "FAT32" | "EXFAT") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "{fs_name} dosya sisteminde Geri Dönüşüm Kutusu desteklenmiyor; kalıcı silmeyi önlemek için işlem reddedildi."
                ),
            ));
        }
    }

    let mut guid_buf = [0u16; 128];
    let guid_ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            root_w.as_ptr(),
            guid_buf.as_mut_ptr(),
            guid_buf.len() as u32,
        )
    };
    if guid_ok != 0 {
        let end = guid_buf.iter().position(|&c| c == 0).unwrap_or(0);
        let guid_str = String::from_utf16_lossy(&guid_buf[..end]);
        if let (Some(start), Some(stop)) = (guid_str.find('{'), guid_str.rfind('}')) {
            if stop > start {
                let guid = &guid_str[start..=stop];
                let subkey = format!(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{guid}"
                );
                let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
                if let Ok(key) = hkcu.open_subkey(&subkey) {
                    if let Ok(nuke) = key.get_value::<u32, _>("NukeOnDelete") {
                        if nuke == 1 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::Unsupported,
                                "Bu sürücü için Geri Dönüşüm Kutusu devre dışı (NukeOnDelete=1); kalıcı silme engellendi.",
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Moves a file or directory to the Windows Recycle Bin silently using Win32 `SHFileOperationW`
/// with direct COM `IFileOperation` fallback (`SEC-05`). Never falls back to permanent deletion.
/// On non-Windows platforms or when running in `WindowsSandbox` mode, removes directly so
/// automated tests never pollute the real Recycle Bin.
pub fn move_to_recycle_bin_sync(path: &Path) -> std::io::Result<()> {
    let clean_path = crate::security::strip_windows_verbatim_prefix(path);
    if is_unc_or_network_path(path) || is_unc_or_network_path(&clean_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Ağ yolları Geri Dönüşüm Kutusu'na taşınamaz.",
        ));
    }
    #[cfg(windows)]
    let fs_path = {
        let len = clean_path.as_os_str().len();
        if len >= 240 && clean_path.is_absolute() {
            to_windows_verbatim_path(&clean_path)
        } else {
            clean_path.clone()
        }
    };
    #[cfg(not(windows))]
    let fs_path = clean_path.clone();

    match std::fs::symlink_metadata(&fs_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }

    #[cfg(windows)]
    {
        if get_environment_mode() == EnvironmentMode::WindowsSandbox {
            let meta = std::fs::symlink_metadata(&fs_path)?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return std::fs::remove_dir_all(&fs_path);
            }
            return std::fs::remove_file(&fs_path);
        }

        check_recycle_bin_supported_for_path(&clean_path)?;

        let _com = ComStaGuard::enter();

        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        #[allow(clippy::upper_case_acronyms)]
        #[cfg_attr(target_pointer_width = "64", repr(C))]
        #[cfg_attr(target_pointer_width = "32", repr(C, packed(1)))]
        struct SHFILEOPSTRUCTW {
            hwnd: *mut c_void,
            w_func: u32,
            p_from: *const u16,
            p_to: *const u16,
            f_flags: u16,
            f_any_operations_aborted: i32,
            h_name_mappings: *mut c_void,
            lpsz_progress_title: *const u16,
        }

        #[link(name = "shell32")]
        extern "system" {
            fn SHFileOperationW(lp_file_op: *mut SHFILEOPSTRUCTW) -> i32;
        }

        const FO_DELETE: u32 = 0x0003;
        const FOF_SILENT: u16 = 0x0004;
        const FOF_NOCONFIRMATION: u16 = 0x0010;
        const FOF_ALLOWUNDO: u16 = 0x0040;
        const FOF_NOERRORUI: u16 = 0x0400;

        let mut wide: Vec<u16> = clean_path.as_os_str().encode_wide().collect();
        if wide.len() >= 248 {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetShortPathNameW(
                    lpsz_long_path: *const u16,
                    lpsz_short_path: *mut u16,
                    cch_buffer: u32,
                ) -> u32;
            }
            let verbatim = to_windows_verbatim_path(&clean_path);
            let mut v_wide: Vec<u16> = verbatim.as_os_str().encode_wide().collect();
            v_wide.push(0);
            let needed = unsafe { GetShortPathNameW(v_wide.as_ptr(), std::ptr::null_mut(), 0) };
            if needed > 0 {
                let mut short_buf = vec![0u16; needed as usize];
                let written =
                    unsafe { GetShortPathNameW(v_wide.as_ptr(), short_buf.as_mut_ptr(), needed) };
                if written > 0 && written < needed {
                    short_buf.truncate(written as usize);
                    let short_str = String::from_utf16_lossy(&short_buf);
                    let stripped =
                        crate::security::strip_windows_verbatim_prefix(Path::new(&short_str))
                            .to_string_lossy()
                            .into_owned();
                    wide = std::ffi::OsStr::new(&stripped).encode_wide().collect();
                }
            }
        }
        wide.push(0);
        wide.push(0);

        let invoke = || -> (i32, i32) {
            let mut op = SHFILEOPSTRUCTW {
                hwnd: std::ptr::null_mut(),
                w_func: FO_DELETE,
                p_from: wide.as_ptr(),
                p_to: std::ptr::null(),
                f_flags: FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI,
                f_any_operations_aborted: 0,
                h_name_mappings: std::ptr::null_mut(),
                lpsz_progress_title: std::ptr::null(),
            };
            let code = unsafe { SHFileOperationW(&mut op) };
            (code, op.f_any_operations_aborted)
        };

        let (mut code, mut aborted) = invoke();
        if code != 0 || aborted != 0 {
            if let Ok(meta) = std::fs::symlink_metadata(&fs_path) {
                if !meta.file_type().is_symlink() {
                    let mut perms = meta.permissions();
                    if perms.readonly() {
                        #[allow(clippy::permissions_set_readonly_false)]
                        perms.set_readonly(false);
                        let _ = std::fs::set_permissions(&fs_path, perms);
                        let res = invoke();
                        code = res.0;
                        aborted = res.1;
                    }
                }
            }
        }

        if (code == 0 && aborted == 0) || recycle_long_path_via_shell(&clean_path) {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "SHFileOperationW failed (code={code}, aborted={aborted}) for {}",
                clean_path.display()
            )))
        }
    }

    #[cfg(not(windows))]
    {
        let meta = std::fs::symlink_metadata(&clean_path)?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            std::fs::remove_dir_all(&clean_path)
        } else {
            std::fs::remove_file(&clean_path)
        }
    }
}

/// Async wrapper around [`move_to_recycle_bin_sync`].
pub async fn move_to_recycle_bin(path: &Path) -> std::io::Result<()> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || move_to_recycle_bin_sync(&owned))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?
}

#[cfg(windows)]
#[allow(dead_code)]
mod win_com {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    // CLSID_FileOperation = {3AD05575-8857-4850-9277-11B85BDB8E09}
    pub const CLSID_FILE_OPERATION: Guid = Guid {
        data1: 0x3ad0_5575,
        data2: 0x8857,
        data3: 0x4850,
        data4: [0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09],
    };

    // IID_IFileOperation = {947AAB5F-0A5C-4C13-B4D6-4BF7836FC9F8}
    pub const IID_I_FILE_OPERATION: Guid = Guid {
        data1: 0x947a_ab5f,
        data2: 0x0a5c,
        data3: 0x4c13,
        data4: [0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8],
    };

    // IID_IShellItem = {43826D1E-E718-42EE-BC55-A1E261C37BFE}
    pub const IID_I_SHELL_ITEM: Guid = Guid {
        data1: 0x4382_6d1e,
        data2: 0xe718,
        data3: 0x42ee,
        data4: [0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe],
    };

    // CLSID_FileOpenDialog = {DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}
    pub const CLSID_FILE_OPEN_DIALOG: Guid = Guid {
        data1: 0xdc1c_5a9c,
        data2: 0xe88a,
        data3: 0x4dde,
        data4: [0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7],
    };

    // IID_IFileOpenDialog = {D57C7288-D4AD-4768-BE02-9D969532D960}
    pub const IID_I_FILE_OPEN_DIALOG: Guid = Guid {
        data1: 0xd57c_7288,
        data2: 0xd4ad,
        data3: 0x4768,
        data4: [0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60],
    };

    pub const CLSCTX_ALL: u32 = 0x17;

    #[repr(C)]
    pub struct IUnknownVtbl {
        pub query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        pub release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    pub struct IFileOperationVtbl {
        pub unknown: IUnknownVtbl,
        pub advise: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32,
        pub unadvise: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        pub set_operation_flags: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        pub set_progress_message: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
        pub set_progress_dialog: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub set_properties: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub set_owner_window: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub apply_properties_to_item: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub apply_properties_to_items: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub rename_item:
            unsafe extern "system" fn(*mut c_void, *mut c_void, *const u16, *mut c_void) -> i32,
        pub rename_items: unsafe extern "system" fn(*mut c_void, *mut c_void, *const u16) -> i32,
        pub move_item: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *mut c_void,
            *const u16,
            *mut c_void,
        ) -> i32,
        pub move_items: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
        pub copy_item: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *mut c_void,
            *const u16,
            *mut c_void,
        ) -> i32,
        pub copy_items: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
        pub delete_item: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
        pub delete_items: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub new_item: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            u32,
            *const u16,
            *const u16,
            *mut c_void,
        ) -> i32,
        pub perform_operations: unsafe extern "system" fn(*mut c_void) -> i32,
        pub get_any_operations_aborted: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
    }

    #[repr(C)]
    pub struct ComdlgFilterSpec {
        pub psz_name: *const u16,
        pub psz_spec: *const u16,
    }

    #[repr(C)]
    pub struct IFileOpenDialogVtbl {
        pub unknown: IUnknownVtbl,
        // IModalWindow
        pub show: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        // IFileDialog
        pub set_file_types:
            unsafe extern "system" fn(*mut c_void, u32, *const ComdlgFilterSpec) -> i32,
        pub set_file_type_index: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        pub get_file_type_index: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        pub advise: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32,
        pub unadvise: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        pub set_options: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        pub get_options: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        pub set_default_folder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub set_folder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        pub get_folder: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
        pub get_current_selection: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
        pub set_file_name: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
        pub get_file_name: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
        pub set_title: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
        pub set_ok_button_label: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
        pub set_file_name_label: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
        pub get_result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
        pub add_place: unsafe extern "system" fn(*mut c_void, *mut c_void, i32) -> i32,
        pub set_default_extension: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
        pub close: unsafe extern "system" fn(*mut c_void, i32) -> i32,
        pub set_client_guid: unsafe extern "system" fn(*mut c_void, *const Guid) -> i32,
        pub clear_client_data: unsafe extern "system" fn(*mut c_void) -> i32,
        pub set_filter: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        // IFileOpenDialog
        pub get_results: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
        pub get_selected_items: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    pub struct IShellItemArrayVtbl {
        pub unknown: IUnknownVtbl,
        pub bind_to_handler: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const Guid,
            *const Guid,
            *mut *mut c_void,
        ) -> i32,
        pub get_property_store:
            unsafe extern "system" fn(*mut c_void, u32, *const Guid, *mut *mut c_void) -> i32,
        pub get_property_description_list: unsafe extern "system" fn(
            *mut c_void,
            *const c_void,
            *const Guid,
            *mut *mut c_void,
        ) -> i32,
        pub get_attributes: unsafe extern "system" fn(*mut c_void, u32, u32, *mut u32) -> i32,
        pub get_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        pub get_item_at: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32,
        pub enum_items: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    pub struct IShellItemVtbl {
        pub unknown: IUnknownVtbl,
        pub bind_to_handler: unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            *const Guid,
            *const Guid,
            *mut *mut c_void,
        ) -> i32,
        pub get_parent: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
        pub get_display_name: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32,
        pub get_attributes: unsafe extern "system" fn(*mut c_void, u32, *mut u32) -> i32,
        pub compare: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut i32) -> i32,
    }

    pub struct ComPtr(*mut c_void);

    impl ComPtr {
        pub fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        pub fn as_ptr(&self) -> *mut c_void {
            self.0
        }

        pub unsafe fn vtbl<T>(&self) -> &T {
            let vptr = *(self.0 as *const *const T);
            &*vptr
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = self.vtbl::<IUnknownVtbl>();
                    (vtbl.release)(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    #[link(name = "ole32")]
    extern "system" {
        pub fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
        pub fn CoTaskMemFree(pv: *mut c_void);
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHCreateItemFromParsingName(
            psz_path: *const u16,
            pbc: *mut c_void,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
        fn SHCreateItemFromRelativeName(
            psi_parent: *mut c_void,
            psz_name: *const u16,
            pbc: *mut c_void,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    pub fn to_wide_null(s: &str) -> Vec<u16> {
        let mut w: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
        w.push(0);
        w
    }

    fn try_short_path(clean_path: &Path) -> PathBuf {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetShortPathNameW(
                lpsz_long_path: *const u16,
                lpsz_short_path: *mut u16,
                cch_buffer: u32,
            ) -> u32;
        }
        let verbatim = super::to_windows_verbatim_path(clean_path);
        let mut v_wide: Vec<u16> = verbatim.as_os_str().encode_wide().collect();
        v_wide.push(0);
        let needed = unsafe { GetShortPathNameW(v_wide.as_ptr(), std::ptr::null_mut(), 0) };
        if needed == 0 {
            return clean_path.to_path_buf();
        }
        let mut buf = vec![0u16; needed as usize];
        let written = unsafe { GetShortPathNameW(v_wide.as_ptr(), buf.as_mut_ptr(), needed) };
        if written > 0 && written < needed {
            buf.truncate(written as usize);
            let s = String::from_utf16_lossy(&buf);
            crate::security::strip_windows_verbatim_prefix(Path::new(&s))
        } else {
            clean_path.to_path_buf()
        }
    }

    pub fn create_shell_item(clean_path: &Path) -> Option<ComPtr> {
        let direct = try_short_path(clean_path);
        let mut direct_w: Vec<u16> = direct.as_os_str().encode_wide().collect();
        direct_w.push(0);

        let mut item_ptr: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            SHCreateItemFromParsingName(
                direct_w.as_ptr(),
                std::ptr::null_mut(),
                &IID_I_SHELL_ITEM,
                &mut item_ptr,
            )
        };
        if hr >= 0 {
            if let Some(item) = ComPtr::new(item_ptr) {
                return Some(item);
            }
        }

        // Walk relative path segments from drive root using SHCreateItemFromRelativeName
        // so >260-char paths work even when 8.3 short names and LongPathsEnabled are off.
        let mut root = PathBuf::new();
        let mut segments = Vec::new();
        for comp in clean_path.components() {
            match comp {
                Component::Prefix(p) => root.push(p.as_os_str()),
                Component::RootDir => root.push(comp.as_os_str()),
                Component::Normal(seg) => segments.push(seg.to_os_string()),
                Component::CurDir | Component::ParentDir => {}
            }
        }
        if root.as_os_str().is_empty() {
            return None;
        }
        let mut root_w: Vec<u16> = root.as_os_str().encode_wide().collect();
        root_w.push(0);

        let mut curr_ptr: *mut c_void = std::ptr::null_mut();
        let root_hr = unsafe {
            SHCreateItemFromParsingName(
                root_w.as_ptr(),
                std::ptr::null_mut(),
                &IID_I_SHELL_ITEM,
                &mut curr_ptr,
            )
        };
        if root_hr < 0 {
            return None;
        }
        let mut curr = ComPtr::new(curr_ptr)?;

        for seg in segments {
            let mut seg_w: Vec<u16> = seg.encode_wide().collect();
            seg_w.push(0);
            let mut next_ptr: *mut c_void = std::ptr::null_mut();
            let seg_hr = unsafe {
                SHCreateItemFromRelativeName(
                    curr.as_ptr(),
                    seg_w.as_ptr(),
                    std::ptr::null_mut(),
                    &IID_I_SHELL_ITEM,
                    &mut next_ptr,
                )
            };
            if seg_hr < 0 {
                return None;
            }
            curr = ComPtr::new(next_ptr)?;
        }

        Some(curr)
    }
}

/// Recycles a path using direct Win32 COM `IFileOperation` (`FOFX_RECYCLEONDELETE`)
/// guarded by `ComStaGuard` (`SEC-05`). Zero PowerShell or external processes spawned.
#[cfg(windows)]
pub fn recycle_long_path_via_shell(clean_path: &Path) -> bool {
    use std::ffi::c_void;
    use win_com::{
        create_shell_item, CoCreateInstance, ComPtr, IFileOperationVtbl, CLSCTX_ALL,
        CLSID_FILE_OPERATION, IID_I_FILE_OPERATION,
    };

    const FOF_SILENT: u32 = 0x0004;
    const FOF_NOCONFIRMATION: u32 = 0x0010;
    const FOF_ALLOWUNDO: u32 = 0x0040;
    const FOF_NOERRORUI: u32 = 0x0400;
    const FOFX_RECYCLEONDELETE: u32 = 0x0008_0000;

    let _com = ComStaGuard::enter();
    let stripped = crate::security::strip_windows_verbatim_prefix(clean_path);
    let Some(item) = create_shell_item(&stripped) else {
        return false;
    };

    let mut fo_ptr: *mut c_void = std::ptr::null_mut();
    let hr_create = unsafe {
        CoCreateInstance(
            &CLSID_FILE_OPERATION,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_I_FILE_OPERATION,
            &mut fo_ptr,
        )
    };
    if hr_create < 0 {
        return false;
    }
    let Some(fo) = ComPtr::new(fo_ptr) else {
        return false;
    };

    unsafe {
        let vtbl = fo.vtbl::<IFileOperationVtbl>();
        let flags =
            FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI | FOFX_RECYCLEONDELETE;
        if (vtbl.set_operation_flags)(fo.as_ptr(), flags) < 0 {
            return false;
        }
        if (vtbl.delete_item)(fo.as_ptr(), item.as_ptr(), std::ptr::null_mut()) < 0 {
            return false;
        }
        if (vtbl.perform_operations)(fo.as_ptr()) < 0 {
            return false;
        }
        let mut aborted: i32 = 0;
        if (vtbl.get_any_operations_aborted)(fo.as_ptr(), &mut aborted) < 0 {
            return false;
        }
        aborted == 0
    }
}

#[cfg(windows)]
fn open_native_file_dialog_sync(pick_folders: bool) -> Vec<PathBuf> {
    use std::ffi::c_void;
    use win_com::{
        to_wide_null, CoCreateInstance, CoTaskMemFree, ComPtr, ComdlgFilterSpec,
        IFileOpenDialogVtbl, IShellItemArrayVtbl, IShellItemVtbl, CLSCTX_ALL,
        CLSID_FILE_OPEN_DIALOG, IID_I_FILE_OPEN_DIALOG,
    };

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    }

    const FOS_PICKFOLDERS: u32 = 0x0000_0020;
    const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
    const FOS_ALLOWMULTISELECT: u32 = 0x0000_0200;
    const FOS_PATHMUSTEXIST: u32 = 0x0000_0800;
    const FOS_FILEMUSTEXIST: u32 = 0x0000_1000;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    let _com = ComStaGuard::enter();

    let mut dlg_ptr: *mut c_void = std::ptr::null_mut();
    let hr_create = unsafe {
        CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_I_FILE_OPEN_DIALOG,
            &mut dlg_ptr,
        )
    };
    if hr_create < 0 {
        return Vec::new();
    }
    let Some(dlg) = ComPtr::new(dlg_ptr) else {
        return Vec::new();
    };

    let mut owner_hwnd: *mut c_void = std::ptr::null_mut();
    unsafe {
        let fg = GetForegroundWindow();
        if !fg.is_null() {
            let mut fg_pid = 0u32;
            let _ = GetWindowThreadProcessId(fg, &mut fg_pid);
            if fg_pid == std::process::id() {
                owner_hwnd = fg;
            }
        }
    }

    unsafe {
        let vtbl = dlg.vtbl::<IFileOpenDialogVtbl>();
        let mut opts = 0u32;
        let _ = (vtbl.get_options)(dlg.as_ptr(), &mut opts);
        if pick_folders {
            opts |=
                FOS_PICKFOLDERS | FOS_ALLOWMULTISELECT | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM;
            let title_w = to_wide_null("SweeperWin — Parçalanacak Klasörleri Seçin");
            let _ = (vtbl.set_title)(dlg.as_ptr(), title_w.as_ptr());
        } else {
            opts |=
                FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM;
            let title_w = to_wide_null("SweeperWin — Parçalanacak Dosyaları Seçin");
            let _ = (vtbl.set_title)(dlg.as_ptr(), title_w.as_ptr());
            let name_w = to_wide_null("Tüm Dosyalar (*.*)");
            let spec_w = to_wide_null("*.*");
            let filter = ComdlgFilterSpec {
                psz_name: name_w.as_ptr(),
                psz_spec: spec_w.as_ptr(),
            };
            if (vtbl.set_file_types)(dlg.as_ptr(), 1, &filter) >= 0 {
                let _ = (vtbl.set_file_type_index)(dlg.as_ptr(), 1);
            }
        }
        if (vtbl.set_options)(dlg.as_ptr(), opts) < 0 {
            return Vec::new();
        }
        if (vtbl.show)(dlg.as_ptr(), owner_hwnd) < 0 {
            return Vec::new();
        }

        let mut array_ptr: *mut c_void = std::ptr::null_mut();
        if (vtbl.get_results)(dlg.as_ptr(), &mut array_ptr) < 0 {
            return Vec::new();
        }
        let Some(array) = ComPtr::new(array_ptr) else {
            return Vec::new();
        };
        let array_vtbl = array.vtbl::<IShellItemArrayVtbl>();
        let mut count = 0u32;
        if (array_vtbl.get_count)(array.as_ptr(), &mut count) < 0 {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let mut item_ptr: *mut c_void = std::ptr::null_mut();
            if (array_vtbl.get_item_at)(array.as_ptr(), idx, &mut item_ptr) < 0 {
                continue;
            }
            let Some(item) = ComPtr::new(item_ptr) else {
                continue;
            };
            let item_vtbl = item.vtbl::<IShellItemVtbl>();
            let mut name_ptr: *mut u16 = std::ptr::null_mut();
            if (item_vtbl.get_display_name)(item.as_ptr(), SIGDN_FILESYSPATH, &mut name_ptr) >= 0
                && !name_ptr.is_null()
            {
                let mut len = 0usize;
                while *name_ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(name_ptr, len);
                let s = String::from_utf16_lossy(slice);
                CoTaskMemFree(name_ptr as *mut c_void);
                let p = PathBuf::from(s);
                if p.is_absolute() {
                    out.push(p);
                }
            }
        }
        out
    }
}

/// Opens the native Windows multi-file picker dialog via COM `IFileOpenDialog` (`SEC-06`).
pub async fn pick_files_via_windows_dialog() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(|| open_native_file_dialog_sync(false))
            .await
            .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Opens the native Windows multi-folder picker dialog via COM `IFileOpenDialog` (`SEC-06`).
pub async fn pick_folders_via_windows_dialog() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(|| open_native_file_dialog_sync(true))
            .await
            .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Outcome error for elevated process launch via Win32 `ShellExecuteExW` (`SEC-07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevatedLaunchError {
    Cancelled,
    Failed(String),
    Timeout,
}

impl std::fmt::Display for ElevatedLaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Kullanıcı yönetici izni (UAC) isteğini iptal etti."),
            Self::Failed(msg) => f.write_str(msg),
            Self::Timeout => f.write_str("Yükseltilmiş işlem zaman aşımına uğradı."),
        }
    }
}

impl std::error::Error for ElevatedLaunchError {}

fn escape_win32_cmdline_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '"' || c == '\n' || c == '\r')
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Formats command-line arguments using `CommandLineToArgvW`-compatible Win32 escaping.
pub fn format_win32_command_line_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| escape_win32_cmdline_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Launches `exe` with UAC elevation via native Win32 `ShellExecuteExW` (`lpVerb = "runas"`),
/// avoiding `powershell.exe Start-Process` and mapping UAC cancellation (`1223`) to
/// [`ElevatedLaunchError::Cancelled`] (`SEC-07`).
pub fn run_elevated_process(
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    timeout_ms: u32,
) -> std::result::Result<i32, ElevatedLaunchError> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;

        #[allow(dead_code)]
        #[repr(C)]
        struct ShellExecuteInfoW {
            cb_size: u32,
            f_mask: u32,
            hwnd: *mut c_void,
            lp_verb: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show: i32,
            h_inst_app: *mut c_void,
            lp_id_list: *mut c_void,
            lp_class: *const u16,
            hkey_class: *mut c_void,
            dw_hot_key: u32,
            h_icon_or_monitor: *mut c_void,
            h_process: *mut c_void,
        }

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLastError() -> u32;
            fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
            fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
            fn CloseHandle(h_object: *mut c_void) -> i32;
        }

        struct HandleGuard(*mut c_void);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        CloseHandle(self.0);
                    }
                }
            }
        }

        const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
        const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
        const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
        const ERROR_CANCELLED: u32 = 1223;
        const WAIT_OBJECT_0: u32 = 0x0000_0000;
        const WAIT_TIMEOUT: u32 = 0x0000_0102;
        const SW_HIDE: i32 = 0;
        const SW_SHOWNORMAL: i32 = 1;

        let _com = ComStaGuard::enter();

        let mut verb_w: Vec<u16> = std::ffi::OsStr::new("runas").encode_wide().collect();
        verb_w.push(0);

        let mut file_w: Vec<u16> = exe.as_os_str().encode_wide().collect();
        file_w.push(0);

        let params_str = format_win32_command_line_args(args);
        let mut params_w: Vec<u16> = std::ffi::OsStr::new(&params_str).encode_wide().collect();
        params_w.push(0);

        let dir_w: Option<Vec<u16>> = working_dir.map(|d| {
            let mut w: Vec<u16> = d.as_os_str().encode_wide().collect();
            w.push(0);
            w
        });

        let exe_name = exe
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let n_show = if matches!(
            exe_name.as_str(),
            "reg.exe" | "cmd.exe" | "icacls.exe" | "sc.exe" | "schtasks.exe" | "powershell.exe"
        ) {
            SW_HIDE
        } else {
            SW_SHOWNORMAL
        };

        let mut sei = ShellExecuteInfoW {
            cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
            f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            hwnd: std::ptr::null_mut(),
            lp_verb: verb_w.as_ptr(),
            lp_file: file_w.as_ptr(),
            lp_parameters: if params_str.is_empty() {
                std::ptr::null()
            } else {
                params_w.as_ptr()
            },
            lp_directory: dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            n_show,
            h_inst_app: std::ptr::null_mut(),
            lp_id_list: std::ptr::null_mut(),
            lp_class: std::ptr::null(),
            hkey_class: std::ptr::null_mut(),
            dw_hot_key: 0,
            h_icon_or_monitor: std::ptr::null_mut(),
            h_process: std::ptr::null_mut(),
        };

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_CANCELLED {
                return Err(ElevatedLaunchError::Cancelled);
            }
            return Err(ElevatedLaunchError::Failed(format!(
                "Yükseltilmiş işlem başlatılamadı (Win32 hata kodu: {err})."
            )));
        }

        if sei.h_process.is_null() {
            return Ok(0);
        }
        let _proc_guard = HandleGuard(sei.h_process);

        let wait_res = unsafe { WaitForSingleObject(sei.h_process, timeout_ms) };
        match wait_res {
            WAIT_OBJECT_0 => {
                let mut exit_code: u32 = 0;
                if unsafe { GetExitCodeProcess(sei.h_process, &mut exit_code) } == 0 {
                    let err = unsafe { GetLastError() };
                    return Err(ElevatedLaunchError::Failed(format!(
                        "İşlem çıkış kodu alınamadı (Win32 hata kodu: {err})."
                    )));
                }
                Ok(exit_code as i32)
            }
            WAIT_TIMEOUT => Err(ElevatedLaunchError::Timeout),
            _ => {
                let err = unsafe { GetLastError() };
                Err(ElevatedLaunchError::Failed(format!(
                    "Yükseltilmiş işlem beklenirken hata oluştu (Win32 hata kodu: {err})."
                )))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, args, working_dir, timeout_ms);
        Err(ElevatedLaunchError::Failed(
            "Yükseltilmiş işlem yalnızca Windows üzerinde desteklenir.".into(),
        ))
    }
}

/// Gracefully closes top-level windows belonging to `pid` via `EnumWindows` +
/// `SendMessageTimeoutW(WM_CLOSE)`, then force-terminates if still alive (`SEC-07`).
pub fn terminate_process_graceful_or_force(pid: u32) {
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        if pid <= 4 || pid == std::process::id() {
            return;
        }

        #[repr(C)]
        struct EnumCtx {
            target_pid: u32,
            sent_close: bool,
        }

        #[link(name = "user32")]
        extern "system" {
            fn EnumWindows(
                lp_enum_func: unsafe extern "system" fn(*mut c_void, isize) -> i32,
                l_param: isize,
            ) -> i32;
            fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
            fn SendMessageTimeoutW(
                hwnd: *mut c_void,
                msg: u32,
                w_param: usize,
                l_param: isize,
                fu_flags: u32,
                u_timeout: u32,
                lpdw_result: *mut usize,
            ) -> isize;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut c_void;
            fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
            fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
            fn CloseHandle(h_object: *mut c_void) -> i32;
        }

        unsafe extern "system" fn enum_cb(hwnd: *mut c_void, l_param: isize) -> i32 {
            const WM_CLOSE: u32 = 0x0010;
            const SMTO_BLOCK: u32 = 0x0001;
            const SMTO_ABORTIFHUNG: u32 = 0x0002;

            let ctx = &mut *(l_param as *mut EnumCtx);
            let mut win_pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, &mut win_pid);
            if win_pid == ctx.target_pid {
                let mut res: usize = 0;
                if SendMessageTimeoutW(
                    hwnd,
                    WM_CLOSE,
                    0,
                    0,
                    SMTO_BLOCK | SMTO_ABORTIFHUNG,
                    1500,
                    &mut res,
                ) != 0
                {
                    ctx.sent_close = true;
                }
            }
            1
        }

        const SYNCHRONIZE: u32 = 0x0010_0000;
        const PROCESS_TERMINATE: u32 = 0x0001;
        const WAIT_OBJECT_0: u32 = 0x0000_0000;

        let mut ctx = EnumCtx {
            target_pid: pid,
            sent_close: false,
        };
        unsafe {
            let _ = EnumWindows(enum_cb, (&mut ctx as *mut EnumCtx) as isize);
        }

        let mut handle = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if !handle.is_null() {
                unsafe {
                    let _ = TerminateProcess(handle, 1);
                    CloseHandle(handle);
                }
            }
            return;
        }

        if ctx.sent_close {
            let wait = unsafe { WaitForSingleObject(handle, 1200) };
            if wait == WAIT_OBJECT_0 {
                unsafe {
                    CloseHandle(handle);
                }
                return;
            }
        }

        unsafe {
            let _ = TerminateProcess(handle, 1);
            CloseHandle(handle);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
    }
}

/// Validates that an HTTP Host header points strictly to local loopback (anti-DNS-rebinding).
pub fn is_loopback_host_header(host_header: Option<&str>) -> bool {
    let Some(raw) = host_header else {
        return true;
    };
    let normalized = raw.trim().to_lowercase();
    let host_without_port = if normalized.starts_with('[') {
        match normalized.find(']') {
            Some(end) => &normalized[..=end],
            None => &normalized,
        }
    } else {
        normalized.split(':').next().unwrap_or(&normalized)
    };

    matches!(host_without_port, "localhost" | "127.0.0.1" | "[::1]")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoEngineProfile {
    pub concurrency_limit: usize,
    pub shred_chunk_size_kb: u16,
    pub profile_tier: EngineProfileTier,
    pub cpu_count: usize,
    pub total_memory_gb: u64,
}

/// Pure function computing the auto-tuned engine profile from CPU cores and RAM bytes.
pub fn compute_auto_engine_profile(cpu_count: usize, total_memory_bytes: u64) -> AutoEngineProfile {
    let safe_cpus = cpu_count.max(1);
    let total_memory_gb = ((total_memory_bytes as f64) / (1024.0 * 1024.0 * 1024.0))
        .round()
        .max(1.0) as u64;

    if safe_cpus <= 2 || total_memory_gb <= 4 {
        return AutoEngineProfile {
            concurrency_limit: 2,
            shred_chunk_size_kb: 32,
            profile_tier: EngineProfileTier::Eco,
            cpu_count: safe_cpus,
            total_memory_gb,
        };
    }

    if safe_cpus >= 8 && total_memory_gb >= 12 {
        return AutoEngineProfile {
            concurrency_limit: 6,
            shred_chunk_size_kb: 128,
            profile_tier: EngineProfileTier::Performance,
            cpu_count: safe_cpus,
            total_memory_gb,
        };
    }

    AutoEngineProfile {
        concurrency_limit: 4,
        shred_chunk_size_kb: 64,
        profile_tier: EngineProfileTier::Balanced,
        cpu_count: safe_cpus,
        total_memory_gb,
    }
}

/// Detects the current machine's CPU count and total RAM using `sysinfo` (cached).
pub fn detect_auto_engine_profile() -> AutoEngineProfile {
    static CACHED: OnceLock<AutoEngineProfile> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let sys = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(sysinfo::CpuRefreshKind::nothing())
                .with_memory(sysinfo::MemoryRefreshKind::nothing().with_ram()),
        );
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or_else(|_| sys.cpus().len().max(2));
        compute_auto_engine_profile(cpus, sys.total_memory())
    })
}

/// Returns current process resident set size (RSS) in megabytes, rounded to 1 decimal.
pub fn current_process_rss_mb() -> f64 {
    let pid = Pid::from_u32(std::process::id());
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    let bytes = sys.process(pid).map(|p| p.memory()).unwrap_or(0);
    let mb = bytes as f64 / (1024.0 * 1024.0);
    (mb * 10.0).round() / 10.0
}

/// Detects the OS locale string (e.g. `"tr-TR"`, `"en-US"`) and caches it.
pub fn detect_os_locale() -> String {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            for var in ["LC_ALL", "LANG"] {
                if let Ok(val) = std::env::var(var) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                        let first = trimmed.split('.').next().unwrap_or(trimmed);
                        return first.replace('_', "-");
                    }
                }
            }
            #[cfg(windows)]
            {
                #[link(name = "kernel32")]
                extern "system" {
                    fn GetUserDefaultLocaleName(
                        lp_locale_name: *mut u16,
                        cch_locale_name: i32,
                    ) -> i32;
                }
                const LOCALE_NAME_MAX_LENGTH: usize = 85;
                let mut buf = [0u16; LOCALE_NAME_MAX_LENGTH];
                let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
                if len > 1 {
                    let locale = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
                    if !locale.trim().is_empty() {
                        return locale.trim().to_string();
                    }
                }
            }
            "en-US".to_string()
        })
        .clone()
}

/// Returns current OS username.
pub fn current_username() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "WindowsUser".to_string())
}

#[cfg(windows)]
fn resolve_current_user_sid_string() -> Option<String> {
    use std::ffi::c_void;

    #[allow(dead_code)]
    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    let mut token: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return None;
    }

    struct TokenGuard(*mut c_void);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
    let _token_guard = TokenGuard(token);

    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed < std::mem::size_of::<TokenUser>() as u32 {
        return None;
    }

    let mut buf = vec![0u8; needed as usize];
    let ok_info = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if ok_info == 0 {
        return None;
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TokenUser) };
    if token_user.user.sid.is_null() {
        return None;
    }

    let mut sid_w: *mut u16 = std::ptr::null_mut();
    let ok_str = unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut sid_w) };
    if ok_str == 0 || sid_w.is_null() {
        return None;
    }

    let sid = unsafe {
        let mut len = 0usize;
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_w, len);
        let s = String::from_utf16_lossy(slice);
        LocalFree(sid_w as *mut c_void);
        s
    };

    if sid.trim().is_empty() {
        None
    } else {
        Some(sid)
    }
}

static LOG_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn log_lock() -> &'static Mutex<()> {
    LOG_LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(windows)]
fn opened_file_is_reparse(file: &std::fs::File) -> bool {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut WinByHandleFileInformation,
        ) -> i32;
    }

    let mut info = WinByHandleFileInformation {
        dw_file_attributes: 0,
        ft_creation_time: WinFileTime {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        },
        ft_last_access_time: WinFileTime {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        },
        ft_last_write_time: WinFileTime {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        },
        dw_volume_serial_number: 0,
        n_file_size_high: 0,
        n_file_size_low: 0,
        n_number_of_links: 0,
        n_file_index_high: 0,
        n_file_index_low: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return true;
    }
    is_windows_reparse_or_offline(info.dw_file_attributes) || info.n_number_of_links > 1
}

/// Appends a timestamped error entry to `%APPDATA%\SweeperWin\sweeper.log` (local only).
/// Auto-rotates the file if it exceeds 1 MB, rejects symlinks/reparse points (`SEC-03`),
/// protected by a process-wide Mutex, and never panics.
pub fn log_local_error(scope: &str, message: &str) {
    let _guard = log_lock().lock().unwrap_or_else(|e| e.into_inner());
    let data_dir = get_persistent_data_dir();
    if has_reparse_ancestor_or_file(&data_dir) {
        return;
    }
    if std::fs::create_dir_all(&data_dir).is_err() {
        return;
    }
    let log_path = data_dir.join("sweeper.log");
    const MAX_LOG_BYTES: u64 = 1024 * 1024;
    if let Ok(meta) = std::fs::symlink_metadata(&log_path) {
        if meta.file_type().is_symlink()
            || is_path_reparse_or_offline(&log_path)
            || file_link_count(&log_path).is_some_and(|n| n > 1)
        {
            return;
        }
        if meta.len() > MAX_LOG_BYTES {
            let backup = data_dir.join("sweeper.log.old");
            if !is_path_reparse_or_offline(&backup) {
                let _ = std::fs::rename(&log_path, &backup);
            }
        }
    }
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let clean_msg = message.replace(['\r', '\n'], " ");
    let line = format!("[{ts}] [{scope}] {clean_msg}\n");

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    if let Ok(mut file) = opts.open(&log_path) {
        #[cfg(windows)]
        if opened_file_is_reparse(&file) {
            return;
        }
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
    }
}

/// Safely removes both `sweeper.log` and `sweeper.log.old` under `LOG_LOCK`.
/// Refuses symlinks.
pub fn clear_local_logs() -> std::io::Result<()> {
    let _guard = log_lock().lock().unwrap_or_else(|e| e.into_inner());
    let data_dir = get_persistent_data_dir();
    if has_reparse_ancestor_or_file(&data_dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Günlük dizininde sembolik bağlantı veya reparse noktası tespit edildi.",
        ));
    }
    for name in ["sweeper.log", "sweeper.log.old"] {
        let p = data_dir.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && !is_path_reparse_or_offline(&p)
                    && meta.is_file() =>
            {
                let _ = std::fs::remove_file(&p);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Synchronously creates and restricts NTFS ACLs on `%APPDATA%\SweeperWin`, `Backups/`,
/// and `updates/` to SYSTEM, Administrators, and the current token user SID (`SEC-04`).
/// Refuses any symlink or NTFS junction along the directory path.
pub fn harden_local_data_directory_sync() {
    let data_dir = get_persistent_data_dir();
    let backups_dir = data_dir.join("Backups");
    let updates_dir = data_dir.join("updates");

    for dir in [&data_dir, &backups_dir, &updates_dir] {
        if has_reparse_ancestor_or_file(dir) || is_path_reparse_or_offline(dir) {
            log_local_error(
                "security",
                &format!(
                    "Veri dizini güvenlik sertleştirmesi reddedildi (reparse/symlink tespit edildi): {}",
                    dir.display()
                ),
            );
            return;
        }
    }

    for dir in [&data_dir, &backups_dir, &updates_dir] {
        if let Err(err) = std::fs::create_dir_all(dir) {
            log_local_error(
                "security",
                &format!("Veri dizini oluşturulamadı ({}): {err}", dir.display()),
            );
            return;
        }
        if has_reparse_ancestor_or_file(dir) || is_path_reparse_or_offline(dir) {
            log_local_error(
                "security",
                &format!(
                    "Veri dizini oluşturulduktan sonra reparse noktası tespit edildi: {}",
                    dir.display()
                ),
            );
            return;
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let Some(sid) = resolve_current_user_sid_string() else {
            log_local_error(
                "security",
                "Geçerli kullanıcı SID bilgisi OpenProcessToken/GetTokenInformation ile çözümlenemedi; ACL sertleştirmesi atlandı.",
            );
            return;
        };

        let icacls_bin = resolve_system32_binary("icacls.exe");
        let grant_user = format!("*{sid}:(OI)(CI)F");

        for dir in [&data_dir, &backups_dir, &updates_dir] {
            if has_reparse_ancestor_or_file(dir) || is_path_reparse_or_offline(dir) {
                continue;
            }
            let output = std::process::Command::new(&icacls_bin)
                .arg(dir.as_path())
                .args([
                    "/L",
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:(OI)(CI)F",
                    "*S-1-5-32-544:(OI)(CI)F",
                    &grant_user,
                ])
                .stdin(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output();

            match output {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    log_local_error(
                        "security",
                        &format!(
                            "icacls ACL sertleştirmesi başarısız ({}, çıkış={:?}): {} {}",
                            dir.display(),
                            out.status.code(),
                            stderr.trim(),
                            stdout.trim()
                        ),
                    );
                }
                Err(err) => {
                    log_local_error(
                        "security",
                        &format!("icacls çalıştırılamadı ({}): {err}", dir.display()),
                    );
                }
            }
        }
    }
}

/// Async wrapper around [`harden_local_data_directory_sync`].
pub async fn harden_local_data_directory() {
    let _ = tokio::task::spawn_blocking(harden_local_data_directory_sync).await;
}

/// Returns the current process user's SID string (e.g. `S-1-5-21-...`), if available.
pub fn current_user_sid() -> Option<String> {
    #[cfg(windows)]
    {
        resolve_current_user_sid_string()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Identifies a standard Windows Known Folder for redirected-safe discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownFolder {
    Desktop,
    StartMenuPrograms,
    Startup,
    CommonDesktop,
    CommonStartMenuPrograms,
    CommonStartup,
    RoamingAppData,
    LocalAppData,
    LocalAppDataLow,
    ProgramData,
}

/// Resolves a Windows Known Folder using `SHGetKnownFolderPath` + `CoTaskMemFree`.
/// Falls back to standard environment variables only when the API returns nothing.
pub fn known_folder_path(folder: KnownFolder) -> Option<PathBuf> {
    #[cfg(windows)]
    if std::env::var_os("SWEEPER_USE_ENV_KNOWN_FOLDERS").is_none() {
        use windows_sys::core::GUID;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{
            FOLDERID_CommonPrograms, FOLDERID_CommonStartup, FOLDERID_Desktop,
            FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_ProgramData,
            FOLDERID_Programs, FOLDERID_PublicDesktop, FOLDERID_RoamingAppData, FOLDERID_Startup,
            SHGetKnownFolderPath, KF_FLAG_DEFAULT,
        };

        let id: &GUID = match folder {
            KnownFolder::Desktop => &FOLDERID_Desktop,
            KnownFolder::StartMenuPrograms => &FOLDERID_Programs,
            KnownFolder::Startup => &FOLDERID_Startup,
            KnownFolder::CommonDesktop => &FOLDERID_PublicDesktop,
            KnownFolder::CommonStartMenuPrograms => &FOLDERID_CommonPrograms,
            KnownFolder::CommonStartup => &FOLDERID_CommonStartup,
            KnownFolder::RoamingAppData => &FOLDERID_RoamingAppData,
            KnownFolder::LocalAppData => &FOLDERID_LocalAppData,
            KnownFolder::LocalAppDataLow => &FOLDERID_LocalAppDataLow,
            KnownFolder::ProgramData => &FOLDERID_ProgramData,
        };

        let mut raw_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: SHGetKnownFolderPath allocates a null-terminated UTF-16 string via CoTaskMemAlloc.
        // We copy it into a Rust String and always free it with CoTaskMemFree when non-null.
        let hr = unsafe {
            SHGetKnownFolderPath(
                id,
                KF_FLAG_DEFAULT as u32,
                std::ptr::null_mut(),
                &mut raw_ptr,
            )
        };
        if hr == 0 && !raw_ptr.is_null() {
            let mut len = 0usize;
            unsafe {
                while *raw_ptr.add(len) != 0 && len < 32_768 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw_ptr, len);
                let path_str = String::from_utf16(slice).ok();
                CoTaskMemFree(raw_ptr.cast());
                if let Some(s) = path_str {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(PathBuf::from(trimmed));
                    }
                }
            }
        } else if !raw_ptr.is_null() {
            unsafe {
                CoTaskMemFree(raw_ptr.cast());
            }
        }
    }

    // Safe environment-based fallback (also used by isolated unit tests when env vars are redirected).
    match folder {
        KnownFolder::Desktop => {
            std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join("Desktop"))
        }
        KnownFolder::StartMenuPrograms => std::env::var_os("APPDATA").map(|a| {
            PathBuf::from(a)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
        }),
        KnownFolder::Startup => std::env::var_os("APPDATA").map(|a| {
            PathBuf::from(a)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        }),
        KnownFolder::CommonDesktop => {
            std::env::var_os("PUBLIC").map(|p| PathBuf::from(p).join("Desktop"))
        }
        KnownFolder::CommonStartMenuPrograms => std::env::var_os("PROGRAMDATA").map(|d| {
            PathBuf::from(d)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
        }),
        KnownFolder::CommonStartup => std::env::var_os("PROGRAMDATA").map(|d| {
            PathBuf::from(d)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        }),
        KnownFolder::RoamingAppData => std::env::var_os("APPDATA").map(PathBuf::from),
        KnownFolder::LocalAppData => std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        KnownFolder::LocalAppDataLow => std::env::var_os("LOCALAPPDATA")
            .and_then(|l| PathBuf::from(l).parent().map(|p| p.join("LocalLow"))),
        KnownFolder::ProgramData => std::env::var_os("PROGRAMDATA").map(PathBuf::from),
    }
}

/// Verified final path and object identity read from a single non-following Win32 handle.
#[derive(Debug, Clone)]
pub struct VerifiedHandleInfo {
    pub final_path: PathBuf,
    pub volume: u64,
    pub index: u64,
    pub links: u32,
    pub is_dir: bool,
    pub attributes: u32,
}

/// Normalized comparable representation of a Windows path (prefix stripped,
/// lexical `.`/`..` resolved, forward slashes converted, trailing backslash trimmed,
/// ASCII lowercased).
pub fn comparable_windows_path(path: &Path) -> String {
    let clean = crate::security::strip_windows_verbatim_prefix(path);
    crate::security::normalize_lexical(&clean)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Resolves a local Windows path (including 8.3 short names) to its canonical long-name
/// form via Win32 `GetLongPathNameW` without following symlinks, junctions, reparse points,
/// offline placeholders, UNC/network paths, or `subst` virtual drives.
pub fn resolve_long_path_no_follow(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

        let raw = path.to_string_lossy();
        if raw.trim().is_empty() || raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid or empty path",
            ));
        }

        let clean = crate::security::strip_windows_verbatim_prefix(path);
        let lexical = crate::security::normalize_lexical(&clean);
        if is_unc_or_network_path(path) || is_unc_or_network_path(&lexical) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UNC or network path refused",
            ));
        }
        let subst_resolved = resolve_subst_path(&lexical)
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg))?;
        if comparable_windows_path(&subst_resolved) != comparable_windows_path(&lexical) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Subst virtual drive path refused",
            ));
        }
        if has_reparse_ancestor_or_file(&lexical) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Reparse or offline target refused",
            ));
        }

        let input_path = if lexical.as_os_str().len() >= 240 && lexical.is_absolute() {
            to_windows_verbatim_path(&lexical)
        } else {
            lexical.clone()
        };
        let mut wide: Vec<u16> = input_path.as_os_str().encode_wide().collect();
        wide.push(0);

        let mut buf = vec![0u16; 1024];
        let mut len =
            unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if len as usize >= buf.len() && len > 0 && len < 32_768 {
            buf.resize(len as usize + 1, 0);
            len = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        }
        if len == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (len as usize) >= buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Resolved long path exceeds buffer limit",
            ));
        }

        let raw_long = String::from_utf16(&buf[..len as usize]).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "Non-UTF-16 long path")
        })?;
        let resolved = crate::security::normalize_lexical(
            &crate::security::strip_windows_verbatim_prefix(Path::new(&raw_long)),
        );
        if is_unc_or_network_path(&resolved) || has_reparse_ancestor_or_file(&resolved) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Resolved long path contains reparse or network component",
            ));
        }
        Ok(resolved)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Long path resolution is only supported on Windows",
        ))
    }
}

/// Opens `path` without following reparse points and returns its final path and NTFS object identity.
pub fn final_path_and_identity(path: &Path) -> Option<VerifiedHandleInfo> {
    final_path_and_identity_result(path).ok()
}

fn final_path_and_identity_result(path: &Path) -> std::io::Result<VerifiedHandleInfo> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
        };

        let clean = crate::security::strip_windows_verbatim_prefix(path);
        let open_path = if clean.as_os_str().len() >= 240 && clean.is_absolute() {
            to_windows_verbatim_path(&clean)
        } else {
            clean
        };
        let mut wide: Vec<u16> = open_path.as_os_str().encode_wide().collect();
        wide.push(0);

        // SAFETY: `wide` is null-terminated and lives across CreateFileW.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let info_res = if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        };
        let path_res = if info_res.is_ok() {
            let mut path_buf = vec![0u16; 1024];
            let mut len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    path_buf.as_mut_ptr(),
                    path_buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
            if len as usize >= path_buf.len() && len > 0 && len < 32_768 {
                path_buf.resize(len as usize + 1, 0);
                len = unsafe {
                    GetFinalPathNameByHandleW(
                        handle,
                        path_buf.as_mut_ptr(),
                        path_buf.len() as u32,
                        VOLUME_NAME_DOS,
                    )
                };
            }
            if len == 0 {
                Err(std::io::Error::last_os_error())
            } else if (len as usize) >= path_buf.len() {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Final path exceeds buffer limit",
                ))
            } else {
                String::from_utf16(&path_buf[..len as usize]).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "Non-UTF-16 final path")
                })
            }
        } else {
            Ok(String::new())
        };
        unsafe {
            CloseHandle(handle);
        }
        info_res?;
        let raw_final = path_res?;
        let final_path = crate::security::strip_windows_verbatim_prefix(Path::new(&raw_final));
        Ok(VerifiedHandleInfo {
            final_path,
            volume: u64::from(info.dwVolumeSerialNumber),
            index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            links: info.nNumberOfLinks,
            is_dir: (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
            attributes: info.dwFileAttributes,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Handle identity lookup is only supported on Windows",
        ))
    }
}

/// Verifies that `candidate_path` (which may use Windows 8.3 short-name segments) and
/// `canonical_path` resolve to the exact same local non-reparse physical object:
/// 1. Both pass `resolve_long_path_no_follow` and produce identical normalized long paths.
/// 2. Non-following handles to both have identical NTFS `(volume, index)` and object type.
/// 3. Neither handle is a reparse point or offline placeholder, and files have `links == 1`.
/// 4. Both handles' `GetFinalPathNameByHandleW` match the normalized long path.
pub fn verify_same_verified_windows_target(
    candidate_path: &Path,
    canonical_path: &Path,
    expect_dir: bool,
) -> std::io::Result<VerifiedHandleInfo> {
    let cand_long = resolve_long_path_no_follow(candidate_path)?;
    let canon_long = resolve_long_path_no_follow(canonical_path)?;
    let cand_norm = comparable_windows_path(&cand_long);
    let canon_norm = comparable_windows_path(&canon_long);
    if cand_norm != canon_norm {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Resolved long paths do not match",
        ));
    }

    let cand_info = final_path_and_identity_result(candidate_path)?;
    let canon_info = final_path_and_identity_result(canonical_path)?;
    if is_windows_reparse_or_offline(cand_info.attributes)
        || is_windows_reparse_or_offline(canon_info.attributes)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Reparse or offline target refused",
        ));
    }
    if cand_info.is_dir != expect_dir || canon_info.is_dir != expect_dir {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Target object type changed before delete",
        ));
    }
    if !expect_dir && (cand_info.links != 1 || canon_info.links != 1) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Hardlinked file target refused",
        ));
    }
    if cand_info.volume != canon_info.volume || cand_info.index != canon_info.index {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Target volume or file index mismatch",
        ));
    }
    if comparable_windows_path(&cand_info.final_path) != cand_norm
        || comparable_windows_path(&canon_info.final_path) != cand_norm
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Handle final path does not match verified long path",
        ));
    }
    Ok(cand_info)
}

/// Opens `path` without following reparse points using a read-only share mode
/// (`FILE_SHARE_READ`, no write sharing), reads its final path, NTFS object identity,
/// and SHA-256 content digest from that same handle (bounded at 4 MiB).
pub fn read_verified_file_digest(path: &Path) -> Option<(VerifiedHandleInfo, [u8; 32])> {
    #[cfg(windows)]
    {
        use sha2::{Digest, Sha256};
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, ReadFile,
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, OPEN_EXISTING, VOLUME_NAME_DOS,
        };

        const MAX_DIGEST_BYTES: u64 = 4 * 1024 * 1024;
        let clean = crate::security::strip_windows_verbatim_prefix(path);
        let open_path = if clean.as_os_str().len() >= 240 && clean.is_absolute() {
            to_windows_verbatim_path(&clean)
        } else {
            clean
        };
        let mut wide: Vec<u16> = open_path.as_os_str().encode_wide().collect();
        wide.push(0);

        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ, // deny concurrent writes and deletes
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }

        let result = (|| -> Option<(VerifiedHandleInfo, [u8; 32])> {
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
                return None;
            }
            if is_windows_reparse_or_offline(info.dwFileAttributes)
                || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                || info.nNumberOfLinks != 1
            {
                return None;
            }
            let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
            if size > MAX_DIGEST_BYTES {
                return None;
            }
            let mut path_buf = vec![0u16; 1024];
            let mut len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    path_buf.as_mut_ptr(),
                    path_buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
            if len as usize >= path_buf.len() && len > 0 && len < 32_768 {
                path_buf.resize(len as usize + 1, 0);
                len = unsafe {
                    GetFinalPathNameByHandleW(
                        handle,
                        path_buf.as_mut_ptr(),
                        path_buf.len() as u32,
                        VOLUME_NAME_DOS,
                    )
                };
            }
            if len == 0 || (len as usize) >= path_buf.len() {
                return None;
            }
            let raw_final = String::from_utf16(&path_buf[..len as usize]).ok()?;
            let final_path = crate::security::strip_windows_verbatim_prefix(Path::new(&raw_final));

            let mut hasher = Sha256::new();
            let mut chunk = [0u8; 16 * 1024];
            let mut total_read = 0u64;
            loop {
                let mut read_bytes = 0u32;
                let ok = unsafe {
                    ReadFile(
                        handle,
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut read_bytes,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    return None;
                }
                if read_bytes == 0 {
                    break;
                }
                total_read = total_read.saturating_add(u64::from(read_bytes));
                if total_read > MAX_DIGEST_BYTES {
                    return None;
                }
                hasher.update(&chunk[..read_bytes as usize]);
            }

            Some((
                VerifiedHandleInfo {
                    final_path,
                    volume: u64::from(info.dwVolumeSerialNumber),
                    index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
                    links: info.nNumberOfLinks,
                    is_dir: false,
                    attributes: info.dwFileAttributes,
                },
                hasher.finalize().into(),
            ))
        })();

        unsafe {
            CloseHandle(handle);
        }
        result
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Deletes a single verified file or empty directory via an open non-following Win32 handle
/// (`SetFileInformationByHandle` with `FileDispositionInfo`) with `FILE_SHARE_READ` only
/// (denying concurrent writes and deletes). Verifies final path, NTFS identity, link count,
/// reparse/offline flags, and for files the full SHA-256 content digest from that SAME handle.
pub fn delete_verified_handle(
    path: &Path,
    expected_volume: u64,
    expected_index: u64,
    expect_dir: bool,
    expected_content_digest: Option<[u8; 32]>,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use sha2::{Digest, Sha256};
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FileDispositionInfo, GetFileInformationByHandle,
            GetFinalPathNameByHandleW, ReadFile, SetFileInformationByHandle,
            BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_DISPOSITION_INFO,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_READ_DATA, FILE_SHARE_READ, OPEN_EXISTING, VOLUME_NAME_DOS,
        };

        const MAX_DIGEST_BYTES: u64 = 4 * 1024 * 1024;
        if has_reparse_ancestor_or_file(path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Reparse or offline target refused",
            ));
        }

        let clean = crate::security::strip_windows_verbatim_prefix(path);
        let open_path = if clean.as_os_str().len() >= 240 && clean.is_absolute() {
            to_windows_verbatim_path(&clean)
        } else {
            clean.clone()
        };
        let mut wide: Vec<u16> = open_path.as_os_str().encode_wide().collect();
        wide.push(0);

        let desired_access = if expect_dir {
            DELETE | FILE_READ_ATTRIBUTES
        } else {
            DELETE | FILE_READ_ATTRIBUTES | FILE_READ_DATA
        };
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ, // deny concurrent writes and deletes
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        let result = (|| -> std::io::Result<()> {
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
                return Err(std::io::Error::last_os_error());
            }

            let vol = u64::from(info.dwVolumeSerialNumber);
            let idx = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
            let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let links = info.nNumberOfLinks;
            if vol != expected_volume
                || idx != expected_index
                || is_dir != expect_dir
                || is_windows_reparse_or_offline(info.dwFileAttributes)
                || (!is_dir && links != 1)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "File identity or attributes changed before delete",
                ));
            }

            // Verify final path from the same locked handle.
            let mut path_buf = vec![0u16; 1024];
            let mut len = unsafe {
                GetFinalPathNameByHandleW(
                    handle,
                    path_buf.as_mut_ptr(),
                    path_buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
            if len as usize >= path_buf.len() && len > 0 && len < 32_768 {
                path_buf.resize(len as usize + 1, 0);
                len = unsafe {
                    GetFinalPathNameByHandleW(
                        handle,
                        path_buf.as_mut_ptr(),
                        path_buf.len() as u32,
                        VOLUME_NAME_DOS,
                    )
                };
            }
            if len == 0 || (len as usize) >= path_buf.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Could not resolve final path from handle",
                ));
            }
            let raw_final = String::from_utf16(&path_buf[..len as usize]).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "Non-UTF-16 final path")
            })?;
            let final_path = crate::security::strip_windows_verbatim_prefix(Path::new(&raw_final));
            let expected_long = resolve_long_path_no_follow(&clean)?;
            if comparable_windows_path(&expected_long) != comparable_windows_path(&final_path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Final path changed before delete",
                ));
            }

            // For files, verify full content SHA-256 directly from this locked handle.
            if !is_dir {
                let want = expected_content_digest.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Expected content digest required for verified file delete",
                    )
                })?;
                let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
                if size > MAX_DIGEST_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "File exceeds verified digest size limit",
                    ));
                }
                let mut hasher = Sha256::new();
                let mut chunk = [0u8; 16 * 1024];
                let mut total_read = 0u64;
                loop {
                    let mut read_bytes = 0u32;
                    let ok = unsafe {
                        ReadFile(
                            handle,
                            chunk.as_mut_ptr(),
                            chunk.len() as u32,
                            &mut read_bytes,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if read_bytes == 0 {
                        break;
                    }
                    total_read = total_read.saturating_add(u64::from(read_bytes));
                    if total_read > MAX_DIGEST_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "File exceeds verified digest size limit",
                        ));
                    }
                    hasher.update(&chunk[..read_bytes as usize]);
                }
                let actual: [u8; 32] = hasher.finalize().into();
                if actual != want {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "File content changed before delete",
                    ));
                }
            }

            // SetFileInformationByHandle(FileDispositionInfo) atomically refuses non-empty dirs.
            let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
            if unsafe {
                SetFileInformationByHandle(
                    handle,
                    FileDispositionInfo,
                    (&disp as *const FILE_DISPOSITION_INFO).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })();

        unsafe {
            CloseHandle(handle);
        }
        result
    }
    #[cfg(not(windows))]
    {
        let _ = (
            path,
            expected_volume,
            expected_index,
            expect_dir,
            expected_content_digest,
        );
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Verified handle deletion is only supported on Windows",
        ))
    }
}

/// Live Windows service state queried from the Service Control Manager (SCM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceLiveState {
    pub is_stopped: bool,
    pub current_state: u32,
    pub dependent_count: usize,
}

/// Queries a service's live running state and dependent services directly via SCM APIs.
pub fn query_service_live_state(service_name: &str) -> Option<ServiceLiveState> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, EnumDependentServicesW, OpenSCManagerW, OpenServiceW,
            QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
            SERVICE_STATE_ALL, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
        };

        if service_name.is_empty()
            || !service_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return None;
        }
        let mut wide: Vec<u16> = std::ffi::OsStr::new(service_name).encode_wide().collect();
        wide.push(0);

        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return None;
        }
        let svc = unsafe { OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            unsafe {
                CloseServiceHandle(scm);
            }
            return None;
        }

        let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut bytes_needed = 0u32;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc,
                SC_ENUM_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            )
        };
        let mut dep_needed = 0u32;
        let mut dep_count = 0u32;
        let dep_ok = unsafe {
            EnumDependentServicesW(
                svc,
                SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut dep_needed,
                &mut dep_count,
            )
        };
        // If dep_ok == 0 and dep_needed > 0, there are dependent services (ERROR_MORE_DATA).
        let dependent_count = if dep_ok != 0 {
            dep_count as usize
        } else if dep_needed > 0 {
            dep_count.max(1) as usize
        } else {
            0
        };

        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }

        if ok == 0 {
            return None;
        }
        Some(ServiceLiveState {
            is_stopped: ssp.dwCurrentState == SERVICE_STOPPED,
            current_state: ssp.dwCurrentState,
            dependent_count,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = service_name;
        None
    }
}
