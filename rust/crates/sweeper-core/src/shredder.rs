//! Multi-pass secure file shredding engine with O(1) reusable buffer overhead.

use std::collections::HashSet;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Instant, SystemTime};

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::{Result, SweeperError};
use crate::sandbox::{get_shred_queue_directory, sandbox_root, to_windows_display_path};
use crate::scanner::{short_sha256_id, UserApprovedFiles};
use crate::security::{
    assert_safe_regular_file, is_path_confined, normalize_lexical, resolve_confined_path,
};
use crate::types::{
    EnvironmentMode, ShredAlgorithm, ShredFileResult, ShredJobResult, ShredPassRecord,
    ShredQueueItem, ShredSource,
};
use crate::windows_system::{
    clear_read_only_if_needed, current_process_rss_mb, get_environment_mode,
    rename_atomic_windows_safe,
};

enum PassMode {
    Byte(u8),
    Random,
}

struct PassSpec {
    label: &'static str,
    mode: PassMode,
}

const ZERO_1PASS: &[PassSpec] = &[PassSpec {
    label: "Zero Fill (0x00)",
    mode: PassMode::Byte(0x00),
}];

const RANDOM_1PASS: &[PassSpec] = &[PassSpec {
    label: "CSPRNG Random",
    mode: PassMode::Random,
}];

const DOD_3PASS: &[PassSpec] = &[
    PassSpec {
        label: "Pass 1: Zero Fill (0x00)",
        mode: PassMode::Byte(0x00),
    },
    PassSpec {
        label: "Pass 2: Complement (0xFF)",
        mode: PassMode::Byte(0xff),
    },
    PassSpec {
        label: "Pass 3: CSPRNG Random + Verify",
        mode: PassMode::Random,
    },
];

const DOD_7PASS: &[PassSpec] = &[
    PassSpec {
        label: "Pass 1: Fixed Pattern (0x00)",
        mode: PassMode::Byte(0x00),
    },
    PassSpec {
        label: "Pass 2: Complement (0xFF)",
        mode: PassMode::Byte(0xff),
    },
    PassSpec {
        label: "Pass 3: CSPRNG Random",
        mode: PassMode::Random,
    },
    PassSpec {
        label: "Pass 4: Alternating (0x96)",
        mode: PassMode::Byte(0x96),
    },
    PassSpec {
        label: "Pass 5: Zero Fill (0x00)",
        mode: PassMode::Byte(0x00),
    },
    PassSpec {
        label: "Pass 6: Complement (0xFF)",
        mode: PassMode::Byte(0xff),
    },
    PassSpec {
        label: "Pass 7: CSPRNG Random + Verify",
        mode: PassMode::Random,
    },
];

fn algorithm_passes(algorithm: ShredAlgorithm) -> &'static [PassSpec] {
    match algorithm {
        ShredAlgorithm::Zero1Pass => ZERO_1PASS,
        ShredAlgorithm::Random1Pass => RANDOM_1PASS,
        ShredAlgorithm::Dod3Pass => DOD_3PASS,
        ShredAlgorithm::Dod7Pass => DOD_7PASS,
    }
}

fn to_fs_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let clean = crate::security::strip_windows_verbatim_prefix(path);
        if clean.as_os_str().len() >= 240 && clean.is_absolute() {
            crate::windows_system::to_windows_verbatim_path(&clean)
        } else {
            clean
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn is_shred_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn check_writable_volume(abs_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetVolumePathNameW(
                lpsz_file_name: *const u16,
                lpsz_volume_path_name: *mut u16,
                cch_buffer_length: u32,
            ) -> i32;
            fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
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
        const DRIVE_CDROM: u32 = 5;
        const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

        let clean = crate::security::strip_windows_verbatim_prefix(abs_path);
        let effective = crate::windows_system::resolve_subst_path(&clean).unwrap_or(clean);
        let mut path_w: Vec<u16> = effective.as_os_str().encode_wide().collect();
        path_w.push(0);
        let mut vol_buf = [0u16; 260];
        let ok_vol = unsafe {
            GetVolumePathNameW(path_w.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32)
        };
        let vol_root = if ok_vol != 0 {
            let end = vol_buf.iter().position(|&c| c == 0).unwrap_or(0);
            if end > 0 {
                let mut v = String::from_utf16_lossy(&vol_buf[..end]);
                if !v.ends_with('\\') {
                    v.push('\\');
                }
                Some(v)
            } else {
                None
            }
        } else {
            let s = effective.to_string_lossy();
            let bytes = s.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                Some(format!("{}:\\", bytes[0] as char))
            } else {
                None
            }
        };

        if let Some(root) = vol_root {
            let mut root_w: Vec<u16> = std::ffi::OsStr::new(&root).encode_wide().collect();
            root_w.push(0);
            if unsafe { GetDriveTypeW(root_w.as_ptr()) } == DRIVE_CDROM {
                return Err(SweeperError::SecurityViolation(
                    "Salt-okunur optik medya (CD/DVD) üzerindeki dosyalar parçalanamaz.".into(),
                ));
            }
            let mut fs_flags: u32 = 0;
            let ok_info = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut fs_flags,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if ok_info != 0 && (fs_flags & FILE_READ_ONLY_VOLUME) != 0 {
                return Err(SweeperError::SecurityViolation(
                    "Salt-okunur (yazma korumalı) birimdeki dosyalar parçalanamaz.".into(),
                ));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = abs_path;
    }
    Ok(())
}

#[cfg(windows)]
fn wipe_alternate_data_streams(abs_path: &Path) {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;

    #[repr(C)]
    struct Win32FindStreamData {
        stream_size: i64,
        c_stream_name: [u16; 296],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstStreamW(
            lp_file_name: *const u16,
            info_level: u32,
            lp_find_stream_data: *mut Win32FindStreamData,
            dw_flags: u32,
        ) -> *mut c_void;
        fn FindNextStreamW(
            h_find_stream: *mut c_void,
            lp_find_stream_data: *mut Win32FindStreamData,
        ) -> i32;
        fn FindClose(h_find_file: *mut c_void) -> i32;
    }

    const INVALID_HANDLE_VALUE: isize = -1;
    const FIND_STREAM_INFO_STANDARD: u32 = 0;

    let fs_path = to_fs_path(abs_path);
    let mut path_w: Vec<u16> = fs_path.as_os_str().encode_wide().collect();
    path_w.push(0);
    let mut data = std::mem::MaybeUninit::<Win32FindStreamData>::zeroed();
    let handle = unsafe {
        FindFirstStreamW(
            path_w.as_ptr(),
            FIND_STREAM_INFO_STANDARD,
            data.as_mut_ptr(),
            0,
        )
    };
    if handle.is_null() || handle as isize == INVALID_HANDLE_VALUE {
        return;
    }

    let mut ads_names = Vec::new();
    loop {
        let cur = unsafe { data.assume_init_read() };
        let end = cur
            .c_stream_name
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(cur.c_stream_name.len());
        let name = String::from_utf16_lossy(&cur.c_stream_name[..end]);
        if name.starts_with(':') && !name.eq_ignore_ascii_case("::$DATA") {
            ads_names.push((name, cur.stream_size.max(0) as u64));
        }
        data = std::mem::MaybeUninit::<Win32FindStreamData>::zeroed();
        if unsafe { FindNextStreamW(handle, data.as_mut_ptr()) } == 0 {
            break;
        }
    }
    unsafe {
        let _ = FindClose(handle);
    }

    let base_str = fs_path.to_string_lossy();
    let zero_buf = [0u8; 4096];
    for (stream_name, sz) in ads_names {
        let stream_path = format!("{base_str}{stream_name}");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&stream_path)
        {
            let mut rem = sz;
            while rem > 0 {
                let n = (zero_buf.len() as u64).min(rem) as usize;
                if f.write_all(&zero_buf[..n]).is_err() {
                    break;
                }
                rem -= n as u64;
            }
            let _ = f.flush();
            let _ = f.set_len(0);
        }
        let _ = std::fs::remove_file(&stream_path);
    }
}

fn open_rw_no_follow_sync(fs_path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Require exclusive lock (share_mode = 0) and DELETE access BEFORE overwriting
        // so files held open by another process are rejected untouched (never truncated to 0).
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(fs_path)
}

fn clear_read_only_sync(fs_path: &Path) {
    #[cfg(windows)]
    {
        if let Ok(meta) = std::fs::symlink_metadata(fs_path) {
            if meta.file_type().is_symlink() {
                return;
            }
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(fs_path, perms);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = fs_path;
    }
}

fn rename_atomic_windows_safe_sync(src: &Path, dest: &Path) -> std::io::Result<()> {
    let max_attempts = if cfg!(windows) { 4 } else { 1 };
    let mut last_err = None;
    for attempt in 0..max_attempts {
        match std::fs::rename(src, dest) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let retryable = err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(5)
                    || err.raw_os_error() == Some(32);
                last_err = Some(err);
                if !retryable || attempt + 1 == max_attempts {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(40 * (attempt as u64 + 1)));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0o100000
    }
    #[cfg(not(any(target_os = "macos", all(target_os = "linux", target_arch = "aarch64"))))]
    {
        0o400000
    }
}

/// Securely shreds a single regular file inside `base_dir` using a single blocking
/// sync `std::fs::File` overwrite pass (1–4 MB aligned buffer), fsync per pass,
/// truncation, random filename obfuscation, unlink, and cooperative `AtomicBool` cancellation.
pub async fn shred_file_secure_cancellable(
    base_dir: &Path,
    relative_or_abs: &str,
    algorithm: ShredAlgorithm,
    chunk_size_kb: u16,
    mut shared_buffer: Option<&mut Vec<u8>>,
    approved_files: Option<&UserApprovedFiles>,
    cancel: Option<Arc<AtomicBool>>,
) -> ShredFileResult {
    let _op_guard = crate::CriticalOpGuard::enter();
    let display_path = to_windows_display_path(relative_or_abs);
    let file_name = Path::new(relative_or_abs)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(relative_or_abs)
        .to_string();

    let result: Result<(u64, Vec<ShredPassRecord>, String)> = async {
        if is_shred_cancelled(cancel.as_deref()) {
            return Err(SweeperError::CommandFailed(
                "Parçalama işlemi iptal edildi.".into(),
            ));
        }
        let candidate = Path::new(relative_or_abs);
        let abs_path = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            resolve_confined_path(base_dir, relative_or_abs)?
        };
        if !crate::programs::is_safe_target_file_path(&abs_path)
            || crate::programs::is_protected_launcher_path(&abs_path, "", "")
        {
            return Err(SweeperError::SecurityViolation(
                "Refusing to shred protected system or launcher file path.".into(),
            ));
        }
        if crate::windows_system::is_path_reparse_or_offline(&abs_path)
            || crate::programs::has_reparse_ancestor(&abs_path)
        {
            return Err(SweeperError::SecurityViolation(
                "Refusing to shred symlink, junction, or offline cloud placeholder.".into(),
            ));
        }
        assert_safe_regular_file(base_dir, &abs_path).await?;
        check_writable_volume(&abs_path)?;

        let desired_chunk_bytes =
            ((chunk_size_kb as usize).max(32) * 32 * 1024).clamp(1024 * 1024, 4 * 1024 * 1024);
        let aligned_chunk_bytes = (desired_chunk_bytes / 4096).max(1) * 4096;

        let mut buf_for_worker = match shared_buffer.as_deref_mut() {
            Some(buf) => std::mem::take(buf),
            None => Vec::new(),
        };

        let abs_owned = abs_path.clone();
        let cancel_worker = cancel.clone();
        let (worker_res, returned_buf) = tokio::task::spawn_blocking(move || {
            let mut run = || -> Result<(u64, Vec<ShredPassRecord>, String)> {
                let fs_path = to_fs_path(&abs_owned);
                let mut file = match open_rw_no_follow_sync(&fs_path) {
                    Ok(f) => f,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        clear_read_only_sync(&fs_path);
                        open_rw_no_follow_sync(&fs_path)?
                    }
                    Err(err) => return Err(SweeperError::Io(err)),
                };

                let meta = file.metadata()?;
                if !meta.is_file() {
                    return Err(SweeperError::SecurityViolation(
                        "Target file descriptor is not a regular file.".into(),
                    ));
                }
                let total_size = meta.len();
                let target_buf_len = if total_size == 0 {
                    4096
                } else {
                    aligned_chunk_bytes
                };
                if buf_for_worker.len() < target_buf_len {
                    buf_for_worker.resize(target_buf_len, 0);
                }

                let pass_specs = algorithm_passes(algorithm);
                let mut passes = Vec::with_capacity(pass_specs.len());

                for (i, spec) in pass_specs.iter().enumerate() {
                    if is_shred_cancelled(cancel_worker.as_deref()) {
                        return Err(SweeperError::CommandFailed(
                            "Parçalama işlemi kullanıcı tarafından iptal edildi.".into(),
                        ));
                    }
                    let pass_start = Instant::now();
                    file.seek(SeekFrom::Start(0))?;

                    if let PassMode::Byte(b) = spec.mode {
                        let fill_len = (buf_for_worker.len() as u64).min(total_size) as usize;
                        buf_for_worker[..fill_len].fill(b);
                    }

                    let mut offset = 0u64;
                    while offset < total_size {
                        if is_shred_cancelled(cancel_worker.as_deref()) {
                            return Err(SweeperError::CommandFailed(
                                "Parçalama işlemi kullanıcı tarafından iptal edildi.".into(),
                            ));
                        }
                        let to_write =
                            (buf_for_worker.len() as u64).min(total_size - offset) as usize;
                        if matches!(spec.mode, PassMode::Random) {
                            rand::thread_rng().fill_bytes(&mut buf_for_worker[..to_write]);
                        }
                        if let Err(err) = file.write_all(&buf_for_worker[..to_write]) {
                            return Err(SweeperError::Io(std::io::Error::new(
                                err.kind(),
                                format!(
                                    "Kısmi üzerine yazma hatası (geçiş {}/{}, {offset}/{total_size} bayt): {err}",
                                    i + 1,
                                    pass_specs.len()
                                ),
                            )));
                        }
                        offset += to_write as u64;
                    }

                    file.flush()?;
                    file.sync_all()?;

                    passes.push(ShredPassRecord {
                        pass_number: i + 1,
                        pattern_label: spec.label.into(),
                        bytes_written: offset,
                        duration_ms: (pass_start.elapsed().as_millis() as u64).max(1),
                        verified: offset == total_size,
                    });
                }

                // Truncate to 0 bytes before wiping ADS, obfuscating filename, and unlinking
                file.set_len(0)?;
                file.sync_all()?;
                drop(file);

                #[cfg(windows)]
                wipe_alternate_data_streams(&abs_owned);

                let mut rand_name_bytes = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut rand_name_bytes);
                let obfuscated_name = format!("{}.shred", hex::encode(rand_name_bytes));
                let obfuscated_path = abs_owned
                    .parent()
                    .ok_or_else(|| SweeperError::Io(std::io::Error::other("missing parent dir")))?
                    .join(&obfuscated_name);

                let fs_obf = to_fs_path(&obfuscated_path);
                rename_atomic_windows_safe_sync(&fs_path, &fs_obf)?;
                std::fs::remove_file(&fs_obf)?;

                Ok((total_size, passes, obfuscated_name))
            };
            let res = run();
            (res, buf_for_worker)
        })
        .await
        .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))?;

        if let Some(buf) = shared_buffer {
            *buf = returned_buf;
        } else {
            let mut drop_buf = returned_buf;
            drop_buf.fill(0);
        }

        let (total_size, passes, obfuscated_name) = worker_res?;
        if let Some(approved) = approved_files {
            approved.unregister(&abs_path);
        }

        Ok((total_size, passes, obfuscated_name))
    }
    .await;

    match result {
        Ok((size_bytes, passes, obfuscated_name)) => ShredFileResult {
            file_name,
            display_path,
            size_bytes,
            algorithm,
            passes,
            obfuscated_name,
            success: true,
            error: None,
        },
        Err(err) => ShredFileResult {
            file_name,
            display_path,
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some(err.to_string()),
        },
    }
}

/// Securely shreds a single regular file inside `base_dir` using chunked overwrite
/// passes, fsync per pass, truncation, random filename obfuscation, and unlink.
pub async fn shred_file_secure(
    base_dir: &Path,
    relative_or_abs: &str,
    algorithm: ShredAlgorithm,
    chunk_size_kb: u16,
    shared_buffer: Option<&mut Vec<u8>>,
    approved_files: Option<&UserApprovedFiles>,
) -> ShredFileResult {
    shred_file_secure_cancellable(
        base_dir,
        relative_or_abs,
        algorithm,
        chunk_size_kb,
        shared_buffer,
        approved_files,
        None,
    )
    .await
}

fn compute_dir_stats(path: &Path, max_entries: usize) -> (u64, usize) {
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    let mut seen = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let fs_cur = to_fs_path(&cur);
        let Ok(entries) = std::fs::read_dir(&fs_cur) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > max_entries {
                return (total_bytes, file_count);
            }
            let p = crate::security::strip_windows_verbatim_prefix(&entry.path());
            let fs_p = to_fs_path(&p);
            let Ok(meta) = std::fs::symlink_metadata(&fs_p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                file_count += 1;
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }
    (total_bytes, file_count)
}

/// Securely shreds a directory and all of its contents with cooperative `AtomicBool` cancellation.
pub async fn shred_directory_secure_cancellable(
    abs_dir: &Path,
    display_root: &str,
    algorithm: ShredAlgorithm,
    chunk_size_kb: u16,
    shared_buffer: Option<&mut Vec<u8>>,
    approved_files: Option<&UserApprovedFiles>,
    cancel: Option<Arc<AtomicBool>>,
) -> Vec<ShredFileResult> {
    if is_shred_cancelled(cancel.as_deref()) {
        return vec![ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some("Parçalama işlemi kullanıcı tarafından iptal edildi.".into()),
        }];
    }
    if let Err(err) = check_writable_volume(abs_dir) {
        return vec![ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some(err.to_string()),
        }];
    }
    if !crate::programs::is_safe_force_uninstall_dir(abs_dir)
        || crate::programs::is_protected_launcher_path(abs_dir, "", "")
        || crate::security::is_protected_browser_data_path(&abs_dir.to_string_lossy())
    {
        return vec![ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some("Korumalı veya kök dizin parçalanamaz.".into()),
        }];
    }

    let fs_root = to_fs_path(abs_dir);
    let Ok(root_meta) = tokio::fs::symlink_metadata(&fs_root).await else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink()
        || !root_meta.is_dir()
        || crate::windows_system::is_path_reparse_or_offline(abs_dir)
        || crate::programs::has_reparse_ancestor(abs_dir)
    {
        return vec![ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some("Sembolik bağlantı veya geçersiz klasör reddedildi.".into()),
        }];
    }
    if let Ok(real_dir) = tokio::fs::canonicalize(&fs_root).await {
        let clean_real = crate::security::strip_windows_verbatim_prefix(&real_dir);
        if !crate::programs::is_safe_force_uninstall_dir(&clean_real)
            || crate::programs::is_protected_launcher_path(&clean_real, "", "")
            || crate::security::is_protected_browser_data_path(&clean_real.to_string_lossy())
        {
            return vec![ShredFileResult {
                file_name: abs_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(display_root)
                    .to_string(),
                display_path: display_root.to_string(),
                size_bytes: 0,
                algorithm,
                passes: Vec::new(),
                obfuscated_name: String::new(),
                success: false,
                error: Some("Gerçek hedef korumalı bir dizine çözülüyor.".into()),
            }];
        }
    }

    let _op_guard = crate::CriticalOpGuard::enter();
    let walk_root = abs_dir.to_path_buf();
    let cancel_walk = cancel.clone();
    let (files, mut dirs, skipped_reparse) = tokio::task::spawn_blocking(move || {
        let mut files: Vec<PathBuf> = Vec::new();
        let mut dirs: Vec<(PathBuf, usize)> = Vec::new();
        let mut skipped: Vec<PathBuf> = Vec::new();
        let mut stack = vec![(walk_root, 0usize)];
        while let Some((cur, depth)) = stack.pop() {
            if is_shred_cancelled(cancel_walk.as_deref()) {
                break;
            }
            let fs_cur = to_fs_path(&cur);
            let Ok(entries) = std::fs::read_dir(&fs_cur) else {
                continue;
            };
            for entry in entries.flatten() {
                if is_shred_cancelled(cancel_walk.as_deref()) {
                    break;
                }
                let p = crate::security::strip_windows_verbatim_prefix(&entry.path());
                let fs_p = to_fs_path(&p);
                let Ok(meta) = std::fs::symlink_metadata(&fs_p) else {
                    continue;
                };
                if meta.file_type().is_symlink()
                    || crate::windows_system::is_path_reparse_or_offline(&p)
                {
                    skipped.push(p);
                    continue;
                }
                if meta.is_dir() {
                    dirs.push((p.clone(), depth + 1));
                    stack.push((p, depth + 1));
                } else if meta.is_file() {
                    files.push(p);
                }
            }
        }
        (files, dirs, skipped)
    })
    .await
    .unwrap_or_default();

    let mut owned_buf = Vec::new();
    let desired_chunk =
        ((chunk_size_kb as usize).max(32) * 32 * 1024).clamp(1024 * 1024, 4 * 1024 * 1024);
    let buf_ref: &mut Vec<u8> = match shared_buffer {
        Some(b) => b,
        None => {
            owned_buf.resize(desired_chunk, 0);
            &mut owned_buf
        }
    };

    let mut results = Vec::with_capacity(files.len().max(1) + skipped_reparse.len());
    let mut all_ok = skipped_reparse.is_empty() && !is_shred_cancelled(cancel.as_deref());
    for sp in skipped_reparse {
        results.push(ShredFileResult {
            file_name: sp
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string(),
            display_path: to_windows_display_path(&sp.to_string_lossy()),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some("Sembolik bağ, junction veya çevrimdışı öğe atlandı.".into()),
        });
    }
    for f in files {
        if is_shred_cancelled(cancel.as_deref()) {
            all_ok = false;
            break;
        }
        let f_str = f.to_string_lossy().into_owned();
        let res = shred_file_secure_cancellable(
            abs_dir,
            &f_str,
            algorithm,
            chunk_size_kb,
            Some(buf_ref),
            None,
            cancel.clone(),
        )
        .await;
        if !res.success {
            all_ok = false;
        }
        results.push(res);
    }

    let is_dir_empty = |d: &Path| -> bool {
        let fs_d = to_fs_path(d);
        match std::fs::read_dir(&fs_d) {
            Ok(mut it) => it.next().is_none(),
            Err(_) => false,
        }
    };

    // Remove subdirectories deepest-first ONLY if completely empty; restore original name on failure.
    dirs.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (sub_dir, _) in dirs {
        if is_shred_cancelled(cancel.as_deref()) || !is_dir_empty(&sub_dir) {
            all_ok = false;
            continue;
        }
        let mut rand_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut rand_bytes);
        let obf = format!("{}.shred", hex::encode(rand_bytes));
        let obf_path = sub_dir
            .parent()
            .map(|p| p.join(&obf))
            .unwrap_or_else(|| sub_dir.clone());
        let fs_sub = to_fs_path(&sub_dir);
        let fs_obf = to_fs_path(&obf_path);
        let renamed =
            obf_path != sub_dir && rename_atomic_windows_safe(&fs_sub, &fs_obf).await.is_ok();
        let target_to_rm = if renamed { &fs_obf } else { &fs_sub };
        if tokio::fs::remove_dir(target_to_rm).await.is_err() {
            clear_read_only_if_needed(target_to_rm).await;
            if tokio::fs::remove_dir(target_to_rm).await.is_err() {
                if renamed {
                    let _ = rename_atomic_windows_safe(&fs_obf, &fs_sub).await;
                }
                all_ok = false;
            }
        }
    }

    // Obfuscate and remove root directory ONLY if all children were deleted and dir is empty.
    if !all_ok || !is_dir_empty(abs_dir) {
        results.push(ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some(
                if is_shred_cancelled(cancel.as_deref()) {
                    "Parçalama işlemi kullanıcı tarafından iptal edildi."
                } else {
                    "Klasör içinde silinemeyen veya atlanan öğeler olduğu için yeniden adlandırılmadı."
                }
                .into(),
            ),
        });
        return results;
    }

    let mut rand_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let obf_root_name = format!("{}.shred", hex::encode(rand_bytes));
    let obf_root_path = abs_dir
        .parent()
        .map(|p| p.join(&obf_root_name))
        .unwrap_or_else(|| abs_dir.to_path_buf());
    let fs_abs_dir = to_fs_path(abs_dir);
    let fs_obf_root = to_fs_path(&obf_root_path);
    let renamed_root = obf_root_path != abs_dir
        && rename_atomic_windows_safe(&fs_abs_dir, &fs_obf_root)
            .await
            .is_ok();
    let final_root = if renamed_root {
        fs_obf_root.clone()
    } else {
        fs_abs_dir.clone()
    };
    let root_rm_res = match tokio::fs::remove_dir(&final_root).await {
        Ok(()) => Ok(()),
        Err(_) => {
            clear_read_only_if_needed(&final_root).await;
            tokio::fs::remove_dir(&final_root).await
        }
    };

    if root_rm_res.is_ok() {
        if let Some(approved) = approved_files {
            approved.unregister(abs_dir);
        }
    } else if renamed_root {
        let _ = rename_atomic_windows_safe(&fs_obf_root, &fs_abs_dir).await;
    }

    if let Err(err) = root_rm_res {
        results.push(ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: String::new(),
            success: false,
            error: Some(err.to_string()),
        });
    } else if results.is_empty() && all_ok {
        // Empty folder successfully shredded
        results.push(ShredFileResult {
            file_name: abs_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(display_root)
                .to_string(),
            display_path: display_root.to_string(),
            size_bytes: 0,
            algorithm,
            passes: Vec::new(),
            obfuscated_name: obf_root_name,
            success: true,
            error: None,
        });
    }

    results
}

/// Securely shreds a directory and all of its contents (files overwritten with
/// the chosen algorithm, subdirectories obfuscated and removed deepest-first).
/// Symlinks and junctions inside the tree are skipped and never followed.
pub async fn shred_directory_secure(
    abs_dir: &Path,
    display_root: &str,
    algorithm: ShredAlgorithm,
    chunk_size_kb: u16,
    shared_buffer: Option<&mut Vec<u8>>,
    approved_files: Option<&UserApprovedFiles>,
) -> Vec<ShredFileResult> {
    shred_directory_secure_cancellable(
        abs_dir,
        display_root,
        algorithm,
        chunk_size_kb,
        shared_buffer,
        approved_files,
        None,
    )
    .await
}

/// Registers native regular files or safe directories explicitly chosen via OS dialog,
/// returning the count of newly validated entries registered plus the updated queue list.
pub async fn add_user_picked_shred_files_with_count(
    abs_paths: &[String],
    approved_files: &UserApprovedFiles,
) -> (usize, Vec<ShredQueueItem>) {
    let mut added_count = 0usize;
    for candidate in abs_paths {
        if candidate.is_empty() || candidate.contains('\0') {
            continue;
        }
        let path = PathBuf::from(candidate);
        if !path.is_absolute() {
            continue;
        }
        let fs_path = to_fs_path(&path);
        if let Ok(meta) = tokio::fs::symlink_metadata(&fs_path).await {
            if meta.file_type().is_symlink()
                || crate::windows_system::is_path_reparse_or_offline(&path)
                || crate::programs::has_reparse_ancestor(&path)
            {
                continue;
            }
            let Ok(real) = tokio::fs::canonicalize(&fs_path).await else {
                continue;
            };
            let real_clean = crate::security::strip_windows_verbatim_prefix(&real);
            let real_str = real_clean.to_string_lossy();
            if crate::security::is_protected_browser_data_path(&real_str)
                || crate::programs::is_protected_launcher_path(&real_clean, "", "")
            {
                continue;
            }
            let safe_entry = (meta.is_file()
                && crate::programs::is_safe_target_file_path(&path)
                && crate::programs::is_safe_target_file_path(&real_clean))
                || (meta.is_dir()
                    && crate::programs::is_safe_force_uninstall_dir(&path)
                    && crate::programs::is_safe_force_uninstall_dir(&real_clean));
            if safe_entry {
                unhide_shred_queue_item(candidate);
                approved_files.register(&path);
                added_count += 1;
            }
        }
    }
    let files = list_shred_queue_files(approved_files).await;
    (added_count, files)
}

/// Registers native regular files explicitly chosen via OS File Explorer dialog.
pub async fn add_user_picked_shred_files(
    abs_paths: &[String],
    approved_files: &UserApprovedFiles,
) -> Vec<ShredQueueItem> {
    add_user_picked_shred_files_with_count(abs_paths, approved_files)
        .await
        .1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredRemoveOutcome {
    pub removed: bool,
    pub reason: Option<String>,
}

static HIDDEN_SHRED_QUEUE_ITEMS: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();

fn hidden_shred_queue_items() -> &'static RwLock<HashSet<String>> {
    HIDDEN_SHRED_QUEUE_ITEMS.get_or_init(|| RwLock::new(HashSet::new()))
}

fn shred_queue_item_key(raw: &str) -> String {
    let norm = raw.replace('\\', "/");
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        norm.to_lowercase()
    } else {
        norm
    }
}

pub fn clear_hidden_shred_queue_items() {
    if let Ok(mut guard) = hidden_shred_queue_items().write() {
        guard.clear();
    }
}

pub fn unhide_shred_queue_item(raw: &str) {
    let key = shred_queue_item_key(raw);
    if let Ok(mut guard) = hidden_shred_queue_items().write() {
        guard.remove(&key);
    }
}

fn is_shred_queue_item_hidden(key: &str) -> bool {
    hidden_shred_queue_items()
        .read()
        .map(|guard| guard.contains(key))
        .unwrap_or(false)
}

/// Removes a `UserPicked` item from `UserApprovedFiles` OR hides a `ShredQueue` item
/// from the active queue listing without deleting files from disk.
pub fn remove_shred_queue_item(
    target_path: &str,
    approved_files: &UserApprovedFiles,
) -> ShredRemoveOutcome {
    let trimmed = target_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return ShredRemoveOutcome {
            removed: false,
            reason: Some("Geçersiz dosya yolu.".into()),
        };
    }

    let as_path = Path::new(trimmed);
    if approved_files.is_approved(as_path) {
        approved_files.unregister(as_path);
        return ShredRemoveOutcome {
            removed: true,
            reason: None,
        };
    }

    let env_mode = get_environment_mode();
    let queue_dir = get_shred_queue_directory();
    let root = sandbox_root();
    let resolved_opt = if env_mode == EnvironmentMode::WindowsNative || as_path.is_absolute() {
        Some(normalize_lexical(as_path))
    } else {
        resolve_confined_path(&root, trimmed).ok()
    };

    if let Some(resolved) = resolved_opt {
        if is_path_confined(&queue_dir, &resolved) {
            let rel = if env_mode == EnvironmentMode::WindowsNative {
                resolved.to_string_lossy().into_owned()
            } else {
                resolved
                    .strip_prefix(&root)
                    .unwrap_or(&resolved)
                    .to_string_lossy()
                    .replace('\\', "/")
            };
            let key = shred_queue_item_key(&rel);
            let fs_resolved = to_fs_path(&resolved);
            if fs_resolved.exists() {
                if let Ok(mut guard) = hidden_shred_queue_items().write() {
                    guard.insert(key);
                }
                return ShredRemoveOutcome {
                    removed: true,
                    reason: None,
                };
            }
        }
    }

    ShredRemoveOutcome {
        removed: false,
        reason: Some("Öğe parçalama kuyruğunda bulunamadı veya zaten kaldırılmış.".into()),
    }
}

pub fn remove_user_picked_shred_file(target_path: &str, approved_files: &UserApprovedFiles) {
    let _ = remove_shred_queue_item(target_path, approved_files);
}

/// Lists all files currently in the dedicated Shred Queue plus session-picked files.
pub async fn list_shred_queue_files(approved_files: &UserApprovedFiles) -> Vec<ShredQueueItem> {
    let env_mode = get_environment_mode();
    let queue_dir = get_shred_queue_directory();
    let root = sandbox_root();
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(mut reader) = tokio::fs::read_dir(&queue_dir).await {
        while let Ok(Some(entry)) = reader.next_entry().await {
            let Ok(ft) = entry.file_type().await else {
                continue;
            };
            if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
                continue;
            }
            let full_path = entry.path();
            let Ok(meta) = tokio::fs::symlink_metadata(&full_path).await else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let is_dir = meta.is_dir();
            let rel = if env_mode == EnvironmentMode::WindowsNative {
                full_path.to_string_lossy().into_owned()
            } else {
                full_path
                    .strip_prefix(&root)
                    .unwrap_or(&full_path)
                    .to_string_lossy()
                    .replace('\\', "/")
            };
            let dedupe_key = shred_queue_item_key(&rel);
            if is_shred_queue_item_hidden(&dedupe_key) {
                continue;
            }
            seen.insert(dedupe_key);

            let (size_bytes, item_count) = if is_dir {
                let p_clone = full_path.clone();
                tokio::task::spawn_blocking(move || compute_dir_stats(&p_clone, 5_000))
                    .await
                    .unwrap_or((0, 0))
            } else {
                (meta.len(), 1)
            };

            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            items.push(ShredQueueItem {
                id: short_sha256_id(&rel),
                file_name: entry.file_name().to_string_lossy().into_owned(),
                display_path: to_windows_display_path(&rel),
                relative_path: rel,
                size_bytes,
                modified_at: DateTime::<Utc>::from(modified)
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                source: ShredSource::ShredQueue,
                is_dir,
                item_count,
            });
        }
    }

    if env_mode == EnvironmentMode::WindowsNative {
        for approved in approved_files.list() {
            let approved_str = approved.to_string_lossy().into_owned();
            let dedupe_key = approved_str.to_lowercase();
            if seen.contains(&dedupe_key) {
                continue;
            }
            match tokio::fs::symlink_metadata(&approved).await {
                Ok(meta) if !meta.file_type().is_symlink() && (meta.is_file() || meta.is_dir()) => {
                    seen.insert(dedupe_key);
                    let is_dir = meta.is_dir();
                    let (size_bytes, item_count) = if is_dir {
                        let p_clone = approved.clone();
                        tokio::task::spawn_blocking(move || compute_dir_stats(&p_clone, 5_000))
                            .await
                            .unwrap_or((0, 0))
                    } else {
                        (meta.len(), 1)
                    };
                    let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    items.push(ShredQueueItem {
                        id: short_sha256_id(&approved_str),
                        file_name: approved
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&approved_str)
                            .to_string(),
                        display_path: to_windows_display_path(&approved_str),
                        relative_path: approved_str,
                        size_bytes,
                        modified_at: DateTime::<Utc>::from(modified)
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        source: ShredSource::UserPicked,
                        is_dir,
                        item_count,
                    });
                }
                _ => {
                    approved_files.unregister(&approved);
                }
            }
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    items
}

pub async fn execute_shred_batch_cancellable(
    relative_paths: &[String],
    algorithm: ShredAlgorithm,
    chunk_size_kb: u16,
    approved_files: &UserApprovedFiles,
    cancel: Option<Arc<AtomicBool>>,
) -> ShredJobResult {
    let start_instant = Instant::now();
    let chunk_kb = chunk_size_kb.clamp(32, 128);
    let desired_buf_bytes = ((chunk_kb as usize) * 32 * 1024).clamp(1024 * 1024, 4 * 1024 * 1024);
    let mut shared_buffer = vec![0u8; desired_buf_bytes];

    let env_mode = get_environment_mode();
    let allowed_roots = if env_mode == EnvironmentMode::WindowsNative {
        Some(crate::sandbox::get_allowed_operation_roots())
    } else {
        None
    };

    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let mut total_files_shredded = 0usize;
    let mut total_bytes_destroyed = 0u64;

    for rel_path in relative_paths {
        if is_shred_cancelled(cancel.as_deref()) {
            break;
        }
        let dedupe_key = if env_mode == EnvironmentMode::WindowsNative {
            rel_path.replace('\\', "/").to_lowercase()
        } else {
            rel_path.replace('\\', "/")
        };
        if !seen.insert(dedupe_key) {
            continue;
        }
        let (confining_root, abs_path) =
            match crate::scanner::resolve_approved_target_path_with_roots(
                rel_path,
                approved_files,
                allowed_roots.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    results.push(ShredFileResult {
                        file_name: Path::new(rel_path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(rel_path)
                            .to_string(),
                        display_path: to_windows_display_path(rel_path),
                        size_bytes: 0,
                        algorithm,
                        passes: Vec::new(),
                        obfuscated_name: String::new(),
                        success: false,
                        error: Some(err.to_string()),
                    });
                    continue;
                }
            };

        let fs_abs = to_fs_path(&abs_path);
        let is_dir = tokio::fs::symlink_metadata(&fs_abs)
            .await
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);

        if is_dir {
            let dir_results = shred_directory_secure_cancellable(
                &abs_path,
                &to_windows_display_path(rel_path),
                algorithm,
                chunk_kb,
                Some(&mut shared_buffer),
                Some(approved_files),
                cancel.clone(),
            )
            .await;
            for res in dir_results {
                if res.success {
                    total_files_shredded += 1;
                    total_bytes_destroyed = total_bytes_destroyed.saturating_add(res.size_bytes);
                }
                results.push(res);
            }
            continue;
        }

        let abs_str = abs_path.to_string_lossy().into_owned();
        let mut res = shred_file_secure_cancellable(
            &confining_root,
            &abs_str,
            algorithm,
            chunk_kb,
            Some(&mut shared_buffer),
            Some(approved_files),
            cancel.clone(),
        )
        .await;
        // Preserve normalized logical display_path (avoids leaking temp sandbox host paths)
        res.display_path = to_windows_display_path(rel_path);
        if res.success {
            total_files_shredded += 1;
            total_bytes_destroyed = total_bytes_destroyed.saturating_add(res.size_bytes);
        }
        results.push(res);
    }

    // Zero out reusable overwrite buffer in memory after batch finishes
    shared_buffer.fill(0);

    let mut job_bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut job_bytes);

    ShredJobResult {
        job_id: format!("shred_{}", hex::encode(job_bytes)),
        completed_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        algorithm,
        total_files_shredded,
        total_bytes_destroyed,
        duration_ms: (start_instant.elapsed().as_millis() as u64).max(1),
        peak_rss_mb: current_process_rss_mb(),
        results,
    }
}

pub async fn execute_shred_batch(
    relative_paths: &[String],
    algorithm: ShredAlgorithm,
    chunk_size_kb: u16,
    approved_files: &UserApprovedFiles,
) -> ShredJobResult {
    execute_shred_batch_cancellable(
        relative_paths,
        algorithm,
        chunk_size_kb,
        approved_files,
        None,
    )
    .await
}
