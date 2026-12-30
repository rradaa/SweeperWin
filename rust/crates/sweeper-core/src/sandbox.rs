//! Windows scan target definitions and on-disk sandbox provisioner.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tokio::io::AsyncWriteExt;

use crate::error::{Result, SweeperError};
use crate::security::{resolve_confined_path, sanitize_single_file_name};
use crate::types::{EnvironmentMode, JunkCategoryId, SafetyLevel, ScanTargetDefinition};
use crate::windows_system::{
    get_environment_mode, get_persistent_data_dir, get_system_drive_root,
    has_reparse_ancestor_or_file, is_path_reparse_or_offline,
};

pub const SHRED_QUEUE_REL: &str = "C/Users/DefaultUser/Desktop/ShredQueue";

pub const SCAN_TARGETS: &[ScanTargetDefinition] = &[
    ScanTargetDefinition {
        id: JunkCategoryId::WindowsTemp,
        windows_path: r"C:\Windows\Temp",
        sandbox_rel_path: "C/Windows/Temp",
        safety_level: SafetyLevel::Safe,
        extensions: &[
            ".tmp", ".log", ".etl", ".cab", ".dmp", ".bak", ".old", ".chk",
        ],
        allow_extensionless_in_native: false,
        default_selected: true,
    },
    ScanTargetDefinition {
        id: JunkCategoryId::UserTemp,
        windows_path: r"C:\Users\DefaultUser\AppData\Local\Temp",
        sandbox_rel_path: "C/Users/DefaultUser/AppData/Local/Temp",
        safety_level: SafetyLevel::Safe,
        extensions: &[
            ".tmp",
            ".bak",
            ".cache",
            ".msi",
            ".log",
            ".dmp",
            ".old",
            ".etl",
            ".cab",
            ".chk",
            ".crdownload",
        ],
        allow_extensionless_in_native: false,
        default_selected: true,
    },
    ScanTargetDefinition {
        id: JunkCategoryId::BrowserCache,
        windows_path: r"C:\Users\DefaultUser\AppData\Local\Microsoft\Edge\User Data\Default\Cache",
        sandbox_rel_path:
            "C/Users/DefaultUser/AppData/Local/Microsoft/Edge/User Data/Default/Cache",
        safety_level: SafetyLevel::Safe,
        extensions: &[".cache", ".bin", ".dat", ".tmp"],
        allow_extensionless_in_native: true,
        default_selected: true,
    },
    ScanTargetDefinition {
        id: JunkCategoryId::WindowsUpdate,
        windows_path: r"C:\Windows\SoftwareDistribution\Download",
        sandbox_rel_path: "C/Windows/SoftwareDistribution/Download",
        safety_level: SafetyLevel::Safe,
        extensions: &[".esd", ".cab", ".psf", ".bin", ".msu", ".exe", ".xml"],
        allow_extensionless_in_native: true,
        default_selected: true,
    },
    ScanTargetDefinition {
        id: JunkCategoryId::PrefetchLogs,
        windows_path: r"C:\Windows\Prefetch",
        sandbox_rel_path: "C/Windows/Prefetch",
        safety_level: SafetyLevel::Moderate,
        extensions: &[".pf", ".log", ".db"],
        allow_extensionless_in_native: false,
        default_selected: false,
    },
    ScanTargetDefinition {
        id: JunkCategoryId::CrashDumps,
        windows_path: r"C:\Users\DefaultUser\AppData\Local\CrashDumps",
        sandbox_rel_path: "C/Users/DefaultUser/AppData/Local/CrashDumps",
        safety_level: SafetyLevel::Safe,
        extensions: &[".dmp", ".mdmp", ".hdmp"],
        allow_extensionless_in_native: false,
        default_selected: true,
    },
];

pub fn sandbox_root() -> PathBuf {
    std::env::temp_dir().join("sweeperwin-sandbox")
}

struct SeedFileSpec {
    rel_path: &'static str,
    size_kb: usize,
    age_days: u64,
    seed_byte: u8,
}

const SANDBOX_SEED_FILES: &[SeedFileSpec] = &[
    SeedFileSpec {
        rel_path: "C/Windows/Temp/cab_8841_update.cab",
        size_kb: 1840,
        age_days: 14,
        seed_byte: 0x41,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Temp/MpCmdRun_20261218.log",
        size_kb: 420,
        age_days: 7,
        seed_byte: 0x42,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Temp/wct9F2A.tmp",
        size_kb: 960,
        age_days: 19,
        seed_byte: 0x43,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Temp/msi_installer_trace.etl",
        size_kb: 1280,
        age_days: 5,
        seed_byte: 0x44,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Temp/diag_session_04.tmp",
        size_kb: 640,
        age_days: 22,
        seed_byte: 0x45,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/Temp/VSCodeSetup_cache.tmp",
        size_kb: 2480,
        age_days: 11,
        seed_byte: 0x51,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/Temp/aria-debug-9120.log",
        size_kb: 310,
        age_days: 4,
        seed_byte: 0x52,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/Temp/node_gyp_extract/build_stage.tmp",
        size_kb: 1520,
        age_days: 9,
        seed_byte: 0x53,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/Temp/installer_pkg_77.msi",
        size_kb: 3120,
        age_days: 28,
        seed_byte: 0x54,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/Temp/thumbnail_buffer.bak",
        size_kb: 580,
        age_days: 16,
        seed_byte: 0x55,
    },
    SeedFileSpec {
        rel_path:
            "C/Users/DefaultUser/AppData/Local/Microsoft/Edge/User Data/Default/Cache/f_0019ab.cache",
        size_kb: 2240,
        age_days: 3,
        seed_byte: 0x61,
    },
    SeedFileSpec {
        rel_path:
            "C/Users/DefaultUser/AppData/Local/Microsoft/Edge/User Data/Default/Cache/f_0019ac.cache",
        size_kb: 1960,
        age_days: 6,
        seed_byte: 0x62,
    },
    SeedFileSpec {
        rel_path:
            "C/Users/DefaultUser/AppData/Local/Microsoft/Edge/User Data/Default/Cache/data_3.dat",
        size_kb: 3420,
        age_days: 12,
        seed_byte: 0x63,
    },
    SeedFileSpec {
        rel_path:
            "C/Users/DefaultUser/AppData/Local/Microsoft/Edge/User Data/Default/Cache/shader_blob_02.bin",
        size_kb: 1120,
        age_days: 15,
        seed_byte: 0x64,
    },
    SeedFileSpec {
        rel_path: "C/Windows/SoftwareDistribution/Download/kb5048652_delta.cab",
        size_kb: 4680,
        age_days: 31,
        seed_byte: 0x71,
    },
    SeedFileSpec {
        rel_path: "C/Windows/SoftwareDistribution/Download/cumulative_patch_2026.psf",
        size_kb: 5120,
        age_days: 25,
        seed_byte: 0x72,
    },
    SeedFileSpec {
        rel_path: "C/Windows/SoftwareDistribution/Download/wu_metadata_index.bin",
        size_kb: 890,
        age_days: 18,
        seed_byte: 0x73,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Prefetch/CHROME.EXE-88A1F2C4.pf",
        size_kb: 180,
        age_days: 42,
        seed_byte: 0x81,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Prefetch/POWERSHELL.EXE-41BC902E.pf",
        size_kb: 144,
        age_days: 35,
        seed_byte: 0x82,
    },
    SeedFileSpec {
        rel_path: "C/Windows/Prefetch/Layout_Trace.db",
        size_kb: 640,
        age_days: 21,
        seed_byte: 0x83,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/CrashDumps/explorer.exe.14820.dmp",
        size_kb: 2960,
        age_days: 10,
        seed_byte: 0x91,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/AppData/Local/CrashDumps/dwm.exe.9942.mdmp",
        size_kb: 1740,
        age_days: 17,
        seed_byte: 0x92,
    },
];

const SHRED_SEED_FILES: &[SeedFileSpec] = &[
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/Desktop/ShredQueue/Q4_Payroll_Export_Draft.csv",
        size_kb: 256,
        age_days: 2,
        seed_byte: 0x31,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/Desktop/ShredQueue/Old_Tax_Return_2024_Scan.pdf",
        size_kb: 512,
        age_days: 8,
        seed_byte: 0x32,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/Desktop/ShredQueue/VPN_Recovery_Keys_Backup.txt",
        size_kb: 64,
        age_days: 1,
        seed_byte: 0x33,
    },
    SeedFileSpec {
        rel_path: "C/Users/DefaultUser/Desktop/ShredQueue/Client_Contract_Archive.docx",
        size_kb: 384,
        age_days: 5,
        seed_byte: 0x34,
    },
];

async fn write_chunked_seed_file(
    abs_path: &Path,
    size_kb: usize,
    age_days: u64,
    seed_byte: u8,
) -> Result<()> {
    if let Some(parent) = abs_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let total_bytes = size_kb * 1024;
    let chunk_size = (64 * 1024).min(total_bytes);
    let chunk = vec![seed_byte; chunk_size];

    let mut file = tokio::fs::File::create(abs_path).await?;
    let mut written = 0usize;
    while written < total_bytes {
        let to_write = chunk.len().min(total_bytes - written);
        file.write_all(&chunk[..to_write]).await?;
        written += to_write;
    }
    file.flush().await?;
    drop(file);

    if age_days > 0 {
        let target_time = SystemTime::now()
            .checked_sub(Duration::from_secs(age_days * 86_400))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if let Ok(std_file) = std::fs::File::options().write(true).open(abs_path) {
            let _ = std_file.set_modified(target_time);
        }
    }
    Ok(())
}

/// Converts a sandbox-relative or native Windows path into normalized Windows notation (`C:\...`).
pub fn to_windows_display_path(relative_or_native: &str) -> String {
    let bytes = relative_or_native.as_bytes();
    let is_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');

    if is_drive_abs || relative_or_native.starts_with(r"\\") {
        return relative_or_native.replace('/', r"\");
    }

    let normalized = relative_or_native.replace('\\', "/");
    let trimmed = normalized.trim_start_matches('/');
    if let Some(rest) = trimmed.strip_prefix("C/") {
        format!(r"C:\{}", rest.replace('/', r"\"))
    } else {
        format!(r"C:\{}", trimmed.replace('/', r"\"))
    }
}

fn join_win(base: &str, parts: &[&str]) -> String {
    let mut out = base.trim_end_matches(['\\', '/']).to_string();
    for part in parts {
        out.push('\\');
        out.push_str(part.trim_matches(['\\', '/']));
    }
    out
}

/// Resolves all real native Windows directories for a given target category.
/// Pure and testable with custom environment maps.
pub fn resolve_native_windows_targets(
    target: &ScanTargetDefinition,
    env: &HashMap<String, String>,
    home_dir: &str,
) -> Vec<String> {
    let local_app_data = env
        .get("LOCALAPPDATA")
        .cloned()
        .unwrap_or_else(|| join_win(home_dir, &["AppData", "Local"]));
    let win_dir = env.get("WINDIR").cloned().unwrap_or_else(|| {
        get_system_drive_root()
            .join("Windows")
            .to_string_lossy()
            .into_owned()
    });

    let raw_paths: Vec<String> = match target.id {
        JunkCategoryId::WindowsTemp => vec![join_win(&win_dir, &["Temp"])],
        JunkCategoryId::UserTemp => vec![env
            .get("TEMP")
            .or_else(|| env.get("TMP"))
            .cloned()
            .unwrap_or_else(|| join_win(&local_app_data, &["Temp"]))],
        JunkCategoryId::BrowserCache => {
            let roaming_app_data = env
                .get("APPDATA")
                .cloned()
                .unwrap_or_else(|| join_win(home_dir, &["AppData", "Roaming"]));
            vec![
                join_win(
                    &local_app_data,
                    &[
                        "Microsoft",
                        "Edge",
                        "User Data",
                        "Default",
                        "Cache",
                        "Cache_Data",
                    ],
                ),
                join_win(
                    &local_app_data,
                    &[
                        "Google",
                        "Chrome",
                        "User Data",
                        "Default",
                        "Cache",
                        "Cache_Data",
                    ],
                ),
                join_win(
                    &local_app_data,
                    &[
                        "BraveSoftware",
                        "Brave-Browser",
                        "User Data",
                        "Default",
                        "Cache",
                        "Cache_Data",
                    ],
                ),
                join_win(
                    &local_app_data,
                    &["Opera Software", "Opera Stable", "Cache", "Cache_Data"],
                ),
                join_win(
                    &local_app_data,
                    &[
                        "Opera Software",
                        "Opera Stable",
                        "Default",
                        "Cache",
                        "Cache_Data",
                    ],
                ),
                join_win(
                    &local_app_data,
                    &["Opera Software", "Opera GX Stable", "Cache", "Cache_Data"],
                ),
                join_win(
                    &roaming_app_data,
                    &["Opera Software", "Opera Stable", "Cache", "Cache_Data"],
                ),
                join_win(
                    &roaming_app_data,
                    &["Opera Software", "Opera GX Stable", "Cache", "Cache_Data"],
                ),
            ]
        }
        JunkCategoryId::WindowsUpdate => {
            vec![join_win(&win_dir, &["SoftwareDistribution", "Download"])]
        }
        JunkCategoryId::PrefetchLogs => vec![join_win(&win_dir, &["Prefetch"])],
        JunkCategoryId::CrashDumps => vec![
            join_win(&local_app_data, &["CrashDumps"]),
            join_win(&win_dir, &["Minidump"]),
        ],
    };

    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for p in raw_paths {
        let key = p.to_lowercase();
        if seen.insert(key) {
            unique.push(p);
        }
    }
    unique
}

fn current_env_map() -> (HashMap<String, String>, String) {
    let env: HashMap<String, String> = std::env::vars().collect();
    let home = env
        .get("USERPROFILE")
        .or_else(|| env.get("HOME"))
        .cloned()
        .unwrap_or_else(|| {
            get_system_drive_root()
                .join("Users")
                .join("DefaultUser")
                .to_string_lossy()
                .into_owned()
        });
    (env, home)
}

pub fn get_target_directory_paths(target: &ScanTargetDefinition) -> Vec<PathBuf> {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        let (env, home) = current_env_map();
        let mut dirs: Vec<PathBuf> = resolve_native_windows_targets(target, &env, &home)
            .into_iter()
            .map(PathBuf::from)
            .collect();
        if target.id == JunkCategoryId::BrowserCache {
            if let Some(local) = env.get("LOCALAPPDATA") {
                let ff_profiles = PathBuf::from(local)
                    .join("Mozilla")
                    .join("Firefox")
                    .join("Profiles");
                if !has_reparse_ancestor_or_file(&ff_profiles) {
                    if let Ok(entries) = std::fs::read_dir(ff_profiles) {
                        for entry in entries.flatten() {
                            if entry.file_type().map(|ft| ft.is_symlink()).unwrap_or(true) {
                                continue;
                            }
                            let entries_dir = entry.path().join("cache2").join("entries");
                            if !has_reparse_ancestor_or_file(&entries_dir) && entries_dir.is_dir() {
                                dirs.push(entries_dir);
                            }
                        }
                    }
                }
            }
            dirs.retain(|dir| dir.is_absolute() && !has_reparse_ancestor_or_file(dir));
        }
        dirs
    } else {
        vec![sandbox_root().join(target.sandbox_rel_path)]
    }
}

pub fn get_shred_queue_directory() -> PathBuf {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        get_persistent_data_dir().join("ShredQueue")
    } else {
        sandbox_root().join(SHRED_QUEUE_REL)
    }
}

/// Returns all strictly approved root directories that SweeperWin may delete/shred within.
pub fn get_allowed_operation_roots() -> Vec<PathBuf> {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        let mut roots: Vec<PathBuf> = SCAN_TARGETS
            .iter()
            .flat_map(get_target_directory_paths)
            .collect();
        roots.push(get_shred_queue_directory());
        roots
    } else {
        vec![sandbox_root()]
    }
}

pub async fn ensure_sandbox_initialized() -> Result<()> {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        let queue_dir = get_shred_queue_directory();
        if has_reparse_ancestor_or_file(&queue_dir) || is_path_reparse_or_offline(&queue_dir) {
            return Err(SweeperError::SecurityViolation(
                "Parçalama kuyruğu dizininde sembolik bağlantı veya reparse noktası tespit edildi."
                    .into(),
            ));
        }
        tokio::fs::create_dir_all(&queue_dir).await?;
        return Ok(());
    }

    let marker = sandbox_root().join(".initialized");
    if tokio::fs::metadata(&marker).await.is_ok() {
        return Ok(());
    }
    reset_sandbox_files().await?;
    Ok(())
}

pub async fn reset_sandbox_files() -> Result<(usize, u64)> {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        return Ok((0, 0));
    }
    crate::shredder::clear_hidden_shred_queue_items();
    let root = sandbox_root();
    tokio::fs::create_dir_all(&root).await?;

    let mut files_created = 0usize;
    let mut total_bytes = 0u64;

    for spec in SANDBOX_SEED_FILES.iter().chain(SHRED_SEED_FILES.iter()) {
        let abs = resolve_confined_path(&root, spec.rel_path)?;
        write_chunked_seed_file(&abs, spec.size_kb, spec.age_days, spec.seed_byte).await?;
        files_created += 1;
        total_bytes += (spec.size_kb as u64) * 1024;
    }

    let marker = root.join(".initialized");
    tokio::fs::write(&marker, chrono::Utc::now().to_rfc3339()).await?;
    Ok((files_created, total_bytes))
}

/// Creates a sample sensitive file inside the shred queue with strict path confinement.
/// Strictly blocked in `WindowsNative` mode so production environments never write dummy files.
pub async fn add_sample_shred_file(custom_name: Option<&str>, size_kb: f64) -> Result<String> {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        return Err(SweeperError::SecurityViolation(
            "Örnek parçalama dosyası oluşturma yalnızca sandbox modunda kullanılabilir.".into(),
        ));
    }

    let millis = chrono::Utc::now().timestamp_millis().to_string();
    let suffix = if millis.len() > 4 {
        &millis[millis.len() - 4..]
    } else {
        &millis
    };
    let fallback_name = format!("Confidential_Dump_{suffix}.dat");
    let safe_name = sanitize_single_file_name(custom_name.unwrap_or(""), &fallback_name);
    let clamped_kb = if size_kb.is_finite() {
        (size_kb.floor() as isize).clamp(16, 2048) as usize
    } else {
        192
    };

    let queue_dir = get_shred_queue_directory();
    tokio::fs::create_dir_all(&queue_dir).await?;
    let abs = resolve_confined_path(&queue_dir, &safe_name)?;

    write_chunked_seed_file(&abs, clamped_kb, 0, 0x2a).await?;

    let root = sandbox_root();
    let rel = abs.strip_prefix(&root).unwrap_or(&abs);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    crate::shredder::unhide_shred_queue_item(&rel_str);
    Ok(rel_str)
}
