//! Dedicated local settings store (`%APPDATA%\SweeperWin\settings.json`).
//!
//! Stores user-configurable scanning, uninstall safety, exclusions, window bounds,
//! and theme/appearance personalization strictly locally with atomic writes.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::leftovers::{LeftoverDeleteMode, LeftoverScanLevel};
use crate::windows_system::get_persistent_data_dir;

const MAX_EXCLUSIONS: usize = 200;

fn default_true() -> bool {
    true
}

fn default_startup_tab() -> String {
    "dashboard".to_string()
}

fn default_theme_mode() -> String {
    "dark".to_string()
}

fn default_accent_color() -> String {
    "#38BDF8".to_string()
}

fn default_surface_style() -> String {
    "translucent".to_string()
}

fn default_density() -> String {
    "comfortable".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub maximized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_true")]
    pub auto_scan_leftovers: bool,
    #[serde(default)]
    pub default_scan_level: LeftoverScanLevel,
    #[serde(default = "default_true")]
    pub auto_select_safe_leftovers: bool,
    #[serde(default)]
    pub default_delete_mode: LeftoverDeleteMode,
    #[serde(default = "default_true")]
    pub check_running_processes: bool,
    #[serde(default)]
    pub pre_uninstall_restore_point: bool,
    #[serde(default)]
    pub excluded_paths: Vec<String>,
    #[serde(default)]
    pub excluded_programs: Vec<String>,
    #[serde(default = "default_startup_tab")]
    pub startup_tab: String,
    #[serde(default = "default_true")]
    pub remember_window_bounds: bool,
    #[serde(default)]
    pub window_bounds: Option<WindowBounds>,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default = "default_accent_color")]
    pub accent_color: String,
    #[serde(default = "default_surface_style")]
    pub surface_style: String,
    #[serde(default = "default_density")]
    pub density: String,
    #[serde(default)]
    pub reduce_motion: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_scan_leftovers: true,
            default_scan_level: LeftoverScanLevel::Moderate,
            auto_select_safe_leftovers: true,
            default_delete_mode: LeftoverDeleteMode::RecycleBin,
            check_running_processes: true,
            pre_uninstall_restore_point: false,
            excluded_paths: Vec::new(),
            excluded_programs: Vec::new(),
            startup_tab: default_startup_tab(),
            remember_window_bounds: true,
            window_bounds: None,
            theme_mode: default_theme_mode(),
            accent_color: default_accent_color(),
            surface_style: default_surface_style(),
            density: default_density(),
            reduce_motion: false,
        }
    }
}

pub fn settings_file_path() -> PathBuf {
    get_persistent_data_dir().join("settings.json")
}

pub fn display_settings_path() -> &'static str {
    if cfg!(windows) {
        r"%APPDATA%\SweeperWin\settings.json"
    } else if cfg!(target_os = "macos") {
        "~/Library/Application Support/SweeperWin/settings.json"
    } else {
        "~/.config/SweeperWin/settings.json"
    }
}

fn sanitize_hex_color(raw: &str) -> String {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("#{}", hex.to_uppercase())
    } else {
        default_accent_color()
    }
}

fn sanitize_string_list(items: Vec<String>, normalize_paths: bool) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in items {
        let mut s = raw.trim().to_string();
        if s.is_empty() || s.contains('\0') || s.contains('\r') || s.contains('\n') {
            continue;
        }
        if normalize_paths {
            s = s.replace('/', "\\").trim_end_matches('\\').to_string();
            if s.len() <= 2 {
                continue;
            }
        }
        let key = s.to_lowercase();
        if seen.insert(key) {
            out.push(s);
        }
        if out.len() >= MAX_EXCLUSIONS {
            break;
        }
    }
    out
}

pub fn sanitize_settings(mut s: AppSettings) -> AppSettings {
    s.startup_tab = match s.startup_tab.trim().to_lowercase().as_str() {
        "programs" => "programs".into(),
        "tools" => "tools".into(),
        _ => "dashboard".into(),
    };
    s.theme_mode = match s.theme_mode.trim().to_lowercase().as_str() {
        "light" | "beyaz" => "light".into(),
        "amoled" => "amoled".into(),
        "system" => "system".into(),
        _ => "dark".into(),
    };
    s.accent_color = sanitize_hex_color(&s.accent_color);
    s.surface_style = match s.surface_style.trim().to_lowercase().as_str() {
        "flat" => "flat".into(),
        _ => "translucent".into(),
    };
    s.density = match s.density.trim().to_lowercase().as_str() {
        "compact" => "compact".into(),
        _ => "comfortable".into(),
    };
    s.excluded_paths = sanitize_string_list(s.excluded_paths, true);
    s.excluded_programs = sanitize_string_list(s.excluded_programs, false);
    if let Some(ref mut b) = s.window_bounds {
        b.width = b.width.clamp(960, 7680);
        b.height = b.height.clamp(640, 4320);
        if b.x < -32768 || b.x > 32768 || b.y < -32768 || b.y > 32768 {
            s.window_bounds = None;
        }
    }
    s
}

/// Safely backs up a corrupted JSON file to `<file>.corrupt.<unix_ts>.<pid>.<csprng>.bak`
/// using reparse/hardlink checks and exclusive temp-file creation (`SEC-03`).
pub fn backup_corrupt_file_sync(path: &std::path::Path) {
    use std::io::{Read, Write};

    if crate::windows_system::has_reparse_ancestor_or_file(path) {
        crate::windows_system::log_local_error(
            "security",
            &format!(
                "Bozuk dosya yedekleme reddedildi (reparse/sembolik bağlantı): {}",
                path.display()
            ),
        );
        return;
    }

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    if crate::windows_system::file_link_count(path).is_some_and(|n| n > 1) {
        crate::windows_system::log_local_error(
            "security",
            &format!(
                "Bozuk dosya yedekleme reddedildi (çoklu hardlink): {}",
                path.display()
            ),
        );
        return;
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let Ok(src_file) = open_opts.open(path) else {
        return;
    };
    let mut buf = Vec::new();
    if src_file
        .take(16 * 1024 * 1024)
        .read_to_end(&mut buf)
        .is_err()
    {
        return;
    }

    let ts = chrono::Utc::now().timestamp();
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data.json");
    let target_stem = path.with_file_name(format!("{fname}.corrupt.{ts}"));
    let Ok((bak_path, mut bak_file)) =
        crate::windows_system::create_exclusive_temp_file(&target_stem, "bak")
    else {
        return;
    };

    if bak_file.write_all(&buf).is_err()
        || bak_file.flush().is_err()
        || bak_file.sync_all().is_err()
    {
        drop(bak_file);
        let _ = std::fs::remove_file(&bak_path);
        return;
    }

    crate::windows_system::log_local_error(
        "store",
        &format!("Bozuk dosya yedeklendi: {}", bak_path.display()),
    );
}

fn settings_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn save_settings_locked(settings: AppSettings) -> Result<AppSettings> {
    use std::io::Write;
    let clean = sanitize_settings(settings);
    let path = settings_file_path();
    if let Some(parent) = path.parent() {
        if crate::windows_system::has_reparse_ancestor_or_file(parent) {
            return Err(crate::error::SweeperError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Ayarlar dizininde sembolik bağlantı veya reparse noktası tespit edildi.",
            )));
        }
        std::fs::create_dir_all(parent)?;
    }
    if crate::windows_system::has_reparse_ancestor_or_file(&path) {
        return Err(crate::error::SweeperError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Ayarlar dosyası hedefinde sembolik bağlantı veya reparse noktası tespit edildi.",
        )));
    }
    let (tmp, mut f) = crate::windows_system::create_exclusive_temp_file(&path, "tmp.json")?;
    let json = serde_json::to_vec_pretty(&clean)?;
    {
        if let Err(err) = f
            .write_all(&json)
            .and_then(|()| f.flush())
            .and_then(|()| f.sync_all())
        {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(err.into());
        }
    }
    #[cfg(windows)]
    let renamed = {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(lp_existing: *const u16, lp_new: *const u16, dw_flags: u32) -> i32;
        }
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        let src_w: Vec<u16> = tmp
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            ) != 0
        }
    };
    #[cfg(not(windows))]
    let renamed = std::fs::rename(&tmp, &path).is_ok();
    if !renamed {
        let _ = std::fs::remove_file(&tmp);
        return Err(crate::error::SweeperError::Io(std::io::Error::other(
            "Ayarlar dosyası atomik olarak kaydedilemedi.",
        )));
    }
    Ok(clean)
}

fn load_settings_locked() -> AppSettings {
    let path = settings_file_path();
    let Ok(bytes) = std::fs::read(&path) else {
        return AppSettings::default();
    };
    let parsed_opt = String::from_utf8(bytes)
        .ok()
        .and_then(|raw| serde_json::from_str::<AppSettings>(&raw).ok());
    match parsed_opt {
        Some(parsed) => sanitize_settings(parsed),
        None => {
            backup_corrupt_file_sync(&path);
            let defaults = AppSettings::default();
            let _ = save_settings_locked(defaults.clone());
            defaults
        }
    }
}

pub fn load_settings_sync() -> AppSettings {
    let _guard = settings_lock().lock().unwrap_or_else(|e| e.into_inner());
    load_settings_locked()
}

pub async fn load_settings() -> AppSettings {
    tokio::task::spawn_blocking(load_settings_sync)
        .await
        .unwrap_or_default()
}

pub async fn save_settings(settings: AppSettings) -> Result<AppSettings> {
    tokio::task::spawn_blocking(move || {
        let _guard = settings_lock().lock().unwrap_or_else(|e| e.into_inner());
        save_settings_locked(settings)
    })
    .await
    .map_err(|e| crate::error::SweeperError::Io(std::io::Error::other(e.to_string())))?
}

/// Atomically loads, mutates, sanitizes, and saves `settings.json` under `SETTINGS_LOCK`.
pub fn update_settings_sync<F: FnOnce(&mut AppSettings)>(f: F) -> Result<AppSettings> {
    let _guard = settings_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut cur = load_settings_locked();
    f(&mut cur);
    save_settings_locked(cur)
}

/// Async wrapper around [`update_settings_sync`] eliminating read-modify-write races.
pub async fn update_settings<F: FnOnce(&mut AppSettings) + Send + 'static>(
    f: F,
) -> Result<AppSettings> {
    tokio::task::spawn_blocking(move || update_settings_sync(f))
        .await
        .map_err(|e| crate::error::SweeperError::Io(std::io::Error::other(e.to_string())))?
}

pub async fn reset_settings() -> Result<AppSettings> {
    save_settings(AppSettings::default()).await
}

/// Returns `true` if `candidate` equals or sits inside any user-excluded directory path.
pub fn is_path_excluded(candidate: &str, settings: &AppSettings) -> bool {
    if settings.excluded_paths.is_empty() {
        return false;
    }
    let norm = candidate
        .trim()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if norm.is_empty() {
        return false;
    }
    for ex in &settings.excluded_paths {
        let ex_norm = ex
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if ex_norm.len() <= 2 {
            continue;
        }
        if norm == ex_norm || norm.starts_with(&format!(r"{ex_norm}\")) {
            return true;
        }
    }
    false
}

/// Returns `true` if a program name or its install location matches user exclusions.
pub fn is_program_excluded(
    program_name: &str,
    install_location: &str,
    settings: &AppSettings,
) -> bool {
    if !install_location.trim().is_empty() && is_path_excluded(install_location, settings) {
        return true;
    }
    if settings.excluded_programs.is_empty() {
        return false;
    }
    let name_low = program_name.trim().to_lowercase();
    if name_low.is_empty() {
        return false;
    }
    settings.excluded_programs.iter().any(|ex| {
        let ex_low = ex.trim().to_lowercase();
        !ex_low.is_empty() && (name_low == ex_low || name_low.contains(&ex_low))
    })
}
