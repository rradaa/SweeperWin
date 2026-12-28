//! Low-memory streaming deep filesystem scanner and cleaner.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime};

use chrono::{DateTime, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::{Result, SweeperError};
use crate::sandbox::{
    get_allowed_operation_roots, get_target_directory_paths, sandbox_root,
    to_windows_display_path, SCAN_TARGETS,
};
use crate::security::{
    assert_safe_junk_target_file, assert_safe_regular_file, find_confining_root, is_path_confined,
    is_protected_browser_data_path, normalize_lexical, resolve_confined_path,
};
use crate::types::{
    CategoryScanSummary, CleanupCategoryResult, DeepScanResult, EnvironmentMode, JunkCategoryId,
    ScanMetrics, ScanMode, ScanTargetDefinition, ScannedFileRecord,
};
use crate::windows_system::{
    current_process_rss_mb, get_environment_mode, move_to_recycle_bin_sync,
};

pub const MAX_RETURNED_FILES: usize = 250;
const YIELD_EVERY_ENTRIES: usize = 32;
const SKIPPED_SYSTEM_FILENAMES: &[&str] = &[
    "desktop.ini",
    "thumbs.db",
    "lock",
    "lockfile",
    ".ds_store",
    "index",
];
const PROTECTED_WALK_DIRS: &[&str] = &[
    "indexeddb",
    "local storage",
    "session storage",
    "extensions",
    "sync data",
    "sessions",
    "service worker",
    "autofill",
    "credentials",
    "network",
    "index-dir",
];

/// Probes whether a file is currently locked by another process or unremovable on Windows
/// without modifying its contents. Returns `false` in sandbox mode or on non-Windows platforms.
pub fn is_file_locked_or_unremovable(path: &Path) -> bool {
    #[cfg(windows)]
    {
        if get_environment_mode() != EnvironmentMode::WindowsNative {
            return false;
        }
        use std::os::windows::fs::OpenOptionsExt;
        const DELETE_ACCESS: u32 = 0x0001_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let open_path = if path.as_os_str().len() >= 240 && path.is_absolute() {
            crate::windows_system::to_windows_verbatim_path(path)
        } else {
            path.to_path_buf()
        };
        std::fs::OpenOptions::new()
            .access_mode(DELETE_ACCESS)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&open_path)
            .is_err()
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn approval_key(abs_path: &Path) -> String {
    let norm = normalize_lexical(abs_path);
    let raw = norm.to_string_lossy().into_owned();
    if cfg!(windows) {
        raw.to_lowercase()
    } else {
        raw
    }
}

/// Thread-safe allowlist of canonical file paths explicitly chosen by the user
/// via Windows' native File Explorer OpenFileDialog during this desktop session.
#[derive(Debug, Default)]
pub struct UserApprovedFiles {
    entries: RwLock<HashMap<String, PathBuf>>,
}

impl UserApprovedFiles {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, abs_path: &Path) {
        let s = abs_path.to_string_lossy();
        if !abs_path.is_absolute() || s.contains('\0') {
            return;
        }
        let resolved = normalize_lexical(abs_path);
        let key = approval_key(&resolved);
        if let Ok(mut guard) = self.entries.write() {
            guard.insert(key, resolved);
        }
    }

    pub fn unregister(&self, abs_path: &Path) {
        let key = approval_key(abs_path);
        if let Ok(mut guard) = self.entries.write() {
            guard.remove(&key);
        }
    }

    pub fn is_approved(&self, abs_path: &Path) -> bool {
        let key = approval_key(abs_path);
        self.entries
            .read()
            .map(|guard| guard.contains_key(&key))
            .unwrap_or(false)
    }

    pub fn list(&self) -> Vec<PathBuf> {
        self.entries
            .read()
            .map(|guard| guard.values().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct StreamScanOptions<'a> {
    pub min_file_age_days: u32,
    pub low_priority_yield: bool,
    pub extensions: Option<&'a [&'a str]>,
    pub max_collected_files: usize,
}

#[derive(Debug, Default)]
pub struct DirectoryScanStats {
    pub files: Vec<ScannedFileRecord>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub directories_traversed: usize,
    pub skipped_count: usize,
    pub truncated: bool,
}

pub fn short_sha256_id(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..6])
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

struct SyncScanParams<'a> {
    root_dir: &'a Path,
    base_root_for_relative: Option<&'a Path>,
    category_id: JunkCategoryId,
    min_file_age_days: u32,
    low_priority_yield: bool,
    extensions: Option<&'a [String]>,
    max_collected_files: usize,
}

// Only direct, recognizable HTTP cache entries. Leave indexes, unknown
// formats and all subdirectories alone, even under a trusted cache root.
pub(crate) fn browser_cache_entry(root: &Path, path: &Path) -> bool {
    if path.parent() != Some(root) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let hex = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    if root.ends_with(Path::new("cache2").join("entries")) {
        return hex(name, 40);
    }
    if !root.ends_with(Path::new("Cache").join("Cache_Data")) {
        return false;
    }
    match name.split_once('_') {
        Some(("f", id)) => hex(id, 6),
        Some(("data", "0" | "1" | "2" | "3")) => true,
        Some((id, "0" | "1" | "s")) => hex(id, 16),
        _ => false,
    }
}

fn scan_directory_stream_sync(params: SyncScanParams<'_>, cancel: &AtomicBool) -> DirectoryScanStats {
    let SyncScanParams {
        root_dir,
        base_root_for_relative,
        category_id,
        min_file_age_days,
        low_priority_yield,
        extensions,
        max_collected_files,
    } = params;
    let mut stats = DirectoryScanStats::default();
    let ext_list: Option<&[String]> = extensions.filter(|exts| !exts.is_empty());

    let browser_cache = category_id == JunkCategoryId::BrowserCache
        && base_root_for_relative.is_none();
    if browser_cache && crate::windows_system::has_reparse_ancestor_or_file(root_dir) {
        stats.skipped_count += 1;
        return stats;
    }
    let now = SystemTime::now();
    let mut dir_stack = vec![root_dir.to_path_buf()];
    let mut processed_since_yield = 0usize;

    while let Some(current_dir) = dir_stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        #[cfg(windows)]
        let fs_dir = if current_dir.as_os_str().len() >= 240 && current_dir.is_absolute() {
            crate::windows_system::to_windows_verbatim_path(&current_dir)
        } else {
            current_dir.clone()
        };
        #[cfg(not(windows))]
        let fs_dir = current_dir.clone();

        let reader = match std::fs::read_dir(&fs_dir) {
            Ok(rd) => rd,
            Err(_) => {
                stats.skipped_count += 1;
                continue;
            }
        };
        stats.directories_traversed += 1;

        for entry_res in reader {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    stats.skipped_count += 1;
                    break;
                }
            };
            processed_since_yield += 1;
            if low_priority_yield && processed_since_yield >= YIELD_EVERY_ENTRIES {
                processed_since_yield = 0;
                std::thread::yield_now();
            }

            let Ok(file_type) = entry.file_type() else {
                stats.skipped_count += 1;
                continue;
            };

            if file_type.is_symlink() {
                stats.skipped_count += 1;
                continue;
            }

            let full_path = crate::security::strip_windows_verbatim_prefix(&entry.path());
            let full_str = full_path.to_string_lossy();
            if (browser_cache && (!file_type.is_file() || !browser_cache_entry(root_dir, &full_path)))
                || is_protected_browser_data_path(&full_str)
            {
                stats.skipped_count += 1;
                continue;
            }

            let file_name_os = entry.file_name();
            let file_name_cow = file_name_os.to_string_lossy();
            if file_type.is_dir() {
                if PROTECTED_WALK_DIRS
                    .iter()
                    .any(|d| file_name_cow.eq_ignore_ascii_case(d))
                {
                    stats.skipped_count += 1;
                    continue;
                }
                dir_stack.push(full_path);
                continue;
            }

            if !file_type.is_file() {
                continue;
            }

            if SKIPPED_SYSTEM_FILENAMES
                .iter()
                .any(|s| file_name_cow.eq_ignore_ascii_case(s))
            {
                continue;
            }

            if let Some(allowed_exts) = ext_list {
                let ext = full_path.extension().and_then(|e| e.to_str());
                let matched = match ext {
                    Some(e) => allowed_exts.iter().any(|allowed| {
                        allowed
                            .strip_prefix('.')
                            .unwrap_or(allowed)
                            .eq_ignore_ascii_case(e)
                    }),
                    None => false,
                };
                if !matched {
                    continue;
                }
            }

            let file_name = file_name_cow.into_owned();

            #[cfg(windows)]
            let fs_entry = if full_path.as_os_str().len() >= 240 && full_path.is_absolute() {
                crate::windows_system::to_windows_verbatim_path(&full_path)
            } else {
                full_path.clone()
            };
            #[cfg(not(windows))]
            let fs_entry = full_path.clone();

            let Ok(meta) = std::fs::symlink_metadata(&fs_entry) else {
                stats.skipped_count += 1;
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if crate::windows_system::is_windows_reparse_or_offline(meta.file_attributes()) {
                    stats.skipped_count += 1;
                    continue;
                }
            }

            if is_file_locked_or_unremovable(&fs_entry) {
                stats.skipped_count += 1;
                continue;
            }

            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            let age_secs = now
                .duration_since(modified)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let age_days = age_secs / 86_400;
            if age_days < min_file_age_days as u64 {
                continue;
            }

            let size = meta.len();
            stats.file_count += 1;
            stats.total_bytes = stats.total_bytes.saturating_add(size);

            if stats.files.len() < max_collected_files {
                let rel = match base_root_for_relative {
                    Some(base) => full_path
                        .strip_prefix(base)
                        .unwrap_or(&full_path)
                        .to_string_lossy()
                        .replace('\\', "/"),
                    None => full_path.to_string_lossy().into_owned(),
                };
                let modified_iso = DateTime::<Utc>::from(modified)
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                stats.files.push(ScannedFileRecord {
                    id: short_sha256_id(&rel),
                    category_id,
                    file_name,
                    display_path: to_windows_display_path(&rel),
                    relative_path: rel,
                    size_bytes: size,
                    modified_at: modified_iso,
                    age_days,
                });
            } else {
                stats.truncated = true;
            }
        }
    }

    stats
}

/// Streams a directory tree iteratively inside `spawn_blocking` with cooperative cancellation.
pub async fn scan_directory_stream_cancellable(
    root_dir: &Path,
    base_root_for_relative: Option<&Path>,
    category_id: JunkCategoryId,
    options: StreamScanOptions<'_>,
    cancel: Arc<AtomicBool>,
) -> DirectoryScanStats {
    let root_owned = root_dir.to_path_buf();
    let base_owned = base_root_for_relative.map(Path::to_path_buf);
    let min_age = options.min_file_age_days;
    let low_yield = options.low_priority_yield;
    let max_collected = options.max_collected_files;
    let ext_owned: Option<Vec<String>> = options
        .extensions
        .filter(|exts| !exts.is_empty())
        .map(|exts| exts.iter().map(|s| (*s).to_string()).collect());

    tokio::task::spawn_blocking(move || {
        scan_directory_stream_sync(
            SyncScanParams {
                root_dir: &root_owned,
                base_root_for_relative: base_owned.as_deref(),
                category_id,
                min_file_age_days: min_age,
                low_priority_yield: low_yield,
                extensions: ext_owned.as_deref(),
                max_collected_files: max_collected,
            },
            &cancel,
        )
    })
    .await
    .unwrap_or_default()
}

/// Streams a directory tree iteratively (non-recursive stack) to keep RAM usage flat.
pub async fn scan_directory_stream(
    root_dir: &Path,
    base_root_for_relative: Option<&Path>,
    category_id: JunkCategoryId,
    options: StreamScanOptions<'_>,
) -> DirectoryScanStats {
    scan_directory_stream_cancellable(
        root_dir,
        base_root_for_relative,
        category_id,
        options,
        Arc::new(AtomicBool::new(false)),
    )
    .await
}

#[derive(Debug, Clone)]
pub struct DeepScanParams {
    pub mode: ScanMode,
    pub category_ids: Option<Vec<JunkCategoryId>>,
    pub min_file_age_days: u32,
    pub concurrency_limit: usize,
    pub low_priority_yield: bool,
    pub unbounded_collection: bool,
}

/// Runs a full deep system scan across requested categories with bounded concurrency
/// and cooperative `AtomicBool` cancellation.
pub async fn run_deep_scan_cancellable(
    params: DeepScanParams,
    cancel: Arc<AtomicBool>,
) -> DeepScanResult {
    let started_at = Utc::now();
    let start_instant = Instant::now();
    let env_mode = get_environment_mode();
    let base_root = if env_mode == EnvironmentMode::WindowsNative {
        None
    } else {
        Some(sandbox_root())
    };

    let concurrency_limit = params.concurrency_limit.clamp(1, 8);
    let targets: Vec<&'static ScanTargetDefinition> = match params.category_ids {
        Some(ref ids) if !ids.is_empty() => SCAN_TARGETS
            .iter()
            .filter(|t| ids.contains(&t.id))
            .collect(),
        _ => SCAN_TARGETS.iter().collect(),
    };

    let max_per_target = if params.unbounded_collection {
        usize::MAX
    } else {
        (MAX_RETURNED_FILES / targets.len().max(1)) + 20
    };
    let max_total = if params.unbounded_collection {
        usize::MAX
    } else {
        MAX_RETURNED_FILES
    };

    let sem = Arc::new(Semaphore::new(concurrency_limit));
    let mut join_set = JoinSet::new();

    for (idx, target) in targets.iter().enumerate() {
        let sem = Arc::clone(&sem);
        let cancel_clone = Arc::clone(&cancel);
        let target = *target;
        let base_root = base_root.clone();
        let min_file_age_days = params.min_file_age_days;
        let low_priority_yield = params.low_priority_yield || params.mode == ScanMode::Background;

        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let dir_paths = get_target_directory_paths(target);
            let effective_exts =
                if env_mode == EnvironmentMode::WindowsNative && target.allow_extensionless_in_native
                {
                    None
                } else {
                    Some(target.extensions)
                };

            let mut cat_file_count = 0usize;
            let mut cat_total_bytes = 0u64;
            let mut cat_dirs_traversed = 0usize;
            let mut cat_skipped = 0usize;
            let mut cat_truncated = false;
            let mut remaining = max_per_target;
            let mut cat_files = Vec::new();
            let mut existing_dirs = Vec::new();

            for dir_path in &dir_paths {
                if cancel_clone.load(Ordering::Relaxed) {
                    break;
                }
                let stats = scan_directory_stream_cancellable(
                    dir_path,
                    base_root.as_deref(),
                    target.id,
                    StreamScanOptions {
                        min_file_age_days,
                        low_priority_yield,
                        extensions: effective_exts,
                        max_collected_files: remaining,
                    },
                    Arc::clone(&cancel_clone),
                )
                .await;

                if stats.directories_traversed > 0 {
                    existing_dirs.push(dir_path.to_string_lossy().into_owned());
                }
                cat_file_count += stats.file_count;
                cat_total_bytes = cat_total_bytes.saturating_add(stats.total_bytes);
                cat_dirs_traversed += stats.directories_traversed;
                cat_skipped += stats.skipped_count;
                if stats.truncated {
                    cat_truncated = true;
                }
                if remaining != usize::MAX {
                    remaining = remaining.saturating_sub(stats.files.len());
                }
                cat_files.extend(stats.files);
            }

            let display_location = if env_mode == EnvironmentMode::WindowsNative {
                if existing_dirs.len() > 1 {
                    format!("{} (+{})", existing_dirs[0], existing_dirs.len() - 1)
                } else if let Some(first) = existing_dirs.first() {
                    first.clone()
                } else if let Some(first) = dir_paths.first() {
                    first.to_string_lossy().into_owned()
                } else {
                    target.windows_path.to_string()
                }
            } else {
                target.windows_path.to_string()
            };

            let summary = CategoryScanSummary {
                id: target.id,
                windows_path: display_location,
                safety_level: target.safety_level,
                file_count: cat_file_count,
                total_bytes: cat_total_bytes,
                directories_traversed: cat_dirs_traversed,
                skipped_count: cat_skipped,
                default_selected: target.default_selected,
            };

            (idx, summary, cat_files, cat_truncated)
        });
    }

    let mut ordered: Vec<(usize, CategoryScanSummary)> = Vec::with_capacity(targets.len());
    let mut all_files = Vec::new();
    let mut total_directories = 0usize;
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut truncated = false;

    while let Some(join_res) = join_set.join_next().await {
        let Ok((idx, summary, cat_files, cat_trunc)) = join_res else {
            continue;
        };
        total_directories += summary.directories_traversed;
        total_files += summary.file_count;
        total_bytes = total_bytes.saturating_add(summary.total_bytes);
        if cat_trunc {
            truncated = true;
        }
        all_files.extend(cat_files);
        ordered.push((idx, summary));
    }

    ordered.sort_by_key(|(idx, _)| *idx);
    let categories: Vec<CategoryScanSummary> = ordered.into_iter().map(|(_, s)| s).collect();

    all_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    if all_files.len() > max_total {
        all_files.truncate(max_total);
        truncated = true;
    }

    let duration_ms = (start_instant.elapsed().as_millis() as u64).max(1);
    let peak_rss_mb = current_process_rss_mb();

    DeepScanResult {
        scan_id: random_id("scan"),
        mode: params.mode,
        started_at: started_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        completed_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        environment_mode: env_mode,
        total_bytes,
        total_files,
        categories,
        files: all_files,
        truncated,
        metrics: ScanMetrics {
            duration_ms,
            peak_rss_mb,
            heap_delta_kb: 0,
            directories_traversed: total_directories,
            files_evaluated: total_files,
            concurrency_limit,
        },
    }
}

/// Runs a full deep system scan across requested categories with bounded concurrency.
pub async fn run_deep_scan(params: DeepScanParams) -> DeepScanResult {
    run_deep_scan_cancellable(params, Arc::new(AtomicBool::new(false))).await
}

/// Resolves and validates a target path using precomputed `allowed_roots` (avoids per-file env cloning).
pub fn resolve_approved_target_path_with_roots(
    relative_or_native: &str,
    approved_files: &UserApprovedFiles,
    precomputed_roots: Option<&[PathBuf]>,
) -> Result<(PathBuf, PathBuf)> {
    let env_mode = get_environment_mode();
    if env_mode == EnvironmentMode::WindowsNative {
        let owned_roots;
        let allowed_roots: &[PathBuf] = match precomputed_roots {
            Some(roots) => roots,
            None => {
                owned_roots = get_allowed_operation_roots();
                &owned_roots
            }
        };
        let resolved = normalize_lexical(Path::new(relative_or_native));
        if let Some(root) = find_confining_root(allowed_roots, &resolved) {
            return Ok((root.to_path_buf(), resolved));
        }
        if approved_files.is_approved(&resolved) {
            let parent = resolved
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| {
                    SweeperError::SecurityViolation("Target path has no parent directory.".into())
                })?;
            return Ok((parent, resolved));
        }
        return Err(SweeperError::SecurityViolation(
            "Access denied: target path is outside approved Windows cleanup roots.".into(),
        ));
    }

    let root = sandbox_root();
    let abs = resolve_confined_path(&root, relative_or_native)?;
    Ok((root, abs))
}

/// Resolves and validates a target path against approved roots or user-picked session files.
pub fn resolve_approved_target_path(
    relative_or_native: &str,
    approved_files: &UserApprovedFiles,
) -> Result<(PathBuf, PathBuf)> {
    resolve_approved_target_path_with_roots(relative_or_native, approved_files, None)
}

#[derive(Debug, Clone)]
pub struct CleanupParams {
    pub category_ids: Option<Vec<JunkCategoryId>>,
    pub relative_paths: Option<Vec<String>>,
    pub min_file_age_days: u32,
}

#[derive(Debug, Clone)]
pub struct CleanupOutcome {
    pub categories: Vec<CleanupCategoryResult>,
    pub total_files_removed: usize,
    pub total_bytes_freed: u64,
    pub errors_count: usize,
    pub duration_ms: u64,
    pub peak_rss_mb: f64,
}

const RECYCLE_BATCH_SIZE: usize = 200;

fn recycle_single_with_ro_retry_sync(path: &Path) -> bool {
    match move_to_recycle_bin_sync(path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(windows)]
            {
                let clean = crate::security::strip_windows_verbatim_prefix(path);
                let fs_path = if clean.as_os_str().len() >= 240 && clean.is_absolute() {
                    crate::windows_system::to_windows_verbatim_path(&clean)
                } else {
                    clean
                };
                if let Ok(meta) = std::fs::symlink_metadata(&fs_path) {
                    if !meta.file_type().is_symlink() {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            #[allow(clippy::permissions_set_readonly_false)]
                            perms.set_readonly(false);
                            let _ = std::fs::set_permissions(&fs_path, perms);
                        }
                    }
                }
            }
            move_to_recycle_bin_sync(path).is_ok()
        }
        Err(_) => false,
    }
}

#[cfg(windows)]
fn is_recycle_bin_supported_for_batch_path(
    clean_path: &Path,
    vol_cache: &mut HashMap<String, bool>,
) -> bool {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetVolumePathNameW(
            lpsz_file_name: *const u16,
            lpsz_volume_path_name: *mut u16,
            cch_buffer_length: u32,
        ) -> i32;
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

    if crate::windows_system::is_unc_or_network_path(clean_path) {
        return false;
    }
    let effective = crate::windows_system::resolve_subst_path(clean_path)
        .unwrap_or_else(|_| clean_path.to_path_buf());
    if crate::windows_system::is_unc_or_network_path(&effective) {
        return false;
    }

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
            v
        } else {
            return true;
        }
    } else {
        let s = effective.to_string_lossy();
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            format!("{}:\\", bytes[0] as char)
        } else {
            return true;
        }
    };

    let cache_key = vol_root.to_ascii_lowercase();
    if let Some(&supported) = vol_cache.get(&cache_key) {
        return supported;
    }

    let supported = (|| -> bool {
        let mut root_w: Vec<u16> = std::ffi::OsStr::new(&vol_root).encode_wide().collect();
        root_w.push(0);
        let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if matches!(drive_type, DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_REMOTE) {
            return false;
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
                return false;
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
                                return false;
                            }
                        }
                    }
                }
            }
        }
        true
    })();

    vol_cache.insert(cache_key, supported);
    supported
}

/// Recycles a batch of validated paths in one `SHFileOperationW` double-null `pFrom` call
/// (after verifying volume Recycle Bin safety), falling back to per-item `move_to_recycle_bin_sync`
/// on batch failure or long paths.
fn recycle_batch(paths: &[PathBuf]) -> Vec<bool> {
    if paths.is_empty() {
        return Vec::new();
    }

    #[cfg(windows)]
    {
        if get_environment_mode() == EnvironmentMode::WindowsSandbox {
            return paths
                .iter()
                .map(|p| recycle_single_with_ro_retry_sync(p))
                .collect();
        }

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

        let mut outcomes = vec![false; paths.len()];
        let mut vol_cache: HashMap<String, bool> = HashMap::new();
        let mut batch_indices: Vec<usize> = Vec::with_capacity(paths.len());
        let mut p_from: Vec<u16> = Vec::new();
        let mut long_indices: Vec<usize> = Vec::new();

        for (idx, path) in paths.iter().enumerate() {
            let clean = crate::security::strip_windows_verbatim_prefix(path);
            if !is_recycle_bin_supported_for_batch_path(&clean, &mut vol_cache) {
                outcomes[idx] = false;
                continue;
            }
            let fs_path = if clean.as_os_str().len() >= 240 && clean.is_absolute() {
                crate::windows_system::to_windows_verbatim_path(&clean)
            } else {
                clean.clone()
            };
            match std::fs::symlink_metadata(&fs_path) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    outcomes[idx] = true;
                    continue;
                }
                Err(_) => {
                    outcomes[idx] = false;
                    continue;
                }
            }

            let wide: Vec<u16> = clean.as_os_str().encode_wide().collect();
            if wide.is_empty() || wide.contains(&0) || wide.len() >= 248 {
                long_indices.push(idx);
                continue;
            }
            p_from.extend_from_slice(&wide);
            p_from.push(0);
            batch_indices.push(idx);
        }

        if !batch_indices.is_empty() {
            p_from.push(0);
            let _com = crate::windows_system::ComStaGuard::enter();
            let mut op = SHFILEOPSTRUCTW {
                hwnd: std::ptr::null_mut(),
                w_func: FO_DELETE,
                p_from: p_from.as_ptr(),
                p_to: std::ptr::null(),
                f_flags: FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI,
                f_any_operations_aborted: 0,
                h_name_mappings: std::ptr::null_mut(),
                lpsz_progress_title: std::ptr::null(),
            };
            let code = unsafe { SHFileOperationW(&mut op) };
            if code == 0 && op.f_any_operations_aborted == 0 {
                for idx in batch_indices {
                    outcomes[idx] = true;
                }
            } else {
                for idx in batch_indices {
                    outcomes[idx] = recycle_single_with_ro_retry_sync(&paths[idx]);
                }
            }
        }

        for idx in long_indices {
            outcomes[idx] = recycle_single_with_ro_retry_sync(&paths[idx]);
        }

        outcomes
    }

    #[cfg(not(windows))]
    {
        paths
            .iter()
            .map(|p| recycle_single_with_ro_retry_sync(p))
            .collect()
    }
}

pub async fn execute_cleanup_cancellable(
    params: CleanupParams,
    approved_files: &UserApprovedFiles,
    cancel: Arc<AtomicBool>,
) -> CleanupOutcome {
    let _op_guard = crate::CriticalOpGuard::enter();
    let start_instant = Instant::now();
    let env_mode = get_environment_mode();
    let mut category_map: HashMap<JunkCategoryId, CleanupCategoryResult> = HashMap::new();
    let mut targets_to_delete: Vec<(String, JunkCategoryId)> = Vec::new();

    let allowed_roots = if env_mode == EnvironmentMode::WindowsNative {
        Some(get_allowed_operation_roots())
    } else {
        None
    };
    let target_dirs: Vec<_> = SCAN_TARGETS
        .iter()
        .map(|target| (target.id, get_target_directory_paths(target)))
        .collect();
    let browser_roots = target_dirs
        .iter()
        .find(|(id, _)| *id == JunkCategoryId::BrowserCache)
        .map(|(_, dirs)| dirs.as_slice())
        .unwrap_or_default();
    let browser_only = params.category_ids.as_deref() == Some(&[JunkCategoryId::BrowserCache]);

    if let Some(paths) = params.relative_paths.filter(|p| !p.is_empty()) {
        let mut seen = HashSet::new();
        for rel in paths {
            let norm = rel.replace('\\', "/");
            let key = if env_mode == EnvironmentMode::WindowsNative {
                norm.to_lowercase()
            } else {
                norm.clone()
            };
            if !seen.insert(key) {
                continue;
            }
            let cat = if env_mode == EnvironmentMode::WindowsNative {
                let rel_path = Path::new(&rel);
                target_dirs
                    .iter()
                    .find(|(_, dirs)| dirs.iter().any(|dir| is_path_confined(dir, rel_path)))
                    .map(|(id, _)| *id)
                    .unwrap_or(JunkCategoryId::UserTemp)
            } else {
                SCAN_TARGETS
                    .iter()
                    .find(|t| norm.starts_with(t.sandbox_rel_path))
                    .map(|t| t.id)
                    .unwrap_or(JunkCategoryId::UserTemp)
            };
            targets_to_delete.push((rel, cat));
        }
    } else if let Some(cat_ids) = params.category_ids.filter(|c| !c.is_empty()) {
        let scan = run_deep_scan_cancellable(
            DeepScanParams {
                mode: ScanMode::Manual,
                category_ids: Some(cat_ids),
                min_file_age_days: params.min_file_age_days,
                concurrency_limit: 4,
                low_priority_yield: false,
                unbounded_collection: true,
            },
            Arc::clone(&cancel),
        )
        .await;
        targets_to_delete = scan
            .files
            .into_iter()
            .map(|f| (f.relative_path, f.category_id))
            .collect();
    }

    let mut total_files_removed = 0usize;
    let mut total_bytes_freed = 0u64;
    let mut errors_count = 0usize;

    for chunk in targets_to_delete.chunks(RECYCLE_BATCH_SIZE) {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut batch_meta: Vec<(JunkCategoryId, PathBuf, u64)> = Vec::with_capacity(chunk.len());
        let mut batch_paths: Vec<PathBuf> = Vec::with_capacity(chunk.len());

        for (rel_path, cat_id) in chunk {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let bucket = category_map
                .entry(*cat_id)
                .or_insert(CleanupCategoryResult {
                    category_id: *cat_id,
                    files_deleted: 0,
                    bytes_freed: 0,
                    errors: 0,
                });

            let validated: Result<(PathBuf, u64)> = async {
                let (confining_root, abs_path) = resolve_approved_target_path_with_roots(
                    rel_path,
                    approved_files,
                    allowed_roots.as_deref(),
                )?;
                // An explicit path can also fall under another cleanup root.
                // Require the browser policy even if that root was matched first.
                if env_mode == EnvironmentMode::WindowsNative {
                    let cache_root = browser_roots
                        .iter()
                        .find(|dir| is_path_confined(dir, &abs_path));
                    if let Some(root) = cache_root {
                        if !browser_cache_entry(root, &abs_path)
                            || is_file_locked_or_unremovable(&abs_path)
                        {
                            return Err(SweeperError::ProtectedBrowserData(rel_path.clone()));
                        }
                    } else if browser_only || *cat_id == JunkCategoryId::BrowserCache {
                        return Err(SweeperError::ProtectedBrowserData(rel_path.clone()));
                    }
                }
                let is_junk_root = target_dirs
                    .iter()
                    .flat_map(|(_, dirs)| dirs)
                    .any(|jr| normalize_lexical(jr) == normalize_lexical(&confining_root));
                let target_to_delete = if is_junk_root {
                    assert_safe_junk_target_file(&confining_root, &abs_path).await?
                } else {
                    assert_safe_regular_file(&confining_root, &abs_path).await?;
                    abs_path
                };
                #[cfg(windows)]
                let fs_target = if target_to_delete.as_os_str().len() >= 240
                    && target_to_delete.is_absolute()
                {
                    crate::windows_system::to_windows_verbatim_path(&target_to_delete)
                } else {
                    target_to_delete.clone()
                };
                #[cfg(not(windows))]
                let fs_target = target_to_delete.clone();
                let meta = tokio::fs::symlink_metadata(&fs_target).await?;
                Ok((target_to_delete, meta.len()))
            }
            .await;

            match validated {
                Ok((path, size)) => {
                    batch_paths.push(path.clone());
                    batch_meta.push((*cat_id, path, size));
                }
                Err(_) => {
                    bucket.errors += 1;
                    errors_count += 1;
                }
            }
        }

        if batch_paths.is_empty() || cancel.load(Ordering::Relaxed) {
            continue;
        }

        let results = tokio::task::spawn_blocking(move || recycle_batch(&batch_paths))
            .await
            .unwrap_or_else(|_| vec![false; batch_meta.len()]);

        for ((cat_id, _path, size), ok) in batch_meta.into_iter().zip(results) {
            let bucket = category_map.entry(cat_id).or_insert(CleanupCategoryResult {
                category_id: cat_id,
                files_deleted: 0,
                bytes_freed: 0,
                errors: 0,
            });
            if ok {
                bucket.files_deleted += 1;
                bucket.bytes_freed = bucket.bytes_freed.saturating_add(size);
                total_files_removed += 1;
                total_bytes_freed = total_bytes_freed.saturating_add(size);
            } else {
                bucket.errors += 1;
                errors_count += 1;
            }
        }
    }

    CleanupOutcome {
        categories: category_map.into_values().collect(),
        total_files_removed,
        total_bytes_freed,
        errors_count,
        duration_ms: (start_instant.elapsed().as_millis() as u64).max(1),
        peak_rss_mb: current_process_rss_mb(),
    }
}

pub async fn execute_cleanup(
    params: CleanupParams,
    approved_files: &UserApprovedFiles,
) -> CleanupOutcome {
    execute_cleanup_cancellable(params, approved_files, Arc::new(AtomicBool::new(false))).await
}
