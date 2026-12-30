//! System Tools Studio (6 modules matching `araçlar.txt`):
//! 1. Duplicate File Finder (size pre-filter + streaming SHA-256)
//! 2. Startup / Autorun Manager
//! 3. Large File Hunter (>100 MB / >500 MB / >1 GB)
//! 4. Registry Repair (with automatic `.reg` backup before deletion)
//! 5. Browser Traces Cleaner
//! 6. Context Menu (shell extensions) Manager

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, SweeperError};
use crate::security::is_path_confined;
#[cfg(windows)]
use crate::windows_system::CREATE_NO_WINDOW;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateScanResult {
    pub groups: Vec<DuplicateGroup>,
    pub duplicate_count: usize,
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub scanned_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutorunItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub enabled: bool,
    pub source_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFileItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFilesScanResult {
    pub items: Vec<LargeFileItem>,
    pub scanned_paths: Vec<String>,
    pub files_scanned: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryIssueItem {
    pub id: String,
    pub key_path: String,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuItem {
    pub id: String,
    pub name: String,
    pub key_path: String,
    pub command: String,
    pub enabled: bool,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub entry_type: String,
    #[serde(default)]
    pub hive: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolsOverview {
    pub startup_count: usize,
    pub duplicate_bytes: u64,
    pub registry_issues: usize,
    pub large_files_count: usize,
    pub large_file_threshold_mb: u64,
    pub browser_traces_bytes: u64,
    pub context_menu_count: usize,
}

fn user_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(PathBuf::from);
    if let Some(h) = home {
        for sub in [
            "Downloads",
            "Documents",
            "Desktop",
            "Pictures",
            "Videos",
            "Music",
        ] {
            let p = h.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }
    roots
}

const PARTIAL_HASH_WINDOW: usize = 4_096;

/// Fast partial fingerprint (first 4 KB + last 4 KB) to eliminate non-identical
/// same-size files before performing a full streaming SHA-256 pass.
fn hash_file_partial(path: &Path, file_size: u64) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; PARTIAL_HASH_WINDOW];

    let n = file.read(&mut buf).ok()?;
    hasher.update(&buf[..n]);

    if file_size > (PARTIAL_HASH_WINDOW as u64) * 2 {
        file.seek(SeekFrom::End(-(PARTIAL_HASH_WINDOW as i64)))
            .ok()?;
        let tail_n = file.read(&mut buf).ok()?;
        hasher.update(&buf[..tail_n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn hash_file_streaming(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Case-insensitively strips a trailing `.disabled` suffix from a startup folder filename.
pub fn strip_disabled_suffix_ci(raw_name: &str) -> (&str, bool) {
    let len = raw_name.len();
    const SUFFIX_LEN: usize = ".disabled".len();
    if len >= SUFFIX_LEN
        && raw_name
            .get(len - SUFFIX_LEN..)
            .map(|s| s.eq_ignore_ascii_case(".disabled"))
            .unwrap_or(false)
    {
        (raw_name.get(..len - SUFFIX_LEN).unwrap_or(raw_name), true)
    } else {
        (raw_name, false)
    }
}

/// Parses Task Scheduler XML `<Enabled>` status across `<Settings>` and `<BootTrigger>`/`<LogonTrigger>`
/// nodes, tolerant of XML attributes and surrounding whitespace.
pub fn parse_task_xml_enabled(xml: &str) -> bool {
    let low = xml.to_ascii_lowercase();
    fn extract_tag_inner<'a>(haystack: &'a str, tag: &str) -> Vec<&'a str> {
        let open_prefix = format!("<{tag}");
        let close_tag = format!("</{tag}>");
        let mut results = Vec::new();
        let mut pos = 0usize;
        while let Some(rel) = haystack.get(pos..).and_then(|s| s.find(&open_prefix)) {
            let start = pos + rel;
            let after_name = start + open_prefix.len();
            let Some(next_ch) = haystack.get(after_name..).and_then(|s| s.chars().next()) else {
                break;
            };
            if next_ch != '>' && !next_ch.is_whitespace() && next_ch != '/' {
                pos = after_name;
                continue;
            }
            let Some(gt_rel) = haystack.get(after_name..).and_then(|s| s.find('>')) else {
                break;
            };
            let gt_idx = after_name + gt_rel;
            if haystack.get(gt_idx.saturating_sub(1)..gt_idx) == Some("/") {
                pos = gt_idx + 1;
                continue;
            }
            let body_start = gt_idx + 1;
            if let Some(end_rel) = haystack.get(body_start..).and_then(|s| s.find(&close_tag)) {
                if let Some(inner) = haystack.get(body_start..body_start + end_rel) {
                    results.push(inner);
                }
                pos = body_start + end_rel + close_tag.len();
            } else {
                break;
            }
        }
        results
    }

    // Settings-level <Enabled>false</Enabled> disables the entire task.
    for settings_body in extract_tag_inner(&low, "settings") {
        for en in extract_tag_inner(settings_body, "enabled") {
            if en.trim() == "false" {
                return false;
            }
        }
    }

    // Trigger-level <Enabled>false</Enabled>: disabled only if all boot/logon triggers are disabled.
    let mut triggers = extract_tag_inner(&low, "boottrigger");
    triggers.extend(extract_tag_inner(&low, "logontrigger"));
    if !triggers.is_empty() {
        let all_disabled = triggers.iter().all(|tbody| {
            extract_tag_inner(tbody, "enabled")
                .iter()
                .any(|en| en.trim() == "false")
        });
        if all_disabled {
            return false;
        }
    }
    true
}

/// Returns the physical NTFS/ReFS `(volume_serial, file_id_128)` identity of a regular
/// multi-linked file without following reparse points, so hardlinks to the same file
/// deduplicate accurately. Returns `None` for single-linked files (`n_number_of_links <= 1`),
/// FAT32/exFAT files, or zero/invalid file IDs so independent files are never treated as hardlinks.
#[cfg(windows)]
fn file_physical_identity(path: &Path) -> Option<(u64, u128)> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_ALL: u32 = 0x0001 | 0x0002 | 0x0004;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let open_path = if path.as_os_str().len() >= 240 && path.is_absolute() {
        crate::windows_system::to_windows_verbatim_path(path)
    } else {
        path.to_path_buf()
    };
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&open_path)
        .ok()?;
    handle_identity(&file, true)
}

#[cfg(windows)]
pub(crate) fn handle_identity(file: &std::fs::File, hardlinks_only: bool) -> Option<(u64, u128)> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }
    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }
    #[repr(C)]
    struct FileId128 {
        identifier: [u8; 16],
    }
    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: FileId128,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            h_file: *mut c_void,
            file_information_class: i32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }
    const FILE_ID_INFO_CLASS: i32 = 0x12;

    let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    // On FAT32/exFAT and normal non-hardlinked files, n_number_of_links == 1;
    // never treat single-linked files as hardlinks.
    if hardlinks_only && info.n_number_of_links <= 1 {
        return None;
    }

    let mut id_info = std::mem::MaybeUninit::<FileIdInfo>::zeroed();
    let ok_ex = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_ID_INFO_CLASS,
            id_info.as_mut_ptr() as *mut c_void,
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if ok_ex != 0 {
        let id_info = unsafe { id_info.assume_init() };
        let id128 = u128::from_le_bytes(id_info.file_id.identifier);
        if id128 != 0 && id128 != u128::MAX {
            return Some((id_info.volume_serial_number, id128));
        }
    }

    let idx = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
    if idx == 0 || idx == u64::MAX {
        return None;
    }
    Some((info.dw_volume_serial_number as u64, idx as u128))
}

#[cfg(not(windows))]
fn file_physical_identity(_path: &Path) -> Option<(u64, u128)> {
    None
}

fn walk_files_bounded_cancellable_filtered(
    roots: &[PathBuf],
    max_depth: usize,
    max_files: usize,
    excluded_settings: Option<&crate::settings::AppSettings>,
    cancel: Option<&AtomicBool>,
) -> Vec<(PathBuf, u64)> {
    let mut results = Vec::new();
    let total_roots = roots.len().max(1);
    for (root_idx, root) in roots.iter().enumerate() {
        if is_cancelled(cancel) || results.len() >= max_files {
            break;
        }
        if let Some(cfg) = excluded_settings {
            if crate::settings::is_path_excluded(&root.to_string_lossy(), cfg) {
                continue;
            }
        }
        let remaining_budget = max_files.saturating_sub(results.len());
        let remaining_roots = total_roots.saturating_sub(root_idx).max(1);
        let root_quota = results.len() + remaining_budget.div_ceil(remaining_roots);
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if is_cancelled(cancel) || results.len() >= root_quota || results.len() >= max_files {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if is_cancelled(cancel) || results.len() >= root_quota || results.len() >= max_files
                {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = entry.path();
                if let Some(cfg) = excluded_settings {
                    if crate::settings::is_path_excluded(&p.to_string_lossy(), cfg) {
                        continue;
                    }
                }
                if crate::windows_system::is_path_reparse_or_offline(&p) {
                    continue;
                }
                if ft.is_dir() {
                    if depth < max_depth {
                        let name = entry.file_name().to_string_lossy().to_lowercase();
                        if name != "node_modules" && name != ".git" && name != "target" {
                            stack.push((p, depth + 1));
                        }
                    }
                } else if ft.is_file() {
                    if let Ok(m) = std::fs::symlink_metadata(&p) {
                        if !m.file_type().is_symlink() {
                            results.push((p, m.len()));
                        }
                    }
                }
            }
        }
    }
    results
}

/// Core duplicate scanner over explicit roots with optional cooperative `AtomicBool` cancellation.
pub fn scan_duplicates_in_roots_cancellable(
    roots: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> DuplicateScanResult {
    let app_settings = crate::settings::load_settings_sync();
    let files: Vec<(PathBuf, u64)> =
        walk_files_bounded_cancellable_filtered(roots, 4, 4_000, Some(&app_settings), cancel);
    if is_cancelled(cancel) {
        return DuplicateScanResult {
            groups: Vec::new(),
            duplicate_count: 0,
            reclaimable_bytes: 0,
            scanned_paths: roots
                .iter()
                .map(|r| r.to_string_lossy().into_owned())
                .collect(),
        };
    }
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for (p, sz) in files {
        if (4_096..=512 * 1024 * 1024).contains(&sz) {
            by_size.entry(sz).or_default().push(p);
        }
    }

    // Deduplicate NTFS hardlinks inside each size-collision bucket so multiple links
    // pointing to the same physical file are NEVER reported as duplicates.
    let mut deduped_phase1_candidates: Vec<(u64, PathBuf)> = Vec::new();
    for (sz, group) in by_size {
        if group.len() < 2 {
            continue;
        }
        let mut seen_phys: HashSet<(u64, u128)> = HashSet::new();
        let mut unique_paths: Vec<PathBuf> = Vec::new();
        for p in group {
            if let Some(id) = file_physical_identity(&p) {
                if seen_phys.insert(id) {
                    unique_paths.push(p);
                }
            } else {
                unique_paths.push(p);
            }
        }
        if unique_paths.len() >= 2 {
            for p in unique_paths {
                deduped_phase1_candidates.push((sz, p));
            }
        }
    }

    // Phase 1: fast 8 KB head+tail partial hash for size collisions (parallel via rayon).
    let phase1_candidates = deduped_phase1_candidates;
    let phase1_hashed: Vec<(u64, String, PathBuf)> = phase1_candidates
        .into_par_iter()
        .filter_map(|(sz, p)| {
            if is_cancelled(cancel) {
                return None;
            }
            hash_file_partial(&p, sz).map(|ph| (sz, ph, p))
        })
        .collect();
    if is_cancelled(cancel) {
        return DuplicateScanResult {
            groups: Vec::new(),
            duplicate_count: 0,
            reclaimable_bytes: 0,
            scanned_paths: roots
                .iter()
                .map(|r| r.to_string_lossy().into_owned())
                .collect(),
        };
    }
    let mut by_partial: HashMap<(u64, String), Vec<PathBuf>> = HashMap::new();
    for (sz, ph, p) in phase1_hashed {
        by_partial.entry((sz, ph)).or_default().push(p);
    }

    // Phase 2: full streaming SHA-256 only for partial-hash collisions (parallel via rayon).
    let phase2_candidates: Vec<(u64, PathBuf)> = by_partial
        .into_iter()
        .filter(|(_, group)| group.len() >= 2)
        .flat_map(|((sz, _), group)| group.into_iter().map(move |p| (sz, p)))
        .collect();
    let phase2_hashed: Vec<(u64, String, String)> = phase2_candidates
        .into_par_iter()
        .filter_map(|(sz, p)| {
            if is_cancelled(cancel) {
                return None;
            }
            hash_file_streaming(&p).map(|h| (sz, h, p.to_string_lossy().into_owned()))
        })
        .collect();
    if is_cancelled(cancel) {
        return DuplicateScanResult {
            groups: Vec::new(),
            duplicate_count: 0,
            reclaimable_bytes: 0,
            scanned_paths: roots
                .iter()
                .map(|r| r.to_string_lossy().into_owned())
                .collect(),
        };
    }
    let mut by_hash: HashMap<(u64, String), Vec<String>> = HashMap::new();
    for (sz, h, path_str) in phase2_hashed {
        by_hash.entry((sz, h)).or_default().push(path_str);
    }

    let mut groups = Vec::new();
    let mut duplicate_count = 0usize;
    let mut reclaimable_bytes = 0u64;
    for ((sz, sha256), mut paths) in by_hash {
        if paths.len() > 1 {
            // Deterministically place the most likely original file first (penalize copy suffixes,
            // then prefer shorter paths, then lexicographical order).
            paths.sort_by_cached_key(|p| {
                let name = Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let is_copy = name.contains(" - copy")
                    || name.contains(" - kopya")
                    || name.contains("copy of ")
                    || name.contains(" (1)")
                    || name.contains(" (2)")
                    || name.contains(" (3)");
                (is_copy, p.len(), name, p.clone())
            });
            let extra = paths.len() - 1;
            duplicate_count += extra;
            reclaimable_bytes = reclaimable_bytes.saturating_add(sz.saturating_mul(extra as u64));
            groups.push(DuplicateGroup {
                sha256,
                size_bytes: sz,
                paths,
            });
        }
    }
    groups.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    let scanned_paths = roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    DuplicateScanResult {
        groups,
        duplicate_count,
        reclaimable_bytes,
        scanned_paths,
    }
}

/// Core duplicate scanner over explicit roots (two-phase: size -> partial hash -> full SHA-256).
pub fn scan_duplicates_in_roots(roots: &[PathBuf]) -> DuplicateScanResult {
    scan_duplicates_in_roots_cancellable(roots, None)
}

/// Scans user folders for duplicate files (>4 KB) with cooperative `AtomicBool` cancellation.
pub async fn scan_duplicates_cancellable(cancel: Arc<AtomicBool>) -> DuplicateScanResult {
    tokio::task::spawn_blocking(move || {
        let roots = user_scan_roots();
        scan_duplicates_in_roots_cancellable(&roots, Some(&cancel))
    })
    .await
    .unwrap_or(DuplicateScanResult {
        groups: Vec::new(),
        duplicate_count: 0,
        reclaimable_bytes: 0,
        scanned_paths: Vec::new(),
    })
}

/// Scans user folders for duplicate files (>4 KB) using size + partial-hash + full SHA-256.
pub async fn scan_duplicates() -> DuplicateScanResult {
    tokio::task::spawn_blocking(|| {
        let roots = user_scan_roots();
        scan_duplicates_in_roots(&roots)
    })
    .await
    .unwrap_or(DuplicateScanResult {
        groups: Vec::new(),
        duplicate_count: 0,
        reclaimable_bytes: 0,
        scanned_paths: Vec::new(),
    })
}

/// Deletes duplicate copies confined to `allowed_roots` (rejecting symlinks, reparse/offline
/// nodes, out-of-root paths, excluded paths, and ALWAYS retaining at least one physical copy
/// per duplicate group).
pub async fn clean_duplicates_in_roots(
    paths: Vec<String>,
    allowed_roots: &[PathBuf],
) -> (usize, u64) {
    let _op_guard = crate::CriticalOpGuard::enter();
    let mut removed = 0usize;
    let mut freed = 0u64;
    let app_settings = crate::settings::load_settings().await;
    let targets: Vec<String> = if paths.is_empty() {
        let roots_owned = allowed_roots.to_vec();
        let scan = tokio::task::spawn_blocking(move || scan_duplicates_in_roots(&roots_owned))
            .await
            .unwrap_or(DuplicateScanResult {
                groups: Vec::new(),
                duplicate_count: 0,
                reclaimable_bytes: 0,
                scanned_paths: Vec::new(),
            });
        scan.groups
            .into_iter()
            .flat_map(|g| g.paths.into_iter().skip(1))
            .collect()
    } else {
        paths
    };

    // Filter valid candidate paths and enforce backend last-copy retention per (size, sha256) group.
    let mut valid_candidates: Vec<(PathBuf, u64)> = Vec::new();
    let mut seen_norm: HashSet<String> = HashSet::new();
    for raw in targets {
        let p = PathBuf::from(&raw);
        if !p.is_absolute()
            || !allowed_roots.iter().any(|r| is_path_confined(r, &p))
            || crate::windows_system::is_unc_or_network_path(&p)
            || crate::programs::has_reparse_ancestor(&p)
            || crate::windows_system::is_path_reparse_or_offline(&p)
            || crate::settings::is_path_excluded(&raw, &app_settings)
        {
            continue;
        }
        let norm_key = crate::security::normalize_lexical(&p)
            .to_string_lossy()
            .to_lowercase();
        if !seen_norm.insert(norm_key) {
            continue;
        }
        let Ok(meta) = tokio::fs::symlink_metadata(&p).await else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        valid_candidates.push((p, meta.len()));
    }

    // Group requested paths by full SHA-256 so even if the client submits every copy in a group,
    // we ALWAYS retain at least 1 physical copy on disk unless an unrequested physical copy exists.
    let roots_for_check = allowed_roots.to_vec();
    let to_delete: Vec<(PathBuf, u64)> = tokio::task::spawn_blocking(move || {
        let mut by_hash: HashMap<(u64, String), Vec<PathBuf>> = HashMap::new();
        let mut requested_phys: HashSet<(u64, u128)> = HashSet::new();
        let mut requested_paths_low: HashSet<String> = HashSet::new();
        let mut target_sizes: HashSet<u64> = HashSet::new();
        for (p, sz) in &valid_candidates {
            if let Some(id) = file_physical_identity(p) {
                requested_phys.insert(id);
            }
            requested_paths_low.insert(
                crate::security::normalize_lexical(p)
                    .to_string_lossy()
                    .to_lowercase(),
            );
            target_sizes.insert(*sz);
            if let Some(h) = hash_file_streaming(p) {
                by_hash.entry((*sz, h)).or_default().push(p.clone());
            }
        }
        // Check if unrequested physical copies exist in allowed_roots for any group.
        let mut external_copies: HashSet<(u64, String)> = HashSet::new();
        if by_hash.values().any(|v| v.len() > 1) || !by_hash.is_empty() {
            let disk_files =
                walk_files_bounded_cancellable_filtered(&roots_for_check, 4, 8_000, None, None);
            for (dp, dsz) in disk_files {
                if !target_sizes.contains(&dsz) {
                    continue;
                }
                let dkey = crate::security::normalize_lexical(&dp)
                    .to_string_lossy()
                    .to_lowercase();
                if requested_paths_low.contains(&dkey) {
                    continue;
                }
                if let Some(id) = file_physical_identity(&dp) {
                    if requested_phys.contains(&id) {
                        continue; // hardlink to a file being deleted, NOT an independent copy
                    }
                }
                if let Some(h) = hash_file_streaming(&dp) {
                    external_copies.insert((dsz, h));
                }
            }
        }

        let mut safe_deletes = Vec::new();
        let mut seen_del_phys: HashSet<(u64, u128)> = HashSet::new();
        for ((sz, h), group) in by_hash {
            let has_survivor_outside = external_copies.contains(&(sz, h.clone()));
            let start_idx = if has_survivor_outside { 0 } else { 1 };
            for p in group.into_iter().skip(start_idx) {
                if let Some(id) = file_physical_identity(&p) {
                    if !seen_del_phys.insert(id) {
                        continue;
                    }
                }
                safe_deletes.push((p, sz));
            }
        }
        safe_deletes
    })
    .await
    .unwrap_or_default();

    for (p, sz) in to_delete {
        if crate::windows_system::move_to_recycle_bin(&p).await.is_ok() {
            removed += 1;
            freed = freed.saturating_add(sz);
        }
    }
    (removed, freed)
}

/// Deletes duplicate copies (keeps the first path in each group when no list supplied).
pub async fn clean_duplicates(paths: Vec<String>) -> (usize, u64) {
    let roots = user_scan_roots();
    clean_duplicates_in_roots(paths, &roots).await
}

fn default_large_file_roots() -> Vec<PathBuf> {
    if let Some(home) = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(PathBuf::from)
    {
        if home.is_dir() {
            return vec![home];
        }
    }
    user_scan_roots()
}

#[cfg(windows)]
fn is_windows_reparse_or_offline(attrs: u32) -> bool {
    crate::windows_system::is_windows_reparse_or_offline(attrs)
}

/// Evaluates Windows `Explorer\StartupApproved\*` binary registry data.
/// Empty data or an even first byte (`0x02`, `0x06`, ...) indicates enabled;
/// an odd first byte (`0x03`, `0x07`, ...) indicates disabled by Task Manager.
pub fn is_startup_approved_enabled(bytes: &[u8]) -> bool {
    bytes.is_empty() || (bytes[0] & 1) == 0
}

/// Lists Windows autorun items natively via `winreg` (Run/RunOnce/WOW6432Node,
/// StartupApproved, legacy DisabledAutorun*), Startup folders, and native XML Boot/Logon
/// Scheduled Tasks without spawning PowerShell.
pub async fn list_autorun_items() -> Vec<AutorunItem> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(|| {
            use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
            use winreg::RegKey;

            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let mut items = Vec::new();

            let read_approved_map = |root: &RegKey, sub: &str| -> HashMap<String, bool> {
                let mut map = HashMap::new();
                if let Ok(key) = root.open_subkey_with_flags(sub, KEY_READ) {
                    for (name, val) in key.enum_values().flatten() {
                        let trimmed = name.trim();
                        if !trimmed.is_empty() && !val.bytes.is_empty() {
                            map.insert(
                                trimmed.to_lowercase(),
                                is_startup_approved_enabled(&val.bytes),
                            );
                        }
                    }
                }
                map
            };

            let approved_hkcu_run = read_approved_map(
                &hkcu,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            );
            let approved_hkcu_startup = read_approved_map(
                &hkcu,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            );
            let approved_hklm_run = read_approved_map(
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            );
            let approved_hklm_run32 = read_approved_map(
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            );
            let approved_hklm_startup = read_approved_map(
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            );

            type AutorunRegSpec<'a> = (
                &'a RegKey,
                &'a str,
                &'a str,
                bool,
                Option<&'a HashMap<String, bool>>,
            );
            let reg_specs: &[AutorunRegSpec<'_>] = &[
                (
                    &hkcu,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    r"HKCU\Run",
                    true,
                    Some(&approved_hkcu_run),
                ),
                (
                    &hkcu,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"HKCU\RunOnce",
                    true,
                    None,
                ),
                (
                    &hklm,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    r"HKLM\Run",
                    true,
                    Some(&approved_hklm_run),
                ),
                (
                    &hklm,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"HKLM\RunOnce",
                    true,
                    None,
                ),
                (
                    &hklm,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                    r"HKLM\WOW6432\Run",
                    true,
                    Some(&approved_hklm_run32),
                ),
                (
                    &hklm,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                    r"HKLM\WOW6432\RunOnce",
                    true,
                    None,
                ),
                (
                    &hkcu,
                    r"SOFTWARE\SweeperWin\DisabledAutorun",
                    r"HKCU\Run (Devre Dışı)",
                    false,
                    None,
                ),
                (
                    &hkcu,
                    r"SOFTWARE\SweeperWin\DisabledAutorunRunOnce",
                    r"HKCU\RunOnce (Devre Dışı)",
                    false,
                    None,
                ),
                (
                    &hklm,
                    r"SOFTWARE\SweeperWin\DisabledAutorun",
                    r"HKLM\Run (Devre Dışı)",
                    false,
                    None,
                ),
                (
                    &hklm,
                    r"SOFTWARE\SweeperWin\DisabledAutorunRunOnce",
                    r"HKLM\RunOnce (Devre Dışı)",
                    false,
                    None,
                ),
                (
                    &hklm,
                    r"SOFTWARE\SweeperWin\DisabledAutorunWow",
                    r"HKLM\WOW6432\Run (Devre Dışı)",
                    false,
                    None,
                ),
                (
                    &hklm,
                    r"SOFTWARE\SweeperWin\DisabledAutorunWowRunOnce",
                    r"HKLM\WOW6432\RunOnce (Devre Dışı)",
                    false,
                    None,
                ),
            ];

            for &(root, sub, loc, default_enabled, approved_opt) in reg_specs {
                let Ok(key) = root.open_subkey_with_flags(sub, KEY_READ) else {
                    continue;
                };
                for (val_name, _) in key.enum_values().flatten() {
                    let trimmed = val_name.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let command: String = key.get_value(&val_name).unwrap_or_default();
                    let mut enabled = default_enabled;
                    if enabled {
                        if let Some(amap) = approved_opt {
                            if let Some(&state) = amap.get(&trimmed.to_lowercase()) {
                                enabled = state;
                            }
                        }
                    }
                    items.push(AutorunItem {
                        id: format!("{loc}::{trimmed}"),
                        name: trimmed.to_string(),
                        command,
                        location: loc.to_string(),
                        enabled,
                        source_type: "registry".into(),
                    });
                }
            }

            let mut folder_specs: Vec<(
                PathBuf,
                &'static str,
                &'static str,
                &HashMap<String, bool>,
            )> = Vec::new();
            if let Ok(appdata) = std::env::var("APPDATA") {
                folder_specs.push((
                    PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    "startup::",
                    "Başlangıç Klasörü",
                    &approved_hkcu_startup,
                ));
            }
            if let Ok(progdata) = std::env::var("PROGRAMDATA") {
                folder_specs.push((
                    PathBuf::from(progdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                    "common_startup::",
                    "Ortak Başlangıç Klasörü",
                    &approved_hklm_startup,
                ));
            }
            for (folder, prefix, loc, amap) in folder_specs {
                let Ok(entries) = std::fs::read_dir(&folder) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if !ft.is_file() {
                        continue;
                    }
                    let raw_name = entry.file_name().to_string_lossy().into_owned();
                    if raw_name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    let (clean_slice, disabled_by_ext) = strip_disabled_suffix_ci(&raw_name);
                    let clean_name = clean_slice.to_string();
                    let approved_ok = amap
                        .get(&clean_name.to_lowercase())
                        .copied()
                        .unwrap_or(true);
                    items.push(AutorunItem {
                        id: format!("{prefix}{raw_name}"),
                        name: clean_name,
                        command: entry.path().to_string_lossy().into_owned(),
                        location: loc.to_string(),
                        enabled: !disabled_by_ext && approved_ok,
                        source_type: "startup_folder".into(),
                    });
                }
            }

            // Native Boot/Logon Scheduled Tasks (skipping \Microsoft\Windows*)
            let tasks_root = crate::windows_system::get_system_drive_root()
                .join("Windows")
                .join("System32")
                .join("Tasks");
            if tasks_root.is_dir() {
                let mut stack = vec![tasks_root.clone()];
                let mut task_files = Vec::new();
                while let Some(dir) = stack.pop() {
                    let Ok(entries) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let Ok(ft) = entry.file_type() else {
                            continue;
                        };
                        if ft.is_symlink() {
                            continue;
                        }
                        let p = entry.path();
                        if ft.is_dir() {
                            let rel_low = p
                                .strip_prefix(&tasks_root)
                                .unwrap_or(&p)
                                .to_string_lossy()
                                .replace('/', "\\")
                                .to_ascii_lowercase();
                            if rel_low == "microsoft" || rel_low.starts_with(r"microsoft\") {
                                continue;
                            }
                            stack.push(p);
                        } else if ft.is_file() {
                            task_files.push(p);
                        }
                    }
                }
                for tf in task_files {
                    if items.len() >= 250 {
                        break;
                    }
                    let Ok(bytes) = std::fs::read(&tf) else {
                        continue;
                    };
                    let xml_raw = crate::leftovers::decode_xml_text_bytes(&bytes);
                    let xml_lower = xml_raw.to_ascii_lowercase();
                    if !xml_lower.contains("<boottrigger") && !xml_lower.contains("<logontrigger") {
                        continue;
                    }
                    let enabled = parse_task_xml_enabled(&xml_raw);
                    let exec = crate::leftovers::extract_task_xml_commands(&bytes)
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let rel = tf
                        .strip_prefix(&tasks_root)
                        .map(|r| format!(r"\{}", r.to_string_lossy().replace('/', "\\")))
                        .unwrap_or_default();
                    let name = tf
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| rel.clone());
                    items.push(AutorunItem {
                        id: format!("task::{rel}"),
                        name,
                        command: exec,
                        location: "Görev Zamanlayıcı".into(),
                        enabled,
                        source_type: "scheduled_task".into(),
                    });
                }
            }

            items
        })
        .await
        .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Enables or disables an autorun item (Run/RunOnce/WOW6432Node, Startup folders, or Scheduled Task)
/// using native `winreg` / filesystem calls instead of spawning PowerShell.
pub async fn toggle_autorun_item(id: &str, name: &str, enable: bool) -> Result<bool> {
    if name.trim().is_empty() || name.contains('\0') || name.contains('\r') || name.contains('\n') {
        return Err(SweeperError::InvalidInput(
            "Invalid autorun entry name.".into(),
        ));
    }
    #[cfg(windows)]
    {
        if let Some(task_path) = id.strip_prefix("task::") {
            let trimmed = task_path.trim();
            if trimmed.is_empty()
                || trimmed.contains('\0')
                || trimmed.contains('\r')
                || trimmed.contains('\n')
            {
                return Err(SweeperError::InvalidInput(
                    "Invalid scheduled task path.".into(),
                ));
            }
            let flag = if enable { "/ENABLE" } else { "/DISABLE" };
            let schtasks_bin = crate::windows_system::resolve_system32_binary("schtasks.exe");
            let mut cmd = tokio::process::Command::new(schtasks_bin);
            cmd.args(["/Change", "/TN", trimmed, flag])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .creation_flags(CREATE_NO_WINDOW);
            let ok = matches!(
                tokio::time::timeout(std::time::Duration::from_secs(10), cmd.status()).await,
                Ok(Ok(s)) if s.success()
            );
            Ok(ok)
        } else if id.starts_with("startup::") || id.starts_with("common_startup::") {
            let trimmed = name.trim().to_string();
            if trimmed.is_empty()
                || trimmed.contains('\\')
                || trimmed.contains('/')
                || trimmed.contains("..")
                || trimmed.starts_with('.')
            {
                return Err(SweeperError::InvalidInput(
                    "Unsafe startup filename.".into(),
                ));
            }
            let is_common = id.starts_with("common_startup::");
            let ok = tokio::task::spawn_blocking(move || {
                use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_BINARY};
                use winreg::{RegKey, RegValue};

                let base_env = if is_common {
                    std::env::var("PROGRAMDATA").ok()
                } else {
                    std::env::var("APPDATA").ok()
                };
                let Some(base) = base_env else {
                    return false;
                };
                let dir = PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
                let f_act = dir.join(&trimmed);
                if enable {
                    let existing_disabled = std::fs::read_dir(&dir)
                        .ok()
                        .and_then(|entries| {
                            entries.flatten().find_map(|e| {
                                let name = e.file_name().to_string_lossy().into_owned();
                                let (stem, is_dis) = strip_disabled_suffix_ci(&name);
                                if is_dis && stem.eq_ignore_ascii_case(&trimmed) {
                                    Some(e.path())
                                } else {
                                    None
                                }
                            })
                        });
                    if let Some(f_dis) = existing_disabled {
                        if std::fs::rename(&f_dis, &f_act).is_err() {
                            return false;
                        }
                    } else if !f_act.is_file() {
                        return false;
                    }
                } else if !f_act.is_file() {
                    return false;
                }
                let root = RegKey::predef(if is_common { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER });
                let Ok((ak, _)) = root.create_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder") else {
                    return false;
                };
                let bytes: Vec<u8> = if enable {
                    vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                } else {
                    let ft = (chrono::Utc::now().timestamp() + 11_644_473_600) * 10_000_000;
                    let mut b = vec![3, 0, 0, 0];
                    b.extend_from_slice(&ft.to_le_bytes());
                    b
                };
                ak.set_raw_value(&trimmed, &RegValue { vtype: REG_BINARY, bytes: bytes.into() }).is_ok()
            })
            .await
            .unwrap_or(false);
            Ok(ok)
        } else {
            let id_owned = id.to_string();
            let name_owned = name.trim().to_string();
            let ok = tokio::task::spawn_blocking(move || {
                use winreg::enums::{
                    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY,
                };
                use winreg::{RegKey, RegValue};

                let is_run_once = id_owned.contains("\\RunOnce");
                let root_hive = if id_owned.starts_with("HKLM\\") {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                };
                let root = RegKey::predef(root_hive);

                if is_run_once {
                    let (active_sub, disabled_sub) = if id_owned.starts_with("HKLM\\WOW6432\\RunOnce") {
                        (
                            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                            r"SOFTWARE\SweeperWin\DisabledAutorunWowRunOnce",
                        )
                    } else {
                        (
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                            r"SOFTWARE\SweeperWin\DisabledAutorunRunOnce",
                        )
                    };
                    let (from_sub, to_sub) = if enable {
                        (disabled_sub, active_sub)
                    } else {
                        (active_sub, disabled_sub)
                    };
                    let Ok(fk) = root.open_subkey_with_flags(from_sub, KEY_READ | KEY_WRITE) else {
                        return false;
                    };
                    let Ok(raw_val) = fk.get_raw_value(&name_owned) else {
                        return false;
                    };
                    let Ok((tk, _)) = root.create_subkey(to_sub) else {
                        return false;
                    };
                    if tk.set_raw_value(&name_owned, &raw_val).is_err() {
                        return false;
                    }
                    fk.delete_value(&name_owned).is_ok()
                } else {
                    let (active_sub, disabled_sub, approved_sub) = if id_owned.starts_with("HKLM\\WOW6432\\Run") {
                        (
                            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                            r"SOFTWARE\SweeperWin\DisabledAutorunWow",
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
                        )
                    } else {
                        (
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                            r"SOFTWARE\SweeperWin\DisabledAutorun",
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                        )
                    };

                    let mut found = false;
                    if enable {
                        if let Ok(lk) = root.open_subkey_with_flags(disabled_sub, KEY_READ | KEY_WRITE) {
                            if let Ok(raw_val) = lk.get_raw_value(&name_owned) {
                                if let Ok((ak, _)) = root.create_subkey(active_sub) {
                                    if ak.set_raw_value(&name_owned, &raw_val).is_ok() {
                                        let _ = lk.delete_value(&name_owned);
                                        found = true;
                                    }
                                }
                            }
                        }
                        if !found {
                            if let Ok(ak) = root.open_subkey_with_flags(active_sub, KEY_READ) {
                                found = ak.get_raw_value(&name_owned).is_ok();
                            }
                        }
                    } else if let Ok(ak) = root.open_subkey_with_flags(active_sub, KEY_READ) {
                        found = ak.get_raw_value(&name_owned).is_ok();
                    }
                    if !found {
                        return false;
                    }
                    let Ok((apk, _)) = root.create_subkey(approved_sub) else {
                        return false;
                    };
                    let bytes: Vec<u8> = if enable {
                        vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                    } else {
                        let ft = (chrono::Utc::now().timestamp() + 11_644_473_600) * 10_000_000;
                        let mut b = vec![3, 0, 0, 0];
                        b.extend_from_slice(&ft.to_le_bytes());
                        b
                    };
                    apk.set_raw_value(&name_owned, &RegValue { vtype: REG_BINARY, bytes: bytes.into() }).is_ok()
                }
            })
            .await
            .unwrap_or(false);
            Ok(ok)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (id, name, enable);
        Ok(true)
    }
}

/// Core walker for Large File Hunter with optional cooperative `AtomicBool` cancellation.
pub fn walk_large_files_cancellable(
    roots: &[PathBuf],
    min_bytes: u64,
    max_depth: usize,
    max_evaluated: usize,
    cancel: Option<&AtomicBool>,
) -> LargeFilesScanResult {
    use std::collections::VecDeque;

    let app_settings = crate::settings::load_settings_sync();
    let scanned_counter = AtomicUsize::new(0);
    let mut found: Vec<LargeFileItem> = Vec::new();
    let mut subtrees: Vec<(PathBuf, usize)> = Vec::new();
    let mut queue: VecDeque<(PathBuf, usize)> = roots.iter().cloned().map(|r| (r, 0)).collect();

    let is_skipped_dir = |name: &str| {
        matches!(
            name,
            "windows"
                | "winsxs"
                | "$recycle.bin"
                | "system volume information"
                | "recovery"
                | "perflogs"
                | "node_modules"
                | ".git"
                | "target"
        )
    };

    // Seed top 2 levels synchronously, then fan out subtrees via rayon.
    while let Some((dir, depth)) = queue.pop_front() {
        if is_cancelled(cancel) {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if is_cancelled(cancel) || scanned_counter.load(Ordering::Relaxed) >= max_evaluated {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if crate::settings::is_path_excluded(&p.to_string_lossy(), &app_settings) {
                continue;
            }
            #[cfg(windows)]
            let meta = {
                use std::os::windows::fs::MetadataExt;
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if is_windows_reparse_or_offline(m.file_attributes()) {
                    continue;
                }
                m
            };
            #[cfg(not(windows))]
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };

            if ft.is_dir() {
                if depth < max_depth {
                    let name = entry.file_name().to_string_lossy().to_lowercase();
                    if is_skipped_dir(&name) {
                        continue;
                    }
                    if depth < 1 {
                        queue.push_back((p, depth + 1));
                    } else {
                        subtrees.push((p, depth + 1));
                    }
                }
            } else if ft.is_file() {
                scanned_counter.fetch_add(1, Ordering::Relaxed);
                let sz = meta.len();
                if sz >= min_bytes {
                    found.push(LargeFileItem {
                        name: entry.file_name().to_string_lossy().into_owned(),
                        path: p.to_string_lossy().into_owned(),
                        size_bytes: sz,
                    });
                }
            }
        }
    }

    let parallel_found: Vec<Vec<LargeFileItem>> = subtrees
        .into_par_iter()
        .map(|(seed_dir, seed_depth)| {
            // Bounded min-heap per worker: never retains more than 200 items in memory.
            let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, String, String)>> =
                std::collections::BinaryHeap::with_capacity(201);
            let mut local_q = VecDeque::new();
            local_q.push_back((seed_dir, seed_depth));
            while let Some((dir, depth)) = local_q.pop_front() {
                if is_cancelled(cancel) || scanned_counter.load(Ordering::Relaxed) >= max_evaluated
                {
                    break;
                }
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    if is_cancelled(cancel)
                        || scanned_counter.load(Ordering::Relaxed) >= max_evaluated
                    {
                        break;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let p = entry.path();
                    if crate::settings::is_path_excluded(&p.to_string_lossy(), &app_settings) {
                        continue;
                    }
                    #[cfg(windows)]
                    let meta = {
                        use std::os::windows::fs::MetadataExt;
                        let Ok(m) = std::fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if is_windows_reparse_or_offline(m.file_attributes()) {
                            continue;
                        }
                        m
                    };
                    #[cfg(not(windows))]
                    let meta = match entry.metadata() {
                        Ok(m) => m,
                        Err(_) => continue,
                    };

                    if ft.is_dir() {
                        if depth < max_depth {
                            let name = entry.file_name().to_string_lossy().to_lowercase();
                            if !is_skipped_dir(&name) {
                                local_q.push_back((p, depth + 1));
                            }
                        }
                    } else if ft.is_file() {
                        scanned_counter.fetch_add(1, Ordering::Relaxed);
                        let sz = meta.len();
                        if sz >= min_bytes {
                            let should_push = heap.len() < 200
                                || heap.peek().map(|r| sz > r.0 .0).unwrap_or(true);
                            if should_push {
                                heap.push(std::cmp::Reverse((
                                    sz,
                                    entry.file_name().to_string_lossy().into_owned(),
                                    p.to_string_lossy().into_owned(),
                                )));
                                if heap.len() > 200 {
                                    let _ = heap.pop();
                                }
                            }
                        }
                    }
                }
            }
            heap.into_iter()
                .map(
                    |std::cmp::Reverse((size_bytes, name, path))| LargeFileItem {
                        name,
                        path,
                        size_bytes,
                    },
                )
                .collect()
        })
        .collect();

    for batch in parallel_found {
        found.extend(batch);
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    found.truncate(200);

    LargeFilesScanResult {
        items: found,
        scanned_paths: roots
            .iter()
            .map(|r| r.to_string_lossy().into_owned())
            .collect(),
        files_scanned: scanned_counter.load(Ordering::Relaxed).min(max_evaluated),
    }
}

/// Core walker for Large File Hunter using breadth-first top seeding + `rayon` parallel subtree scan.
pub fn walk_large_files(
    roots: &[PathBuf],
    min_bytes: u64,
    max_depth: usize,
    max_evaluated: usize,
) -> LargeFilesScanResult {
    walk_large_files_cancellable(roots, min_bytes, max_depth, max_evaluated, None)
}

/// Scans either a user-selected directory/drive or the user profile for files >= `min_size_mb`
/// with cooperative `AtomicBool` cancellation.
pub async fn scan_large_files_cancellable(
    min_size_mb: u64,
    target_path: Option<String>,
    cancel: Arc<AtomicBool>,
) -> LargeFilesScanResult {
    tokio::task::spawn_blocking(move || {
        let min_bytes = min_size_mb.max(1).saturating_mul(1024 * 1024);
        let roots: Vec<PathBuf> = match target_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(custom) => {
                let p = PathBuf::from(custom);
                if p.is_dir() {
                    vec![p]
                } else {
                    Vec::new()
                }
            }
            None => default_large_file_roots(),
        };
        walk_large_files_cancellable(&roots, min_bytes, 14, 500_000, Some(&cancel))
    })
    .await
    .unwrap_or(LargeFilesScanResult {
        items: Vec::new(),
        scanned_paths: Vec::new(),
        files_scanned: 0,
    })
}

/// Scans either a user-selected directory/drive or the user profile for files >= `min_size_mb`.
pub async fn scan_large_files(
    min_size_mb: u64,
    target_path: Option<String>,
) -> LargeFilesScanResult {
    scan_large_files_cancellable(min_size_mb, target_path, Arc::new(AtomicBool::new(false))).await
}

/// Scans for orphaned HKCU Uninstall entries natively via `winreg`.
pub async fn scan_registry_issues() -> Vec<RegistryIssueItem> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(|| {
            use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
            use winreg::RegKey;

            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let Ok(parent) = hkcu.open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ,
            ) else {
                return Vec::new();
            };
            let mut issues = Vec::new();
            for child in parent.enum_keys().flatten() {
                let Ok(sk) = parent.open_subkey_with_flags(&child, KEY_READ) else {
                    continue;
                };
                let uninst: String = sk.get_value("UninstallString").unwrap_or_default();
                let u = uninst.trim();
                if u.is_empty() || u.to_lowercase().contains("msiexec") {
                    continue;
                }
                let exe = crate::programs::parse_uninstall_command(u).map(|(e, _)| e);
                if let Some(exe_path) = exe {
                    if (exe_path.contains('\\') || exe_path.contains('/'))
                        && !Path::new(&exe_path).exists()
                    {
                        let disp: String = sk.get_value("DisplayName").unwrap_or_default();
                        let name = if disp.trim().is_empty() {
                            child.clone()
                        } else {
                            disp.trim().to_string()
                        };
                        issues.push(RegistryIssueItem {
                            id: child.clone(),
                            key_path: format!(
                                r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{child}"
                            ),
                            name,
                            reason: "Eksik kaldırıcı yolu".into(),
                        });
                    }
                }
            }
            issues
        })
        .await
        .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

const SAFE_UNINSTALL_KEY_PREFIX: &str =
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\";

fn is_safe_uninstall_registry_key(key_path: &str) -> bool {
    let Some(subkey) = key_path.strip_prefix(SAFE_UNINSTALL_KEY_PREFIX) else {
        return false;
    };
    !subkey.is_empty()
        && !subkey.contains('\\')
        && !subkey.contains('/')
        && !subkey.contains('*')
        && !subkey.contains('?')
        && !subkey.contains("..")
}

/// Automatically creates a `.reg` backup before removing orphaned HKCU uninstall keys.
/// Per SPEC §3, missing EXE alone does not prove non-ownership, so direct `delete_subkey_all`
/// is disabled. Callers must use the previewed `RegistryPlan` flow (`repair_registry_with_plan`).
pub async fn repair_registry_issues() -> (usize, Option<String>) {
    let _op_guard = crate::CriticalOpGuard::enter();
    let _issues: Vec<RegistryIssueItem> = scan_registry_issues()
        .await
        .into_iter()
        .filter(|i| is_safe_uninstall_registry_key(&i.key_path))
        .collect();
    crate::windows_system::log_local_error(
        "tools",
        "Direct parameterless registry repair disabled by policy; use scanId + itemIds plan flow.",
    );
    (0, None)
}

// Use the same roots, file filters and deletion checks as scheduled cleanup.
pub async fn scan_browser_traces_bytes() -> u64 {
    crate::scanner::run_deep_scan(crate::scanner::DeepScanParams {
        mode: crate::types::ScanMode::Manual,
        category_ids: Some(vec![crate::types::JunkCategoryId::BrowserCache]),
        min_file_age_days: 0,
        concurrency_limit: 1,
        low_priority_yield: true,
        unbounded_collection: false,
    })
    .await
    .total_bytes
}

pub async fn clean_browser_traces() -> (usize, u64) {
    let result = crate::scanner::execute_cleanup(
        crate::scanner::CleanupParams {
            category_ids: Some(vec![crate::types::JunkCategoryId::BrowserCache]),
            relative_paths: None,
            min_file_age_days: 0,
        },
        &crate::scanner::UserApprovedFiles::new(),
    )
    .await;
    (result.total_files_removed, result.total_bytes_freed)
}

pub async fn list_context_menu_items() -> Vec<ContextMenuItem> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(|| {
            use winreg::enums::{
                HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
                KEY_WOW64_32KEY, KEY_WOW64_64KEY,
            };
            use winreg::RegKey;

            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
            let clsid_root = hkcr.open_subkey_with_flags("CLSID", KEY_READ).ok();

            let mut blocked_guids = std::collections::HashSet::new();
            for root in [&hkcu, &hklm] {
                for view_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                    if let Ok(bk) = root.open_subkey_with_flags(
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked",
                        KEY_READ | view_flag,
                    ) {
                        for (val_name, _) in bk.enum_values().flatten() {
                            let low = val_name.trim().to_ascii_lowercase();
                            if !low.is_empty() {
                                blocked_guids.insert(low);
                            }
                        }
                    }
                }
            }

            let resolve_clsid = |guid: &str| -> String {
                let clean = guid.trim().trim_start_matches('-');
                if !clean.starts_with('{') {
                    return String::new();
                }
                let Some(ref root) = clsid_root else {
                    return String::new();
                };
                root.open_subkey_with_flags(format!(r"{clean}\InprocServer32"), KEY_READ)
                    .ok()
                    .and_then(|sk| sk.get_value::<String, _>("").ok())
                    .unwrap_or_default()
            };

            let specs: &[(&str, &RegKey, &str, &str, &str)] = &[
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\*\shell",
                    "Dosyalar",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\*\shellex\ContextMenuHandlers",
                    "Dosyalar",
                    "Uzantı",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Directory\shell",
                    "Klasörler",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Directory\shellex\ContextMenuHandlers",
                    "Klasörler",
                    "Uzantı",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Directory\Background\shell",
                    "Masaüstü / Arka Plan",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers",
                    "Masaüstü / Arka Plan",
                    "Uzantı",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\DesktopBackground\shell",
                    "Masaüstü / Arka Plan",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\DesktopBackground\shellex\ContextMenuHandlers",
                    "Masaüstü / Arka Plan",
                    "Uzantı",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Folder\shell",
                    "Tüm Klasörler",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Folder\shellex\ContextMenuHandlers",
                    "Tüm Klasörler",
                    "Uzantı",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Drive\shell",
                    "Sürücüler",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\Drive\shellex\ContextMenuHandlers",
                    "Sürücüler",
                    "Uzantı",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\AllFilesystemObjects\shell",
                    "Tüm Dosya Sistemi",
                    "Komut",
                ),
                (
                    "HKCU",
                    &hkcu,
                    r"Software\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers",
                    "Tüm Dosya Sistemi",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\*\shell",
                    "Dosyalar",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
                    "Dosyalar",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Directory\shell",
                    "Klasörler",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers",
                    "Klasörler",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Directory\Background\shell",
                    "Masaüstü / Arka Plan",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers",
                    "Masaüstü / Arka Plan",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\DesktopBackground\shell",
                    "Masaüstü / Arka Plan",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\DesktopBackground\shellex\ContextMenuHandlers",
                    "Masaüstü / Arka Plan",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Folder\shell",
                    "Tüm Klasörler",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers",
                    "Tüm Klasörler",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Drive\shell",
                    "Sürücüler",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\Drive\shellex\ContextMenuHandlers",
                    "Sürücüler",
                    "Uzantı",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\AllFilesystemObjects\shell",
                    "Tüm Dosya Sistemi",
                    "Komut",
                ),
                (
                    "HKLM",
                    &hklm,
                    r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers",
                    "Tüm Dosya Sistemi",
                    "Uzantı",
                ),
            ];

            let mut items = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for &(hive, root, sub, scope, entry_type) in specs {
                let Ok(parent) = root.open_subkey_with_flags(sub, KEY_READ) else {
                    continue;
                };
                for name in parent.enum_keys().flatten() {
                    let trimmed = name.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let full_key = format!(r"{hive}\{sub}\{trimmed}");
                    let dedup_key = format!("{scope}|{entry_type}|{trimmed}").to_lowercase();
                    if seen.contains(&dedup_key) {
                        continue;
                    }
                    let Ok(sub_key) = parent.open_subkey_with_flags(&name, KEY_READ) else {
                        continue;
                    };
                    let mut display_name = trimmed.to_string();
                    let (command, enabled): (String, bool) = if entry_type == "Komut" {
                        let mui: String = sub_key.get_value("MUIVerb").unwrap_or_default();
                        let def: String = sub_key.get_value("").unwrap_or_default();
                        if !mui.is_empty() && !mui.starts_with('@') {
                            display_name = mui;
                        } else if !def.is_empty() && !def.starts_with('@') {
                            display_name = def;
                        }
                        let is_enabled = sub_key.get_raw_value("LegacyDisable").is_err()
                            && sub_key.get_raw_value("ProgrammaticAccessOnly").is_err();
                        let cmd_str = sub_key
                            .open_subkey_with_flags("command", KEY_READ)
                            .ok()
                            .and_then(|ck| ck.get_value("").ok())
                            .unwrap_or_default();
                        (cmd_str, is_enabled)
                    } else {
                        let mut guid: String = sub_key.get_value("").unwrap_or_default();
                        if guid.trim().is_empty()
                            && (trimmed.starts_with('{') || trimmed.starts_with("-{"))
                        {
                            guid = trimmed.to_string();
                        }
                        let guid_trim = guid.trim();
                        let disabled_by_dash = guid_trim.starts_with("-{");
                        let clean_guid = guid_trim.trim_start_matches('-');
                        if clean_guid.starts_with("{00000000-") {
                            continue;
                        }
                        let is_blocked = blocked_guids.contains(&clean_guid.to_ascii_lowercase());
                        let resolved = resolve_clsid(clean_guid);
                        let cmd_str = if resolved.is_empty() {
                            clean_guid.to_string()
                        } else {
                            resolved
                        };
                        (cmd_str, !disabled_by_dash && !is_blocked)
                    };
                    seen.insert(dedup_key);
                    items.push(ContextMenuItem {
                        id: full_key.clone(),
                        name: display_name,
                        key_path: full_key,
                        command,
                        enabled,
                        scope: scope.to_string(),
                        entry_type: entry_type.to_string(),
                        hive: hive.to_string(),
                    });
                }
            }
            items.sort_by(|a, b| a.scope.cmp(&b.scope).then_with(|| a.name.cmp(&b.name)));
            items
        })
        .await
        .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub async fn get_tools_overview_cancellable(
    threshold_mb: u64,
    cancel: Arc<AtomicBool>,
) -> ToolsOverview {
    let (autorun, dupes, reg_issues, large, browser_bytes, ctx) = tokio::join!(
        list_autorun_items(),
        scan_duplicates_cancellable(Arc::clone(&cancel)),
        scan_registry_issues(),
        scan_large_files_cancellable(threshold_mb, None, Arc::clone(&cancel)),
        scan_browser_traces_bytes(),
        list_context_menu_items(),
    );

    ToolsOverview {
        startup_count: autorun.len(),
        duplicate_bytes: dupes.reclaimable_bytes,
        registry_issues: reg_issues.len(),
        large_files_count: large.items.len(),
        large_file_threshold_mb: threshold_mb,
        browser_traces_bytes: browser_bytes,
        context_menu_count: ctx.len(),
    }
}

pub async fn get_tools_overview(threshold_mb: u64) -> ToolsOverview {
    get_tools_overview_cancellable(threshold_mb, Arc::new(AtomicBool::new(false))).await
}
