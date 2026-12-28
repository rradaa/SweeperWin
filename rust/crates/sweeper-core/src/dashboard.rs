//! One-use manual cleanup. Only the in-memory preview supplies file paths.
use crate::sandbox::{get_target_directory_paths, sandbox_root, SCAN_TARGETS};
use crate::scanner::{browser_cache_entry, run_deep_scan, CleanupOutcome, DeepScanParams};
use crate::security::{assert_safe_junk_target_file, is_path_confined};
use crate::types::{CleanupCategoryResult, EnvironmentMode, JunkCategoryId, ScannedFileRecord};
use crate::windows_system::{current_process_rss_mb, get_environment_mode};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub struct Preview {
    pub scan_id: String,
    pub files: Vec<ScannedFileRecord>,
    stamps: Vec<Stamp>,
    created: Instant,
}

#[derive(PartialEq)]
struct Stamp {
    identity: (u64, u128),
    modified: SystemTime,
    size: u64,
}

fn open_entry(path: &Path) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // DELETE | FILE_READ_ATTRIBUTES, exclusive, never follow a final link.
        options
            .access_mode(0x10080)
            .share_mode(0)
            .custom_flags(0x00200000);
    }
    #[cfg(not(windows))]
    options.read(true);
    options.open(path).ok()
}

fn stamp(file: &std::fs::File) -> Option<Stamp> {
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.permissions().readonly() {
        return None;
    }
    #[cfg(windows)]
    let identity = crate::tools::handle_identity(file, false)?;
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino() as u128)
    };
    Some(Stamp {
        identity,
        modified: meta.modified().ok()?,
        size: meta.len(),
    })
}

fn absolute(record: &ScannedFileRecord) -> PathBuf {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        PathBuf::from(&record.relative_path)
    } else {
        sandbox_root().join(&record.relative_path)
    }
}

fn remove_unchanged(path: &Path, expected: &Stamp) -> bool {
    let Some(file) = open_entry(path) else {
        return false;
    };
    if stamp(&file).as_ref() != Some(expected) {
        return false;
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetFileInformationByHandle(
                handle: *mut c_void,
                class: i32,
                data: *const c_void,
                size: u32,
            ) -> i32;
        }
        // FileDispositionInfo on the verified handle, without reopening the path.
        let delete: i32 = 1;
        unsafe {
            SetFileInformationByHandle(file.as_raw_handle(), 4, (&delete as *const i32).cast(), 4)
                != 0
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::remove_file(path).is_ok()
    }
}

impl Preview {
    pub async fn create(mut params: DeepScanParams) -> Option<Self> {
        params.unbounded_collection = true;
        let scan = run_deep_scan(params).await;
        if scan.truncated {
            return None;
        }
        tokio::task::spawn_blocking(move || {
            let settings = crate::settings::load_settings_sync();
            let mut seen = HashSet::new();
            let mut files = Vec::new();
            let mut stamps = Vec::new();
            for record in scan.files {
                let path = absolute(&record);
                if !seen.insert(record.relative_path.to_lowercase())
                    || crate::settings::is_path_excluded(&path.to_string_lossy(), &settings)
                    || crate::windows_system::has_reparse_ancestor_or_file(&path)
                {
                    continue;
                }
                let Some(info) = open_entry(&path).and_then(|f| stamp(&f)) else {
                    continue;
                };
                if info.size != record.size_bytes
                    || chrono::DateTime::<chrono::Utc>::from(info.modified)
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                        != record.modified_at
                {
                    continue;
                }
                stamps.push(info);
                files.push(record);
            }
            Self {
                scan_id: scan.scan_id,
                files,
                stamps,
                created: Instant::now(),
            }
        })
        .await
        .ok()
    }

    pub fn accepts(&self, id: &str, indexes: &[usize]) -> bool {
        self.scan_id == id
            && self.created.elapsed() < Duration::from_secs(900)
            && !indexes.is_empty()
            && indexes.len() <= self.files.len()
            && indexes.iter().all(|&i| i < self.files.len())
            && indexes.windows(2).all(|pair| pair[0] < pair[1])
    }

    pub async fn delete(self, indexes: &[usize]) -> Option<CleanupOutcome> {
        if !self.accepts(&self.scan_id, indexes) {
            return None;
        }
        let _guard = crate::CriticalOpGuard::enter();
        let start = Instant::now();
        let settings = crate::settings::load_settings_sync();
        let roots: HashMap<_, _> = SCAN_TARGETS
            .iter()
            .map(|t| (t.id, get_target_directory_paths(t)))
            .collect();
        let mut categories = HashMap::new();
        for &i in indexes {
            let record = &self.files[i];
            let id = record.category_id;
            let bucket = categories.entry(id).or_insert(CleanupCategoryResult {
                category_id: id,
                files_deleted: 0,
                bytes_freed: 0,
                errors: 0,
            });
            let path = absolute(record);
            let removed = async {
                let root = roots
                    .get(&id)?
                    .iter()
                    .find(|r| is_path_confined(r, &path))?;
                if id == JunkCategoryId::BrowserCache
                    && get_environment_mode() == EnvironmentMode::WindowsNative
                    && !browser_cache_entry(root, &path)
                {
                    return None;
                }
                let real = assert_safe_junk_target_file(root, &path).await.ok()?;
                if crate::settings::is_path_excluded(&real.to_string_lossy(), &settings) {
                    return None;
                }
                remove_unchanged(&real, &self.stamps[i]).then_some(())
            }
            .await;
            if removed.is_some() {
                bucket.files_deleted += 1;
                bucket.bytes_freed += record.size_bytes;
            } else {
                bucket.errors += 1;
            }
        }
        Some(CleanupOutcome {
            total_files_removed: categories.values().map(|c| c.files_deleted).sum(),
            total_bytes_freed: categories.values().map(|c| c.bytes_freed).sum(),
            errors_count: categories.values().map(|c| c.errors).sum(),
            categories: categories.into_values().collect(),
            duration_ms: start.elapsed().as_millis() as u64,
            peak_rss_mb: current_process_rss_mb(),
        })
    }
}
