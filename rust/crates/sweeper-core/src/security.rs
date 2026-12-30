//! Security & confinement helpers for filesystem operations, filename sanitization,
//! browser login/session protection, and GitHub Releases URL validation.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use subtle::ConstantTimeEq;
use url::Url;

use crate::error::{Result, SweeperError};

static ACTIVE_CRITICAL_OPS: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` if any destructive or background operation is currently active.
pub fn has_active_critical_ops() -> bool {
    ACTIVE_CRITICAL_OPS.load(Ordering::SeqCst) > 0
}

/// Returns the current number of active critical operations.
pub fn active_critical_ops_count() -> usize {
    ACTIVE_CRITICAL_OPS.load(Ordering::SeqCst)
}

/// Process-wide RAII guard tracking active destructive/background operations.
pub struct CriticalOpGuard;

impl CriticalOpGuard {
    pub fn enter() -> Self {
        ACTIVE_CRITICAL_OPS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for CriticalOpGuard {
    fn drop(&mut self) {
        ACTIVE_CRITICAL_OPS.fetch_sub(1, Ordering::SeqCst);
    }
}

const MAX_PATH_LENGTH: usize = 512;
const MAX_FILENAME_LENGTH: usize = 80;

const ALLOWED_GITHUB_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

const PROTECTED_BROWSER_FILENAMES: &[&str] = &[
    "login data",
    "login data-journal",
    "login data for account",
    "login data for account-journal",
    "cookies",
    "cookies-journal",
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "cookies.sqlite-shm",
    "web data",
    "web data-journal",
    "history",
    "history-journal",
    "visited links",
    "bookmarks",
    "bookmarks.bak",
    "favicons",
    "favicons-journal",
    "local state",
    "preferences",
    "secure preferences",
    "current session",
    "current tabs",
    "last session",
    "last tabs",
    "top sites",
    "top sites-journal",
    "shortcuts",
    "shortcuts-journal",
    "affiliation database",
    "affiliation database-journal",
    "account capabilities",
    "trust tokens",
    "trust tokens-journal",
    "network persistent state",
    "transportsecurity",
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "key3.db",
    "cert9.db",
    "cert8.db",
    "places.sqlite",
    "places.sqlite-wal",
    "places.sqlite-shm",
    "formhistory.sqlite",
    "signons.sqlite",
    "permissions.sqlite",
    "prefs.js",
    "sessionstore.jsonlz4",
    "recovery.jsonlz4",
    "recovery.baklz4",
    "previous.jsonlz4",
    "handlers.json",
    "extensions.json",
    "cookies.txt",
    "credentials.db",
    "passkeys",
];

const PROTECTED_BROWSER_DIR_SEGMENTS: &[&str] = &[
    "indexeddb",
    "local storage",
    "session storage",
    "databases",
    "extensions",
    "local extension settings",
    "sync extension settings",
    "managed extension settings",
    "sync data",
    "sessions",
    "sessionstore-backups",
    "sharedstorage",
    "shared dictionary",
    "webstorage",
    "file system",
    "service worker",
    "blob_storage",
    "platform notifications",
    "gcm store",
    "autofill",
    "password",
    "passwords",
    "credentials",
    "accounts",
    "wallet",
    "storage",
];

const ALLOWED_BROWSER_CACHE_DIR_SEGMENTS: &[&str] = &[
    "cache",
    "cache_data",
    "code cache",
    "gpucache",
    "dawncache",
    "dawngraphitecache",
    "dawnwebgpucache",
    "shader cache",
    "cache2",
];

/// Strips Windows extended-length path prefix (`\\?\`) so canonicalized paths compare
/// consistently with standard paths.
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw
        .get(..8)
        .map(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"))
        .unwrap_or(false)
    {
        if let Some(stripped) = raw.get(8..) {
            return PathBuf::from(format!(r"\\{stripped}"));
        }
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

/// Lexically normalizes a path (resolving `.` and `..` without touching the filesystem).
/// If relative, joins against the current working directory.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let clean = strip_windows_verbatim_prefix(&joined);
    let mut out = PathBuf::new();

    for comp in clean.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop normal segments; never escape past root/prefix.
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn path_to_comparable_string(path: &Path) -> String {
    let norm = normalize_lexical(path);
    let mut s = norm.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        s = s.to_lowercase();
    }
    s
}

/// Verifies that `target_path` resolves strictly inside `base_dir`.
/// Sibling prefixes (e.g. `/tmp/sandbox-evil` vs `/tmp/sandbox`) and equal paths are rejected.
pub fn is_path_confined(base_dir: &Path, target_path: &Path) -> bool {
    if base_dir.as_os_str().is_empty() || target_path.as_os_str().is_empty() {
        return false;
    }
    let base = path_to_comparable_string(base_dir);
    let target = path_to_comparable_string(target_path);
    let base_with_sep = if base.ends_with('/') {
        base
    } else {
        format!("{base}/")
    };
    target.starts_with(&base_with_sep) && target.len() > base_with_sep.len()
}

/// Returns the first root in `allowed_roots` that strictly confines `target_path`.
pub fn find_confining_root<'a>(
    allowed_roots: &'a [PathBuf],
    target_path: &Path,
) -> Option<&'a Path> {
    allowed_roots
        .iter()
        .find(|root| is_path_confined(root, target_path))
        .map(PathBuf::as_path)
}

/// Resolves a relative path inside `base_dir` and verifies confinement.
pub fn resolve_confined_path(base_dir: &Path, relative_path: &str) -> Result<PathBuf> {
    if relative_path.trim().is_empty() {
        return Err(SweeperError::InvalidInput(
            "Path must be a non-empty string.".into(),
        ));
    }
    if relative_path.contains('\0') {
        return Err(SweeperError::SecurityViolation(
            "Null bytes are not permitted in file paths.".into(),
        ));
    }
    if relative_path.len() > MAX_PATH_LENGTH {
        return Err(SweeperError::InvalidInput(
            "File path exceeds maximum permitted length.".into(),
        ));
    }

    let candidate = base_dir.join(relative_path);
    let resolved = normalize_lexical(&candidate);
    if !is_path_confined(base_dir, &resolved) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: resolved path escapes allowed root directory.".into(),
        ));
    }
    Ok(resolved)
}

/// Sanitizes a user-supplied file name into a strict single-segment basename.
/// Blocks path separators, traversal tokens (`.`, `..`), null bytes, and leading dots.
pub fn sanitize_single_file_name(raw_name: &str, fallback_name: &str) -> String {
    let trimmed = raw_name.trim().replace('\0', "");
    if trimmed.is_empty() {
        return fallback_name.to_string();
    }

    let normalized = trimmed.replace('\\', "/");
    let base = normalized
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .unwrap_or("");
    if base.is_empty() {
        return fallback_name.to_string();
    }

    let filtered: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();

    let stripped = filtered.trim_start_matches('.');
    let truncated: String = if stripped.chars().count() > MAX_FILENAME_LENGTH {
        // Preserve installer/manifest extension when truncating long release asset names.
        if let Some((stem, ext)) = stripped.rsplit_once('.') {
            let ext_valid = !ext.is_empty()
                && ext.len() <= 10
                && ext.bytes().all(|b| b.is_ascii_alphanumeric());
            if ext_valid && !stem.is_empty() {
                let keep_ext = ext.len() + 1; // includes '.'
                let max_stem = MAX_FILENAME_LENGTH.saturating_sub(keep_ext);
                if max_stem > 0 {
                    let s: String = stem.chars().take(max_stem).collect();
                    format!("{s}.{ext}")
                } else {
                    stripped.chars().take(MAX_FILENAME_LENGTH).collect()
                }
            } else {
                stripped.chars().take(MAX_FILENAME_LENGTH).collect()
            }
        } else {
            stripped.chars().take(MAX_FILENAME_LENGTH).collect()
        }
    } else {
        stripped.to_string()
    };

    if truncated.is_empty() || truncated == "." || truncated == ".." || truncated.contains("..") {
        return fallback_name.to_string();
    }
    truncated
}

/// Returns `true` if `path` is a Windows Prefetch file (`C:\Windows\Prefetch\*.pf`).
pub fn is_safe_prefetch_file(path: &Path) -> bool {
    let norm = normalize_lexical(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_lowercase();
    let trimmed = norm.trim_end_matches('\\');
    let segments: Vec<&str> = trimmed
        .split('\\')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty())
        .collect();
    if segments.len() < 4 {
        return false;
    }
    let file = segments[segments.len() - 1];
    segments[segments.len() - 3] == "windows"
        && segments[segments.len() - 2] == "prefetch"
        && file.ends_with(".pf")
        && !file.contains("..")
}

/// Returns `true` if `path` points to an extension's own data directory for `ext_id`.
pub fn is_allowed_extension_data_path(path: &Path, ext_id: &str) -> bool {
    let ext_low = ext_id.trim().to_ascii_lowercase();
    if ext_low.is_empty()
        || ext_low.contains('/')
        || ext_low.contains('\\')
        || ext_low.contains("..")
        || ext_low.contains('\0')
    {
        return false;
    }
    let norm = strip_windows_verbatim_prefix(&normalize_lexical(path))
        .to_string_lossy()
        .replace('\\', "/")
        .to_lowercase();
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() < 2 {
        return false;
    }
    let is_browser_profile = norm.contains("/user data/")
        || norm.contains("/opera stable/")
        || norm.contains("/opera gx stable/")
        || norm.contains("/mozilla/firefox/profiles/");
    if !is_browser_profile {
        return false;
    }
    // Never allow core profile DBs/bookmarks/cookies even with ext_id.
    if let Some(&last) = segs.last() {
        if PROTECTED_BROWSER_FILENAMES.contains(&last) {
            return false;
        }
    }
    const EXT_PARENTS: &[&str] = &[
        "extensions",
        "local extension settings",
        "sync extension settings",
        "managed extension settings",
        "browser-extension-data",
    ];
    for i in 0..segs.len().saturating_sub(1) {
        if EXT_PARENTS.contains(&segs[i]) && segs[i + 1] == ext_low {
            return true;
        }
        if segs[i] == "indexeddb" {
            let pfx = format!("chrome-extension_{ext_low}_");
            if segs[i + 1].starts_with(&pfx) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `target_path` points to sensitive browser login, cookie, session,
/// history, bookmark, autofill, extension, or storage data that must NEVER be touched.
pub fn is_protected_browser_data_path(target_path: &str) -> bool {
    if target_path.trim().is_empty() || target_path.contains('\0') {
        return true;
    }

    let lexical = normalize_lexical(Path::new(target_path));
    let raw_norm = lexical.to_string_lossy().replace('\\', "/").to_lowercase();
    let segments: Vec<&str> = raw_norm
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return true;
    }

    let file_name = segments[segments.len() - 1];
    let dir_segments = &segments[..segments.len() - 1];

    if PROTECTED_BROWSER_FILENAMES.contains(&file_name) {
        return true;
    }

    if file_name.starts_with("login data")
        || file_name.starts_with("cookies.")
        || file_name.starts_with("cookies-")
        || file_name.starts_with("web data")
        || file_name.starts_with("logins.json")
        || file_name.starts_with("sessionstore")
        || file_name.starts_with("key4.db")
        || file_name.starts_with("key3.db")
        || file_name.starts_with("places.sqlite")
    {
        return true;
    }

    if dir_segments
        .iter()
        .any(|seg| PROTECTED_BROWSER_DIR_SEGMENTS.contains(seg))
    {
        return true;
    }

    let normalized_clean = format!("/{}/", segments.join("/"));
    let is_browser_profile_path = normalized_clean.contains("/user data/")
        || normalized_clean.contains("/opera stable/")
        || normalized_clean.contains("/opera gx stable/")
        || normalized_clean.contains("/mozilla/firefox/profiles/");

    if is_browser_profile_path {
        if PROTECTED_BROWSER_DIR_SEGMENTS.contains(&file_name) {
            return true;
        }
        let marker_index = segments.iter().position(|s| {
            matches!(
                *s,
                "user data" | "opera stable" | "opera gx stable" | "profiles"
            )
        });
        let tail_dirs = match marker_index {
            Some(idx) if idx < dir_segments.len() => &dir_segments[idx + 1..],
            _ => dir_segments,
        };
        let inside_safe_cache = tail_dirs
            .iter()
            .any(|seg| ALLOWED_BROWSER_CACHE_DIR_SEGMENTS.contains(seg));
        if !inside_safe_cache || dir_segments.contains(&"network") {
            return true;
        }
    }

    false
}

/// Options for [`validate_and_canonicalize_destructive_path`].
pub struct DestructivePathCheck<'a> {
    pub target_name: &'a str,
    pub target_id: &'a str,
    pub expect_dir: Option<bool>,
    pub allow_prefetch_file: bool,
    pub allow_extension_id: Option<&'a str>,
}

/// Unified security wall for destructive file/folder operations (`clean_leftovers`,
/// force uninstall, `bridge_delete_path`). Validates UNC/network/subst/reparse/offline,
/// canonicalizes, checks browser/launcher/system/profile guards on the real target,
/// and returns the verified canonical path so callers avoid TOCTOU races.
pub async fn validate_and_canonicalize_destructive_path(
    raw_path: &Path,
    opts: DestructivePathCheck<'_>,
) -> Result<(PathBuf, std::fs::Metadata)> {
    let raw_str = raw_path.to_string_lossy();
    if raw_str.trim().is_empty()
        || raw_str.contains('\0')
        || raw_str.chars().any(|c| c.is_control())
    {
        return Err(SweeperError::SecurityViolation(
            "Geçersiz veya kontrol karakteri içeren yol reddedildi.".into(),
        ));
    }

    let lexical = normalize_lexical(raw_path);
    if crate::windows_system::is_unc_or_network_path(raw_path)
        || crate::windows_system::is_unc_or_network_path(&lexical)
    {
        return Err(SweeperError::SecurityViolation(
            "Ağ veya UNC yolları üzerinde silme işlemi reddedildi.".into(),
        ));
    }

    let subst_resolved = crate::windows_system::resolve_subst_path(&lexical)
        .map_err(SweeperError::SecurityViolation)?;
    if crate::windows_system::is_unc_or_network_path(&subst_resolved) {
        return Err(SweeperError::SecurityViolation(
            "Ağ paylaşımına yönlenen sanal sürücü reddedildi.".into(),
        ));
    }

    if crate::programs::has_reparse_ancestor(&lexical)
        || crate::windows_system::is_path_reparse_or_offline(&lexical)
    {
        return Err(SweeperError::SecurityViolation(
            "Symlink, junction veya çevrimdışı hedef reddedildi.".into(),
        ));
    }
    if subst_resolved != lexical
        && (crate::programs::has_reparse_ancestor(&subst_resolved)
            || crate::windows_system::is_path_reparse_or_offline(&subst_resolved))
    {
        return Err(SweeperError::SecurityViolation(
            "Sanal sürücü hedefinde reparse veya çevrimdışı düğüm tespit edildi.".into(),
        ));
    }

    let meta = tokio::fs::symlink_metadata(&lexical).await?;
    if meta.file_type().is_symlink() {
        return Err(SweeperError::SecurityViolation(
            "Sembolik bağlar güvenlik nedeniyle reddedildi.".into(),
        ));
    }
    if let Some(want_dir) = opts.expect_dir {
        if want_dir && !meta.is_dir() {
            return Err(SweeperError::SecurityViolation(
                "Hedefin bir klasör olması bekleniyordu.".into(),
            ));
        }
        if !want_dir && !meta.is_file() {
            return Err(SweeperError::SecurityViolation(
                "Hedefin normal bir dosya olması bekleniyordu.".into(),
            ));
        }
    }

    let canon = tokio::fs::canonicalize(&lexical).await?;
    let clean_real = strip_windows_verbatim_prefix(&canon);
    if crate::windows_system::is_unc_or_network_path(&clean_real) {
        return Err(SweeperError::SecurityViolation(
            "Gerçek hedef bir ağ/UNC yoluna çözülüyor.".into(),
        ));
    }
    let effective_real = crate::windows_system::resolve_subst_path(&clean_real)
        .map_err(SweeperError::SecurityViolation)?;
    if crate::windows_system::is_unc_or_network_path(&effective_real)
        || crate::programs::has_reparse_ancestor(&effective_real)
        || crate::windows_system::is_path_reparse_or_offline(&effective_real)
    {
        return Err(SweeperError::SecurityViolation(
            "Gerçek hedef korumalı veya geçersiz bir konuma çözülüyor.".into(),
        ));
    }

    let real_str = effective_real.to_string_lossy().into_owned();
    if crate::programs::is_protected_launcher_path(
        &effective_real,
        opts.target_name,
        opts.target_id,
    ) {
        return Err(SweeperError::SecurityViolation(
            "Korumalı oyun başlatıcısı yolu reddedildi.".into(),
        ));
    }
    if is_protected_browser_data_path(&real_str) {
        let ext_ok = opts
            .allow_extension_id
            .map(|id| is_allowed_extension_data_path(&effective_real, id))
            .unwrap_or(false);
        if !ext_ok {
            return Err(SweeperError::ProtectedBrowserData(real_str));
        }
    }

    if meta.is_dir() {
        if !crate::programs::is_safe_force_uninstall_dir(&effective_real) {
            return Err(SweeperError::SecurityViolation(
                "Korumalı sistem veya kullanıcı dizini silme girişimi reddedildi.".into(),
            ));
        }
    } else {
        let ok_file = (opts.allow_prefetch_file && is_safe_prefetch_file(&effective_real))
            || crate::programs::is_safe_target_file_path(&effective_real);
        if !ok_file {
            return Err(SweeperError::SecurityViolation(
                "Korumalı sistem veya profil dosyası silme girişimi reddedildi.".into(),
            ));
        }
    }

    Ok((effective_real, meta))
}

/// Validates a junk-file target strictly confined inside an explicit allowlisted
/// directory returned by `sandbox::get_target_directory_paths(target)`.
/// Unlike [`assert_safe_regular_file`], this permits files inside Windows junk
/// roots (`C:\Windows\Temp`, `SoftwareDistribution\Download`, `Prefetch`, `Minidump`)
/// while enforcing strict root confinement, non-reparse/non-symlink checks,
/// UNC/`subst` resolution, and browser/launcher/critical-file protection.
pub async fn assert_safe_junk_target_file(
    confining_root: &Path,
    target_path: &Path,
) -> Result<PathBuf> {
    if crate::windows_system::is_unc_or_network_path(confining_root)
        || crate::windows_system::is_unc_or_network_path(target_path)
    {
        return Err(SweeperError::SecurityViolation(
            "Ağ yolları temizlik kapsamı dışındadır.".into(),
        ));
    }
    let root_subst = crate::windows_system::resolve_subst_path(confining_root)
        .map_err(SweeperError::SecurityViolation)?;
    let target_subst = crate::windows_system::resolve_subst_path(target_path)
        .map_err(SweeperError::SecurityViolation)?;
    if crate::windows_system::is_unc_or_network_path(&root_subst)
        || crate::windows_system::is_unc_or_network_path(&target_subst)
    {
        return Err(SweeperError::SecurityViolation(
            "Ağ paylaşımına yönlenen sanal sürücü reddedildi.".into(),
        ));
    }

    if !is_path_confined(confining_root, target_path) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: target path is outside allowed junk root.".into(),
        ));
    }
    let target_str = target_path.to_string_lossy();
    if is_protected_browser_data_path(&target_str) {
        return Err(SweeperError::ProtectedBrowserData(target_str.into_owned()));
    }

    let meta = tokio::fs::symlink_metadata(target_path).await?;
    if meta.file_type().is_symlink()
        || crate::windows_system::is_path_reparse_or_offline(target_path)
    {
        return Err(SweeperError::SecurityViolation(
            "Symbolic links, junctions, and offline files are refused.".into(),
        ));
    }
    if !meta.is_file() {
        return Err(SweeperError::SecurityViolation(
            "Target must be a regular file.".into(),
        ));
    }
    if crate::programs::has_reparse_ancestor(target_path)
        || crate::programs::has_reparse_ancestor(confining_root)
    {
        return Err(SweeperError::SecurityViolation(
            "Access denied: an ancestor directory is a junction or symlink.".into(),
        ));
    }

    let real_base = strip_windows_verbatim_prefix(&tokio::fs::canonicalize(confining_root).await?);
    let real_target = strip_windows_verbatim_prefix(&tokio::fs::canonicalize(target_path).await?);
    let eff_base = crate::windows_system::resolve_subst_path(&real_base)
        .map_err(SweeperError::SecurityViolation)?;
    let eff_target = crate::windows_system::resolve_subst_path(&real_target)
        .map_err(SweeperError::SecurityViolation)?;

    if !is_path_confined(&eff_base, &eff_target) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: canonical path escapes allowed junk root.".into(),
        ));
    }

    let eff_str = eff_target.to_string_lossy().into_owned();
    if is_protected_browser_data_path(&eff_str) {
        return Err(SweeperError::ProtectedBrowserData(eff_str));
    }
    if crate::programs::is_protected_launcher_path(&eff_target, "", "") {
        return Err(SweeperError::SecurityViolation(
            "Access denied: canonical junk target is a protected launcher path.".into(),
        ));
    }
    if crate::programs::is_critical_profile_or_boot_file(&eff_target) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: canonical target is a critical system/profile file.".into(),
        ));
    }
    Ok(eff_target)
}

/// Verifies via symlink-free metadata & canonicalization that `target_path` is a regular file
/// strictly inside `base_dir` and is not protected browser login/session data.
pub async fn assert_safe_regular_file(base_dir: &Path, target_path: &Path) -> Result<()> {
    if crate::windows_system::is_unc_or_network_path(base_dir)
        || crate::windows_system::is_unc_or_network_path(target_path)
    {
        return Err(SweeperError::SecurityViolation(
            "Access denied: network paths are not permitted.".into(),
        ));
    }
    if !is_path_confined(base_dir, target_path) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: target path is outside allowed boundary.".into(),
        ));
    }
    let target_str = target_path.to_string_lossy();
    if is_protected_browser_data_path(&target_str) {
        return Err(SweeperError::ProtectedBrowserData(target_str.into_owned()));
    }

    let meta = tokio::fs::symlink_metadata(target_path).await?;
    if meta.file_type().is_symlink()
        || crate::windows_system::is_path_reparse_or_offline(target_path)
    {
        return Err(SweeperError::SecurityViolation(
            "Symbolic links are refused for security.".into(),
        ));
    }
    if !meta.is_file() {
        return Err(SweeperError::SecurityViolation(
            "Target must be a regular file.".into(),
        ));
    }
    if crate::programs::has_reparse_ancestor(target_path) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: an ancestor directory is a junction or symlink.".into(),
        ));
    }

    let real_base = strip_windows_verbatim_prefix(&tokio::fs::canonicalize(base_dir).await?);
    let real_target = strip_windows_verbatim_prefix(&tokio::fs::canonicalize(target_path).await?);
    let eff_base = crate::windows_system::resolve_subst_path(&real_base)
        .map_err(SweeperError::SecurityViolation)?;
    let eff_target = crate::windows_system::resolve_subst_path(&real_target)
        .map_err(SweeperError::SecurityViolation)?;
    if !is_path_confined(&eff_base, &eff_target) {
        return Err(SweeperError::SecurityViolation(
            "Access denied: canonical path escapes allowed boundary.".into(),
        ));
    }

    let real_target_str = eff_target.to_string_lossy().into_owned();
    if is_protected_browser_data_path(&real_target_str) {
        return Err(SweeperError::ProtectedBrowserData(real_target_str));
    }
    if !crate::programs::is_safe_target_file_path(&eff_target)
        || crate::programs::is_protected_launcher_path(&eff_target, "", "")
    {
        return Err(SweeperError::SecurityViolation(
            "Access denied: canonical target resolves to a protected system or launcher path."
                .into(),
        ));
    }
    Ok(())
}

/// Validates an internal record identifier (e.g., schedule ID).
pub fn is_valid_record_id(id: &str) -> bool {
    let len = id.len();
    (3..=64).contains(&len)
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates GitHub repository owner or repo name segment to prevent SSRF or path injection.
pub fn is_valid_github_segment(segment: &str) -> bool {
    let len = segment.len();
    if !(1..=100).contains(&len) || segment == "." || segment == ".." || segment.contains("..") {
        return false;
    }
    segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates that a release or asset URL belongs strictly to HTTPS on official GitHub hosts.
pub fn sanitize_github_release_url(url_candidate: &str) -> Option<String> {
    let parsed = Url::parse(url_candidate).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_lowercase();
    if !ALLOWED_GITHUB_DOWNLOAD_HOSTS.contains(&host.as_str()) {
        return None;
    }
    Some(parsed.to_string())
}

/// Constant-time token comparison to prevent timing side-channels.
pub fn constant_time_token_match(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Reason a candidate target path was rejected by strict validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRejectReason {
    Empty,
    NullByte,
    Relative,
    DriveRelative,
    UncOrNetwork,
    DevicePath,
    AlternateDataStream,
    Traversal,
    UnexpandedEnvVar,
    AmbiguousShortName,
    TrailingDotOrSpace,
    InvalidVerbatim,
}

/// Strictly validates a Windows/local absolute target path without touching the filesystem.
/// Rejects relative, drive-relative (`C:foo`), UNC, device (`\\.\`), ADS, NUL, `..`,
/// unexpanded `%VAR%`, ambiguous 8.3 short names (`~1`..`~9`), and trailing dot/space.
pub fn validate_safe_target_path(raw: &str) -> std::result::Result<PathBuf, PathRejectReason> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(PathRejectReason::Empty);
    }
    if raw.contains('\0') {
        return Err(PathRejectReason::NullByte);
    }
    if raw.contains('%') {
        let mut chars = raw.split('%').skip(1);
        if let Some(first) = chars.next() {
            if !first.is_empty() && raw.matches('%').count() >= 2 {
                return Err(PathRejectReason::UnexpandedEnvVar);
            }
        }
    }
    if raw.ends_with(' ') || raw.ends_with('.') {
        return Err(PathRejectReason::TrailingDotOrSpace);
    }
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with("//./") {
        return Err(PathRejectReason::DevicePath);
    }
    let is_verbatim_unc = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"));
    if is_verbatim_unc {
        return Err(PathRejectReason::UncOrNetwork);
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        // Accept verbatim long path only if it wraps a drive-letter absolute path.
        let bytes = rest.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || (bytes[2] != b'\\' && bytes[2] != b'/')
        {
            return Err(PathRejectReason::InvalidVerbatim);
        }
        rest
    } else {
        trimmed
    };

    if candidate.starts_with(r"\\") || candidate.starts_with("//") {
        return Err(PathRejectReason::UncOrNetwork);
    }

    let bytes = candidate.as_bytes();
    if cfg!(windows) {
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            if bytes.len() < 3 || (bytes[2] != b'\\' && bytes[2] != b'/') {
                return Err(PathRejectReason::DriveRelative);
            }
            // Any colon after the drive prefix indicates an NTFS Alternate Data Stream (ADS).
            if candidate.get(2..).is_some_and(|tail| tail.contains(':')) {
                return Err(PathRejectReason::AlternateDataStream);
            }
        } else {
            return Err(PathRejectReason::Relative);
        }
    } else if !candidate.starts_with('/') {
        return Err(PathRejectReason::Relative);
    }

    let sep_norm = candidate.replace('/', "\\");
    let body = if cfg!(windows) {
        sep_norm.get(3..).unwrap_or("")
    } else {
        sep_norm.trim_start_matches('\\')
    };

    for seg in body.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err(PathRejectReason::Traversal);
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(PathRejectReason::TrailingDotOrSpace);
        }
        if seg.contains('~') && is_ambiguous_short_name_segment(seg) {
            return Err(PathRejectReason::AmbiguousShortName);
        }
    }

    Ok(PathBuf::from(sep_norm))
}

fn is_ambiguous_short_name_segment(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or(seg);
    if let Some((_, suffix)) = base.rsplit_once('~') {
        !suffix.is_empty() && suffix.len() <= 4 && suffix.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

/// Returns `true` if a registry key path targets a protected Windows system hive/tree
/// where direct writes are strictly forbidden (hive roots, `SOFTWARE`, `SOFTWARE\Classes`,
/// `SAM`, `SECURITY`, `HARDWARE`, `BCD`, `SYSTEM`, `Policies`, `Winlogon`, `Installer`,
/// COM trees, `UserChoice`, `SharedDLLs`, `Microsoft`/`Windows` system trees).
/// Narrow third-party policy allowlist exceptions are evaluated exclusively in `registry::policy`.
pub fn is_protected_registry_write_subkey(subkey: &str) -> bool {
    let norm = subkey
        .trim()
        .trim_matches('\\')
        .replace('/', "\\")
        .to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    const FORBIDDEN_EXACT: &[&str] = &[
        "software",
        "software\\classes",
        "software\\wow6432node",
        "software\\wow6432node\\classes",
        "software\\microsoft",
        "software\\wow6432node\\microsoft",
    ];
    if FORBIDDEN_EXACT.contains(&norm.as_str()) {
        return true;
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "sam",
        "security",
        "hardware",
        "bcd",
        "system",
        "software\\policies",
        "software\\wow6432node\\policies",
        "software\\classes\\clsid",
        "software\\classes\\appid",
        "software\\classes\\interface",
        "software\\classes\\typelib",
        "software\\classes\\installer",
        "software\\classes\\wow6432node\\clsid",
        "software\\classes\\wow6432node\\appid",
        "software\\classes\\wow6432node\\interface",
        "software\\classes\\wow6432node\\typelib",
        "software\\classes\\wow6432node\\installer",
        "software\\microsoft\\windows nt\\currentversion\\winlogon",
        "software\\wow6432node\\microsoft\\windows nt\\currentversion\\winlogon",
        "software\\microsoft\\windows\\currentversion\\policies",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\policies",
        "software\\microsoft\\windows\\currentversion\\installer",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\installer",
        "software\\microsoft\\windows\\currentversion\\shareddlls",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\shareddlls",
    ];
    for prefix in FORBIDDEN_PREFIXES {
        if norm == *prefix || norm.starts_with(&format!("{prefix}\\")) {
            return true;
        }
    }
    // Block FileExts\...\UserChoice everywhere.
    norm.contains("\\userchoice") || norm.ends_with("userchoice")
}

/// Component-boundary relationship between two normalized paths (`App` never matches `App2`).
pub fn paths_share_component_boundary(
    parent: &Path,
    candidate: &Path,
    case_sensitive: bool,
) -> bool {
    let norm_p = normalize_lexical(parent)
        .to_string_lossy()
        .replace('/', "\\");
    let norm_c = normalize_lexical(candidate)
        .to_string_lossy()
        .replace('/', "\\");
    let (p, c) = if case_sensitive {
        (
            norm_p.trim_end_matches('\\').to_string(),
            norm_c.trim_end_matches('\\').to_string(),
        )
    } else {
        (
            norm_p.trim_end_matches('\\').to_ascii_lowercase(),
            norm_c.trim_end_matches('\\').to_ascii_lowercase(),
        )
    };
    if p.len() <= 3 || c.len() <= 3 {
        return false;
    }
    c == p || c.starts_with(&format!("{p}\\")) || p.starts_with(&format!("{c}\\"))
}

/// Parses a command string strictly into its direct executable path (rejecting
/// `cmd /c`, `powershell`/`pwsh`, `rundll32`, `msiexec`, unquoted ambiguous commands,
/// and argument-only references).
pub fn parse_direct_exe_command(raw_cmd: &str) -> Option<(String, String)> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let (exe, rest) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end_quote = after_quote.find('"')?;
        let exe_part = after_quote.get(..end_quote)?.trim();
        let tail = after_quote.get(end_quote + 1..)?.trim();
        (exe_part, tail)
    } else {
        // Reject unquoted paths containing spaces before `.exe` unless the command itself is a clean single path.
        let lower = trimmed.to_ascii_lowercase();
        let exe_idx = lower.find(".exe")?;
        let candidate = trimmed.get(..exe_idx + 4)?.trim();
        let tail = trimmed.get(exe_idx + 4..)?.trim();
        if candidate.contains(' ') {
            return None;
        }
        (candidate, tail)
    };
    if !exe.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let file_name = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    if matches!(
        file_name.as_str(),
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "rundll32.exe"
            | "msiexec.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "regsvr32.exe"
    ) {
        return None;
    }
    validate_safe_target_path(exe).ok()?;
    Some((exe.to_string(), rest.to_string()))
}
