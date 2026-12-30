//! GitHub Releases auto-updater and verified installer engine (`rradaa/SweeperWin`).

use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Local, Utc};
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::error::{Result, SweeperError};
use crate::schedule::compare_semver;
use crate::security::{
    active_critical_ops_count, constant_time_token_match, is_valid_github_segment,
    resolve_confined_path, sanitize_github_release_url, sanitize_single_file_name,
};
use crate::store::{
    AppStore, UpdaterPatch, APP_VERSION, OFFICIAL_GITHUB_OWNER, OFFICIAL_GITHUB_REPO,
};
use crate::types::{
    EnvironmentMode, UpdateAssetInfo, UpdateCheckResult, UpdateCheckStatus, UpdateInstallPhase,
    UpdateInstallStatus,
};
#[cfg(windows)]
use crate::windows_system::CREATE_NO_WINDOW;
use crate::windows_system::{
    create_exclusive_temp_file, detect_windows_elevation, file_link_count, get_environment_mode,
    get_persistent_data_dir, get_system_drive_root, harden_local_data_directory_sync,
    has_reparse_ancestor_or_file, is_path_reparse_or_offline, rename_atomic_windows_safe,
    resolve_system32_binary,
};

const MAX_UPDATE_BYTES: u64 = 250 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES: u64 = 256 * 1024;
const TOTAL_DOWNLOAD_TIMEOUT_SECS: u64 = 600;
const ALLOWED_INSTALLER_EXTS: &[&str] = &[".exe", ".msi", ".msix", ".zip"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerScope {
    Nsis,
    Msi,
}

/// Decodes `SHA256SUMS.txt` bytes supporting UTF-8, UTF-8 BOM (`0xEF 0xBB 0xBF`),
/// UTF-16LE BOM (`0xFF 0xFE`), and UTF-16BE BOM (`0xFE 0xFF`).
pub fn decode_sha256sums_bytes(bytes: &[u8]) -> Result<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(rest)
            .map(|s| s.to_string())
            .map_err(|_| {
                SweeperError::SecurityViolation("SHA256SUMS.txt geçerli UTF-8 değil.".into())
            });
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if !rest.len().is_multiple_of(2) {
            return Err(SweeperError::SecurityViolation(
                "SHA256SUMS.txt geçersiz UTF-16LE bayt uzunluğuna sahip.".into(),
            ));
        }
        let u16s: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        return String::from_utf16(&u16s).map_err(|_| {
            SweeperError::SecurityViolation("SHA256SUMS.txt geçerli UTF-16LE değil.".into())
        });
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if !rest.len().is_multiple_of(2) {
            return Err(SweeperError::SecurityViolation(
                "SHA256SUMS.txt geçersiz UTF-16BE bayt uzunluğuna sahip.".into(),
            ));
        }
        let u16s: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_be_bytes(pair))
            .collect();
        return String::from_utf16(&u16s).map_err(|_| {
            SweeperError::SecurityViolation("SHA256SUMS.txt geçerli UTF-16BE değil.".into())
        });
    }
    std::str::from_utf8(bytes)
        .map(|s| s.trim_start_matches('\u{FEFF}').to_string())
        .map_err(|_| SweeperError::SecurityViolation("SHA256SUMS.txt geçerli UTF-8 değil.".into()))
}

/// Extracts the expected lowercase 64-char SHA-256 hex digest for `asset_name` from a
/// standard `SHA256SUMS.txt` manifest (`<hash>  <filename>` or `<hash> *<filename>`).
pub fn parse_sha256sums_for_asset(manifest: &str, asset_name: &str) -> Option<String> {
    let target_base = asset_name
        .trim()
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(asset_name)
        .to_ascii_lowercase();
    if target_base.is_empty() {
        return None;
    }
    let manifest = manifest.trim_start_matches('\u{FEFF}');
    for line in manifest.lines() {
        let trimmed = line.trim().trim_start_matches('\u{FEFF}');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let (Some(h), Some(f)) = (parts.next(), parts.next()) else {
            continue;
        };
        let hash_raw = h.trim();
        let file_raw = f.trim().trim_start_matches('*').replace('\\', "/");
        let file_base = file_raw
            .rsplit('/')
            .next()
            .unwrap_or(&file_raw)
            .to_ascii_lowercase();
        if hash_raw.len() == 64
            && hash_raw.bytes().all(|b| b.is_ascii_hexdigit())
            && file_base == target_base
        {
            return Some(hash_raw.to_ascii_lowercase());
        }
    }
    None
}

/// Verifies `actual_sha256_hex` against `SHA256SUMS.txt` using constant-time comparison.
/// Rejects missing manifest entries or mismatched hashes.
pub fn verify_sha256_manifest(
    manifest: &str,
    asset_name: &str,
    actual_sha256_hex: &str,
) -> Result<()> {
    let expected = parse_sha256sums_for_asset(manifest, asset_name).ok_or_else(|| {
        SweeperError::SecurityViolation(format!(
            "SHA256SUMS.txt içinde '{asset_name}' için beklenen özet bulunamadı."
        ))
    })?;
    let actual_low = actual_sha256_hex.trim().to_ascii_lowercase();
    if !constant_time_token_match(&expected, &actual_low) {
        return Err(SweeperError::SecurityViolation(
            "İndirilen güncelleme paketinin SHA-256 özeti SHA256SUMS.txt ile eşleşmiyor.".into(),
        ));
    }
    Ok(())
}

/// Formats GitHub HTTP `403`/`429` rate-limit headers (`x-ratelimit-remaining`,
/// `x-ratelimit-reset`, `retry-after`) into a clear Turkish user-facing message.
pub fn format_github_rate_limit_message(
    status_code: u16,
    rate_remaining: Option<&str>,
    rate_reset_epoch: Option<&str>,
    retry_after_secs: Option<&str>,
) -> Option<String> {
    if status_code != 403 && status_code != 429 {
        return None;
    }

    let exhausted = rate_remaining.map(|v| v.trim() == "0").unwrap_or(false)
        || status_code == 429
        || retry_after_secs.is_some();

    if !exhausted {
        return None;
    }

    if let Some(secs_raw) = retry_after_secs {
        if let Ok(secs) = secs_raw.trim().parse::<u64>() {
            if secs >= 60 {
                let mins = secs.div_ceil(60);
                return Some(format!(
                    "GitHub API istek sınırı aşıldı (HTTP {status_code}). Lütfen yaklaşık {mins} dakika sonra tekrar deneyin."
                ));
            }
            return Some(format!(
                "GitHub API istek sınırı aşıldı (HTTP {status_code}). Lütfen {secs} saniye sonra tekrar deneyin."
            ));
        }
    }

    if let Some(epoch_raw) = rate_reset_epoch {
        if let Ok(epoch) = epoch_raw.trim().parse::<i64>() {
            if let Some(reset_utc) = DateTime::<Utc>::from_timestamp(epoch, 0) {
                let reset_local = reset_utc.with_timezone(&Local);
                let time_str = reset_local.format("%H:%M").to_string();
                let secs_left = (reset_utc - Utc::now()).num_seconds();
                if secs_left > 0 {
                    let mins_left = (secs_left as u64).div_ceil(60);
                    return Some(format!(
                        "GitHub API istek sınırı aşıldı (HTTP {status_code}). Sınır saat {time_str} civarında (yaklaşık {mins_left} dakika sonra) sıfırlanacak."
                    ));
                }
                return Some(format!(
                    "GitHub API istek sınırı aşıldı (HTTP {status_code}). Sınır sıfırlanma saati: {time_str}."
                ));
            }
        }
    }

    Some(format!(
        "GitHub API istek sınırı aşıldı (HTTP {status_code}). Lütfen bir süre sonra tekrar deneyin."
    ))
}

fn find_sha256sums_asset_url(assets: &[GitHubAssetPayload]) -> Option<String> {
    assets.iter().find_map(|a| {
        let name = a.name.as_deref()?.trim();
        if name.eq_ignore_ascii_case("SHA256SUMS.txt") {
            let url = a.browser_download_url.as_deref()?;
            sanitize_github_release_url(url)
        } else {
            None
        }
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitHubAssetPayload {
    pub name: Option<String>,
    pub size: Option<u64>,
    pub content_type: Option<String>,
    pub browser_download_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubReleasePayload {
    tag_name: Option<String>,
    name: Option<String>,
    published_at: Option<String>,
    body: Option<String>,
    html_url: Option<String>,
    #[allow(dead_code)]
    prerelease: Option<bool>,
    draft: Option<bool>,
    assets: Option<Vec<GitHubAssetPayload>>,
}

/// Detects whether the currently running SweeperWin installation came from MSI or NSIS.
pub fn detect_current_installer_scope() -> InstallerScope {
    #[cfg(windows)]
    {
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                if exe_dir.join("uninstall.exe").is_file() {
                    return InstallerScope::Nsis;
                }
                let exe_dir_norm = exe_dir
                    .to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .to_ascii_lowercase();

                use winreg::enums::{
                    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
                };
                use winreg::RegKey;

                let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
                for flags in [KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY] {
                    if let Ok(uninst_root) = hklm.open_subkey_with_flags(
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                        flags,
                    ) {
                        for sub_name in uninst_root.enum_keys().flatten() {
                            if let Ok(sub) = uninst_root.open_subkey_with_flags(&sub_name, flags) {
                                let disp: String = sub.get_value("DisplayName").unwrap_or_default();
                                if !disp.trim().eq_ignore_ascii_case("SweeperWin") {
                                    continue;
                                }
                                let wi: u32 = sub.get_value("WindowsInstaller").unwrap_or(0);
                                if wi != 1 {
                                    continue;
                                }
                                let loc: String =
                                    sub.get_value("InstallLocation").unwrap_or_default();
                                let loc_norm = loc
                                    .trim()
                                    .trim_matches('"')
                                    .trim_end_matches(['\\', '/'])
                                    .to_ascii_lowercase();
                                if loc_norm.is_empty() || loc_norm == exe_dir_norm {
                                    return InstallerScope::Msi;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    InstallerScope::Nsis
}

/// Selects the best Windows installer asset from a GitHub Release asset list,
/// preferring `.msi` for MSI installations and `.exe` for NSIS installations.
pub fn select_best_windows_asset_for_scope(
    assets: &[GitHubAssetPayload],
    scope: InstallerScope,
) -> Option<UpdateAssetInfo> {
    let mut best: Option<(i32, UpdateAssetInfo)> = None;

    for asset in assets {
        let name = asset.name.as_deref().unwrap_or("").trim();
        let url_raw = asset.browser_download_url.as_deref().unwrap_or("");
        let Some(safe_url) = sanitize_github_release_url(url_raw) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let lower = name.to_lowercase();
        let ext = ALLOWED_INSTALLER_EXTS
            .iter()
            .copied()
            .find(|e| lower.ends_with(e));
        let Some(ext) = ext else {
            continue;
        };

        let mut priority = match (scope, ext) {
            (InstallerScope::Msi, ".msi") => 80,
            (InstallerScope::Msi, ".exe") => 40,
            (InstallerScope::Nsis, ".exe") => 40,
            (InstallerScope::Nsis, ".msi") => 35,
            (_, ".msix") => 30,
            (_, ".zip") => 10,
            _ => 0,
        };
        if lower.contains("setup") || lower.contains("installer") {
            priority += 25;
        }
        if lower.contains("portable") {
            priority += 5;
        }
        if lower.contains("win") || lower.contains("x64") {
            priority += 10;
        }

        let info = UpdateAssetInfo {
            name: name.to_string(),
            size_bytes: asset.size.unwrap_or(0),
            download_url: safe_url,
            content_type: asset
                .content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".into()),
        };

        if best.as_ref().map(|(p, _)| priority > *p).unwrap_or(true) {
            best = Some((priority, info));
        }
    }

    best.map(|(_, info)| info)
}

/// Selects the best Windows installer asset from a GitHub Release asset list.
pub fn select_best_windows_asset(assets: &[GitHubAssetPayload]) -> Option<UpdateAssetInfo> {
    select_best_windows_asset_for_scope(assets, InstallerScope::Nsis)
}

fn friendly_update_error(err: &SweeperError) -> String {
    match err {
        SweeperError::UpdateFailed(m)
        | SweeperError::SecurityViolation(m)
        | SweeperError::InvalidInput(m) => m.clone(),
        SweeperError::Io(io_err) => format!("Dosya G/Ç hatası: {io_err}"),
        SweeperError::Http(http_err) => {
            if http_err.is_timeout() {
                "Güncelleme sunucusu bağlantısı zaman aşımına uğradı.".into()
            } else {
                format!("Ağ hatası: {http_err}")
            }
        }
        other => other.to_string(),
    }
}

async fn prepare_secure_updates_dir() -> Result<PathBuf> {
    let elevated = detect_windows_elevation().await;
    let is_native = get_environment_mode() == EnvironmentMode::WindowsNative;

    if cfg!(windows) && elevated && is_native {
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| get_system_drive_root().join("ProgramData"));
        let root = program_data.join("SweeperWin");
        let updates_dir = root.join("updates");

        return tokio::task::spawn_blocking(move || {
            for dir in [&root, &updates_dir] {
                if has_reparse_ancestor_or_file(dir) || is_path_reparse_or_offline(dir) {
                    return Err(SweeperError::SecurityViolation(
                        "Güncelleme dizininde sembolik bağlantı veya reparse noktası tespit edildi."
                            .into(),
                    ));
                }
            }
            std::fs::create_dir_all(&updates_dir)?;
            for dir in [&root, &updates_dir] {
                if has_reparse_ancestor_or_file(dir) || is_path_reparse_or_offline(dir) {
                    return Err(SweeperError::SecurityViolation(
                        "Güncelleme dizini oluşturulduktan sonra reparse noktası tespit edildi."
                            .into(),
                    ));
                }
            }

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let icacls_bin = resolve_system32_binary("icacls.exe");
                for dir in [&root, &updates_dir] {
                    let output = std::process::Command::new(&icacls_bin)
                        .arg(dir.as_path())
                        .args([
                            "/L",
                            "/inheritance:r",
                            "/grant:r",
                            "*S-1-5-18:(OI)(CI)F",
                            "*S-1-5-32-544:(OI)(CI)F",
                        ])
                        .stdin(std::process::Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .output()?;
                    if !output.status.success() {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        return Err(SweeperError::SecurityViolation(format!(
                            "Yönetici güncelleme dizini ACL sertleştirmesi başarısız oldu: {}",
                            stderr.trim()
                        )));
                    }
                }
            }

            Ok(updates_dir)
        })
        .await
        .map_err(|e| {
            SweeperError::UpdateFailed(format!("Güncelleme dizini hazırlanamadı: {e}"))
        })?;
    }

    tokio::task::spawn_blocking(move || {
        harden_local_data_directory_sync();
        let updates_dir = get_persistent_data_dir().join("updates");
        if has_reparse_ancestor_or_file(&updates_dir) || is_path_reparse_or_offline(&updates_dir) {
            return Err(SweeperError::SecurityViolation(
                "Güncelleme dizininde sembolik bağlantı veya reparse noktası tespit edildi.".into(),
            ));
        }
        std::fs::create_dir_all(&updates_dir)?;
        if has_reparse_ancestor_or_file(&updates_dir) || is_path_reparse_or_offline(&updates_dir) {
            return Err(SweeperError::SecurityViolation(
                "Güncelleme dizini oluşturulduktan sonra reparse noktası tespit edildi.".into(),
            ));
        }
        Ok(updates_dir)
    })
    .await
    .map_err(|e| SweeperError::UpdateFailed(format!("Güncelleme dizini hazırlanamadı: {e}")))?
}

fn open_locked_and_reverify_sha256(
    destination_path: &Path,
    sums_text: &str,
    asset_name: &str,
    expected_sha256: &str,
) -> Result<std::fs::File> {
    if has_reparse_ancestor_or_file(destination_path)
        || is_path_reparse_or_offline(destination_path)
    {
        return Err(SweeperError::SecurityViolation(
            "Doğrulanacak kurulum dosyasında sembolik bağlantı veya reparse noktası tespit edildi."
                .into(),
        ));
    }
    if file_link_count(destination_path).is_some_and(|n| n > 1) {
        return Err(SweeperError::SecurityViolation(
            "Doğrulanacak kurulum dosyasında beklenmeyen sabit bağlantı (hardlink) tespit edildi."
                .into(),
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ_ONLY: u32 = 1;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        // Hold FILE_SHARE_READ only so the OS/installer can read/execute while blocking
        // any external writer or deleter until spawn finishes.
        opts.share_mode(FILE_SHARE_READ_ONLY)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts.open(destination_path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(SweeperError::SecurityViolation(
            "Doğrulanacak kurulum dosyası geçerli bir normal dosya değil.".into(),
        ));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let locked_sha256 = hex::encode(hasher.finalize());
    verify_sha256_manifest(sums_text, asset_name, &locked_sha256)?;
    if !constant_time_token_match(expected_sha256, &locked_sha256) {
        return Err(SweeperError::SecurityViolation(
            "Kurulum dosyası başlatılmadan önce değiştirildi (SHA-256 uyuşmazlığı).".into(),
        ));
    }
    Ok(file)
}

pub type ExitHook = Arc<dyn Fn() + Send + Sync>;

pub struct UpdaterService {
    store: Arc<AppStore>,
    client: reqwest::Client,
    status: RwLock<UpdateInstallStatus>,
    install_lock: Mutex<()>,
    exit_hook: RwLock<Option<ExitHook>>,
}

impl UpdaterService {
    pub fn new(store: Arc<AppStore>) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let initial_status = UpdateInstallStatus {
            phase: UpdateInstallPhase::Idle,
            version: None,
            asset_name: None,
            progress_percent: 0,
            bytes_downloaded: 0,
            total_bytes: 0,
            sha256: None,
            saved_file_name: None,
            download_url: None,
            auto_launched: false,
            message: None,
            error: None,
            updated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        };

        Self {
            store,
            client,
            status: RwLock::new(initial_status),
            install_lock: Mutex::new(()),
            exit_hook: RwLock::new(None),
        }
    }

    pub async fn set_before_installer_exit_hook(&self, hook: Option<ExitHook>) {
        *self.exit_hook.write().await = hook;
    }

    pub async fn get_status(&self) -> UpdateInstallStatus {
        self.status.read().await.clone()
    }

    async fn set_status(&self, f: impl FnOnce(&mut UpdateInstallStatus)) -> UpdateInstallStatus {
        let mut guard = self.status.write().await;
        f(&mut guard);
        guard.updated_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        guard.clone()
    }

    async fn update_status_in_place(&self, f: impl FnOnce(&mut UpdateInstallStatus)) {
        let mut guard = self.status.write().await;
        f(&mut guard);
        guard.updated_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }

    pub async fn check_github_updates(
        &self,
        owner: Option<&str>,
        repo: Option<&str>,
        include_prereleases: bool,
        current_version: Option<&str>,
    ) -> UpdateCheckResult {
        let (res, _) = self
            .check_github_updates_internal(owner, repo, include_prereleases, current_version)
            .await;
        res
    }

    async fn check_github_updates_internal(
        &self,
        owner: Option<&str>,
        repo: Option<&str>,
        include_prereleases: bool,
        current_version: Option<&str>,
    ) -> (UpdateCheckResult, Option<String>) {
        let checked_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let current = current_version.unwrap_or(APP_VERSION).to_string();
        let requested_owner = owner.unwrap_or(OFFICIAL_GITHUB_OWNER).trim();
        let requested_repo = repo.unwrap_or(OFFICIAL_GITHUB_REPO).trim();
        let repository = format!("{OFFICIAL_GITHUB_OWNER}/{OFFICIAL_GITHUB_REPO}");

        if requested_owner != OFFICIAL_GITHUB_OWNER || requested_repo != OFFICIAL_GITHUB_REPO {
            return (
                UpdateCheckResult {
                    status: UpdateCheckStatus::Error,
                    current_version: current,
                    latest_version: None,
                    release_name: None,
                    published_at: None,
                    release_notes: None,
                    download_url: None,
                    asset: None,
                    checked_at,
                    repository,
                    error_message: Some(
                        "Güncelleme deposu güvenlik nedeniyle resmi rradaa/SweeperWin deposuna kilitlidir."
                            .into(),
                    ),
                },
                None,
            );
        }
        let owner = OFFICIAL_GITHUB_OWNER;
        let repo = OFFICIAL_GITHUB_REPO;

        if !is_valid_github_segment(owner) || !is_valid_github_segment(repo) {
            return (
                UpdateCheckResult {
                    status: UpdateCheckStatus::Error,
                    current_version: current,
                    latest_version: None,
                    release_name: None,
                    published_at: None,
                    release_notes: None,
                    download_url: None,
                    asset: None,
                    checked_at,
                    repository,
                    error_message: Some("Geçersiz GitHub depo biçimi.".into()),
                },
                None,
            );
        }

        let endpoint = if include_prereleases {
            format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=10")
        } else {
            format!("https://api.github.com/repos/{owner}/{repo}/releases/latest")
        };

        let mut req = self
            .client
            .get(&endpoint)
            .timeout(Duration::from_secs(7))
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", format!("SweeperWin/{current}"));

        if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            if !token.is_empty() {
                req = req.bearer_auth(token);
            }
        }

        let response = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                let msg = if err.is_timeout() {
                    "GitHub güncelleme kontrolü zaman aşımına uğradı."
                } else {
                    "api.github.com adresine ulaşılamadı."
                };
                return (
                    UpdateCheckResult {
                        status: UpdateCheckStatus::Offline,
                        current_version: current,
                        latest_version: None,
                        release_name: None,
                        published_at: None,
                        release_notes: None,
                        download_url: None,
                        asset: None,
                        checked_at,
                        repository,
                        error_message: Some(msg.into()),
                    },
                    None,
                );
            }
        };

        let status_code = response.status().as_u16();
        let is_success = response.status().is_success();
        let rate_remaining = response
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let rate_reset = response
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        if status_code == 404 {
            let _ = self
                .store
                .update_updater(UpdaterPatch {
                    last_checked_at: Some(Some(checked_at.clone())),
                    ..Default::default()
                })
                .await;
            return (
                UpdateCheckResult {
                    status: UpdateCheckStatus::UpToDate,
                    current_version: current.clone(),
                    latest_version: Some(current),
                    release_name: None,
                    published_at: None,
                    release_notes: None,
                    download_url: Some(format!("https://github.com/{owner}/{repo}/releases")),
                    asset: None,
                    checked_at,
                    repository,
                    error_message: None,
                },
                None,
            );
        }

        if !is_success {
            let err_msg = format_github_rate_limit_message(
                status_code,
                rate_remaining.as_deref(),
                rate_reset.as_deref(),
                retry_after.as_deref(),
            )
            .unwrap_or_else(|| format!("GitHub API HTTP {status_code} döndürdü."));
            return (
                UpdateCheckResult {
                    status: UpdateCheckStatus::Error,
                    current_version: current,
                    latest_version: None,
                    release_name: None,
                    published_at: None,
                    release_notes: None,
                    download_url: None,
                    asset: None,
                    checked_at,
                    repository,
                    error_message: Some(err_msg),
                },
                None,
            );
        }

        let _ = self
            .store
            .update_updater(UpdaterPatch {
                last_checked_at: Some(Some(checked_at.clone())),
                ..Default::default()
            })
            .await;

        let body_text = match response.text().await {
            Ok(t) => t,
            Err(_) => {
                return (
                    UpdateCheckResult {
                        status: UpdateCheckStatus::Error,
                        current_version: current,
                        latest_version: None,
                        release_name: None,
                        published_at: None,
                        release_notes: None,
                        download_url: None,
                        asset: None,
                        checked_at,
                        repository,
                        error_message: Some("GitHub API yanıtı okunamadı.".into()),
                    },
                    None,
                );
            }
        };

        let release: Option<GitHubReleasePayload> = if include_prereleases {
            match serde_json::from_str::<Vec<GitHubReleasePayload>>(&body_text) {
                Ok(list) => list
                    .into_iter()
                    .filter(|r| !r.draft.unwrap_or(false) && r.tag_name.is_some())
                    .max_by(|a, b| {
                        let ta = a
                            .tag_name
                            .as_deref()
                            .unwrap_or("")
                            .trim_start_matches(['v', 'V']);
                        let tb = b
                            .tag_name
                            .as_deref()
                            .unwrap_or("")
                            .trim_start_matches(['v', 'V']);
                        match compare_semver(ta, tb) {
                            Ordering::Equal => a
                                .published_at
                                .as_deref()
                                .unwrap_or("")
                                .cmp(b.published_at.as_deref().unwrap_or("")),
                            ord => ord,
                        }
                    }),
                Err(_) => {
                    return (
                        UpdateCheckResult {
                            status: UpdateCheckStatus::Error,
                            current_version: current,
                            latest_version: None,
                            release_name: None,
                            published_at: None,
                            release_notes: None,
                            download_url: None,
                            asset: None,
                            checked_at,
                            repository,
                            error_message: Some("GitHub sürüm listesi ayrıştırılamadı.".into()),
                        },
                        None,
                    );
                }
            }
        } else {
            match serde_json::from_str::<GitHubReleasePayload>(&body_text) {
                Ok(r) => Some(r),
                Err(_) => {
                    return (
                        UpdateCheckResult {
                            status: UpdateCheckStatus::Error,
                            current_version: current,
                            latest_version: None,
                            release_name: None,
                            published_at: None,
                            release_notes: None,
                            download_url: None,
                            asset: None,
                            checked_at,
                            repository,
                            error_message: Some("GitHub sürüm yanıtı ayrıştırılamadı.".into()),
                        },
                        None,
                    );
                }
            }
        };

        let Some(release) = release else {
            return (
                UpdateCheckResult {
                    status: UpdateCheckStatus::UpToDate,
                    current_version: current.clone(),
                    latest_version: Some(current),
                    release_name: None,
                    published_at: None,
                    release_notes: None,
                    download_url: Some(format!("https://github.com/{owner}/{repo}/releases")),
                    asset: None,
                    checked_at,
                    repository,
                    error_message: None,
                },
                None,
            );
        };

        let Some(tag_name) = release.tag_name.as_deref() else {
            return (
                UpdateCheckResult {
                    status: UpdateCheckStatus::UpToDate,
                    current_version: current.clone(),
                    latest_version: Some(current),
                    release_name: None,
                    published_at: None,
                    release_notes: None,
                    download_url: Some(format!("https://github.com/{owner}/{repo}/releases")),
                    asset: None,
                    checked_at,
                    repository,
                    error_message: None,
                },
                None,
            );
        };

        let latest_version = tag_name
            .strip_prefix('v')
            .or_else(|| tag_name.strip_prefix('V'))
            .unwrap_or(tag_name)
            .to_string();

        let status = if compare_semver(&latest_version, &current) == Ordering::Greater {
            UpdateCheckStatus::UpdateAvailable
        } else {
            UpdateCheckStatus::UpToDate
        };

        let notes_text = release.body.map(|b| {
            let trimmed = b.trim();
            trimmed.chars().take(900).collect::<String>()
        });

        let sha256sums_url = release
            .assets
            .as_deref()
            .and_then(find_sha256sums_asset_url);
        let installer_scope = detect_current_installer_scope();
        let asset = release
            .assets
            .as_deref()
            .and_then(|list| select_best_windows_asset_for_scope(list, installer_scope));

        (
            UpdateCheckResult {
                status,
                current_version: current,
                latest_version: Some(latest_version),
                release_name: release.name.or_else(|| Some(tag_name.to_string())),
                published_at: release.published_at,
                release_notes: notes_text,
                download_url: release
                    .html_url
                    .as_deref()
                    .and_then(sanitize_github_release_url),
                asset,
                checked_at,
                repository,
                error_message: None,
            },
            sha256sums_url,
        )
    }

    async fn fetch_verified_github_asset(&self, initial_url: &str) -> Result<reqwest::Response> {
        let mut current_url = sanitize_github_release_url(initial_url).ok_or_else(|| {
            SweeperError::SecurityViolation(
                "Güncelleme indirmesi engellendi: URL onaylı bir GitHub alan adına ait değil."
                    .into(),
            )
        })?;

        for _hop in 0..5 {
            let res = self
                .client
                .get(&current_url)
                .header("User-Agent", format!("SweeperWin/{APP_VERSION}"))
                .header("Accept", "application/octet-stream")
                .send()
                .await?;

            if res.status().is_redirection() {
                let loc = res
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        SweeperError::UpdateFailed(
                            "Yönlendirme yanıtında Location başlığı eksik.".into(),
                        )
                    })?;
                let base = Url::parse(&current_url)
                    .map_err(|e| SweeperError::UpdateFailed(e.to_string()))?;
                let joined = base
                    .join(loc)
                    .map_err(|e| SweeperError::UpdateFailed(e.to_string()))?;
                current_url = sanitize_github_release_url(joined.as_str()).ok_or_else(|| {
                    SweeperError::SecurityViolation(
                        "Güncelleme indirmesi sırasında güvenilmeyen bir sunucuya yönlendirme engellendi."
                            .into(),
                    )
                })?;
                continue;
            }

            if !res.status().is_success() {
                let code = res.status().as_u16();
                let rem = res
                    .headers()
                    .get("x-ratelimit-remaining")
                    .and_then(|v| v.to_str().ok());
                let reset = res
                    .headers()
                    .get("x-ratelimit-reset")
                    .and_then(|v| v.to_str().ok());
                let retry = res
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok());
                let msg = format_github_rate_limit_message(code, rem, reset, retry).unwrap_or_else(
                    || format!("Güncelleme indirmesi başarısız oldu (HTTP {code})."),
                );
                return Err(SweeperError::UpdateFailed(msg));
            }
            return Ok(res);
        }

        Err(SweeperError::UpdateFailed(
            "Güncelleme paketi indirilirken çok fazla yönlendirme oluştu.".into(),
        ))
    }

    pub async fn download_and_install_update(
        &self,
        owner: Option<&str>,
        repo: Option<&str>,
        include_prereleases: bool,
    ) -> UpdateInstallStatus {
        let Ok(_guard) = self.install_lock.try_lock() else {
            return self.get_status().await;
        };

        self.set_status(|s| {
            s.phase = UpdateInstallPhase::Checking;
            s.progress_percent = 5;
            s.bytes_downloaded = 0;
            s.total_bytes = 0;
            s.sha256 = None;
            s.saved_file_name = None;
            s.auto_launched = false;
            s.error = None;
            s.message = Some("GitHub üzerinde en son sürüm denetleniyor...".into());
        })
        .await;

        let (check, sha256sums_url) = self
            .check_github_updates_internal(owner, repo, include_prereleases, Some(APP_VERSION))
            .await;

        if check.status != UpdateCheckStatus::UpdateAvailable || check.latest_version.is_none() {
            let is_error = matches!(
                check.status,
                UpdateCheckStatus::Error | UpdateCheckStatus::Offline
            );
            return self
                .set_status(|s| {
                    s.phase = if is_error {
                        UpdateInstallPhase::Error
                    } else {
                        UpdateInstallPhase::Idle
                    };
                    s.version = Some(check.current_version.clone());
                    s.progress_percent = if is_error { 0 } else { 100 };
                    s.download_url = check.download_url.clone();
                    s.error = if is_error {
                        check.error_message.clone()
                    } else {
                        None
                    };
                    s.message = if is_error {
                        None
                    } else {
                        Some(if check.status == UpdateCheckStatus::UpToDate {
                            "Uygulama zaten en güncel sürümde.".into()
                        } else {
                            check.error_message.clone().unwrap_or_else(|| {
                                "Kurulabilecek daha yeni bir sürüm bulunamadı.".into()
                            })
                        })
                    };
                })
                .await;
        }

        let latest_version = check.latest_version.unwrap_or_else(|| APP_VERSION.into());
        let Some(asset) = check.asset else {
            return self
                .set_status(|s| {
                    s.phase = UpdateInstallPhase::Ready;
                    s.version = Some(latest_version);
                    s.asset_name = None;
                    s.progress_percent = 100;
                    s.download_url = check.download_url;
                    s.auto_launched = false;
                    s.message = Some(
                        "GitHub üzerinde sürüm bulundu ancak Windows kurulum dosyası yok. İndirmek için sürüm sayfasını açın."
                            .into(),
                    );
                })
                .await;
        };

        let safe_name = sanitize_single_file_name(
            &asset.name,
            &format!("SweeperWin-{latest_version}-Setup.exe"),
        );
        let updates_dir = match prepare_secure_updates_dir().await {
            Ok(dir) => dir,
            Err(err) => {
                return self
                    .set_status(|s| {
                        s.phase = UpdateInstallPhase::Error;
                        s.progress_percent = 0;
                        s.error = Some(friendly_update_error(&err));
                        s.message = None;
                    })
                    .await;
            }
        };

        let destination_path = match resolve_confined_path(&updates_dir, &safe_name) {
            Ok(p) => p,
            Err(err) => {
                return self
                    .set_status(|s| {
                        s.phase = UpdateInstallPhase::Error;
                        s.progress_percent = 0;
                        s.error = Some(friendly_update_error(&err));
                        s.message = None;
                    })
                    .await;
            }
        };
        if is_path_reparse_or_offline(&destination_path)
            || file_link_count(&destination_path).is_some_and(|n| n > 1)
        {
            return self
                .set_status(|s| {
                    s.phase = UpdateInstallPhase::Error;
                    s.progress_percent = 0;
                    s.error = Some(
                        "Hedef güncelleme dosyası güvensiz bir bağlantı içeriyor; kurulum reddedildi."
                            .into(),
                    );
                    s.message = None;
                })
                .await;
        }

        self.set_status(|s| {
            s.phase = UpdateInstallPhase::Downloading;
            s.version = Some(latest_version.clone());
            s.asset_name = Some(safe_name.clone());
            s.total_bytes = asset.size_bytes;
            s.bytes_downloaded = 0;
            s.progress_percent = 10;
            s.download_url = check.download_url.clone();
            s.message = Some(format!("{safe_name} indiriliyor..."));
        })
        .await;

        let Some(sha256sums_url) = sha256sums_url else {
            return self
                .set_status(|s| {
                    s.phase = UpdateInstallPhase::Error;
                    s.progress_percent = 0;
                    s.error = Some(
                        "Bu sürümde SHA256SUMS.txt doğrulama dosyası eksik; güvenlik nedeniyle kurulum reddedildi."
                            .into(),
                    );
                    s.message = None;
                })
                .await;
        };

        let temp_path_slot: Arc<std::sync::Mutex<Option<PathBuf>>> =
            Arc::new(std::sync::Mutex::new(None));
        let temp_slot_inner = Arc::clone(&temp_path_slot);
        let dest_for_download = destination_path.clone();

        let download_fut = async {
            let sums_res = self.fetch_verified_github_asset(&sha256sums_url).await?;
            let sums_len = sums_res.content_length().unwrap_or(0);
            if sums_len > MAX_SHA256SUMS_BYTES {
                return Err(SweeperError::SecurityViolation(
                    "SHA256SUMS.txt boyut sınırını aşıyor.".into(),
                ));
            }
            let sums_bytes = sums_res.bytes().await?;
            if sums_bytes.len() as u64 > MAX_SHA256SUMS_BYTES {
                return Err(SweeperError::SecurityViolation(
                    "SHA256SUMS.txt boyut sınırını aşıyor.".into(),
                ));
            }
            let sums_text = decode_sha256sums_bytes(&sums_bytes)?;

            let res = self
                .fetch_verified_github_asset(&asset.download_url)
                .await?;
            let cl_opt = res.content_length();
            if let Some(cl) = cl_opt {
                if cl > 0 && asset.size_bytes > 0 && cl != asset.size_bytes {
                    return Err(SweeperError::UpdateFailed(
                        "İndirme boyutu GitHub sürüm metaverisiyle uyuşmuyor.".into(),
                    ));
                }
            }
            let expected_total = cl_opt.unwrap_or(asset.size_bytes);
            if expected_total > MAX_UPDATE_BYTES {
                return Err(SweeperError::UpdateFailed(
                    "Güncelleme paketi 250 MB güvenlik boyut sınırını aşıyor.".into(),
                ));
            }

            let dest_clone = dest_for_download.clone();
            let (temp_path, std_file) = tokio::task::spawn_blocking(move || {
                create_exclusive_temp_file(&dest_clone, "part")
            })
            .await
            .map_err(|e| {
                SweeperError::UpdateFailed(format!("Geçici dosya oluşturulamadı: {e}"))
            })??;
            if let Ok(mut slot) = temp_slot_inner.lock() {
                *slot = Some(temp_path.clone());
            }

            let mut file = tokio::fs::File::from_std(std_file);
            let mut hasher = Sha256::new();
            let mut downloaded = 0u64;
            let mut last_reported_pct = 10u8;
            let mut last_reported_at = std::time::Instant::now();
            let mut stream = res.bytes_stream();

            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res?;
                downloaded = downloaded.saturating_add(chunk.len() as u64);
                if downloaded > MAX_UPDATE_BYTES {
                    return Err(SweeperError::UpdateFailed(
                        "Güncelleme indirmesi 250 MB güvenlik sınırını aştı.".into(),
                    ));
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;

                let pct = if expected_total > 0 {
                    (((downloaded as f64 / expected_total as f64) * 82.0).round() as i64 + 10)
                        .clamp(12, 92) as u8
                } else {
                    50
                };
                if pct != last_reported_pct
                    || last_reported_at.elapsed() >= Duration::from_millis(150)
                {
                    last_reported_pct = pct;
                    last_reported_at = std::time::Instant::now();
                    self.update_status_in_place(|s| {
                        s.phase = UpdateInstallPhase::Downloading;
                        s.bytes_downloaded = downloaded;
                        s.total_bytes = expected_total.max(downloaded);
                        s.progress_percent = pct;
                    })
                    .await;
                }
            }

            if downloaded == 0 || (expected_total > 0 && downloaded != expected_total) {
                return Err(SweeperError::UpdateFailed(
                    "İndirilen güncelleme paketi eksik.".into(),
                ));
            }

            file.flush().await?;
            file.sync_all().await?;
            drop(file);

            self.set_status(|s| {
                s.phase = UpdateInstallPhase::Verifying;
                s.progress_percent = 95;
                s.message = Some("Paket bütünlüğü doğrulanıyor (SHA-256)...".into());
            })
            .await;

            let sha256 = hex::encode(hasher.finalize());
            verify_sha256_manifest(&sums_text, &asset.name, &sha256)?;
            rename_atomic_windows_safe(&temp_path, &dest_for_download).await?;
            if let Ok(mut slot) = temp_slot_inner.lock() {
                *slot = None;
            }
            Ok((sha256, sums_text))
        };

        let download_res: Result<(String, String)> = match tokio::time::timeout(
            Duration::from_secs(TOTAL_DOWNLOAD_TIMEOUT_SECS),
            download_fut,
        )
        .await
        {
            Ok(inner) => inner,
            Err(_) => Err(SweeperError::UpdateFailed(
                "Güncelleme paketi indirme işlemi 600 saniyelik toplam zaman aşımını aştı.".into(),
            )),
        };

        let (sha256, sums_text) = match download_res {
            Ok(pair) => pair,
            Err(err) => {
                let maybe_temp = temp_path_slot.lock().ok().and_then(|mut g| g.take());
                if let Some(temp_path) = maybe_temp {
                    let _ = tokio::fs::remove_file(&temp_path).await;
                }
                return self
                    .set_status(|s| {
                        s.phase = UpdateInstallPhase::Error;
                        s.progress_percent = 0;
                        s.error = Some(friendly_update_error(&err));
                        s.message = None;
                    })
                    .await;
            }
        };

        let ext = Path::new(&safe_name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_lowercase()))
            .unwrap_or_default();

        if cfg!(windows) && (ext == ".exe" || ext == ".msi") {
            self.set_status(|s| {
                s.phase = UpdateInstallPhase::Installing;
                s.sha256 = Some(sha256.clone());
                s.saved_file_name = Some(safe_name.clone());
                s.progress_percent = 98;
                s.message =
                    Some("Kurulum başlatılıyor ve otomatik yeniden açılış hazırlanıyor...".into());
            })
            .await;

            // Drain any unrelated active critical operations briefly before spawning installer.
            for _ in 0..40 {
                if active_critical_ops_count() <= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let dest_verify = destination_path.clone();
            let sums_verify = sums_text.clone();
            let asset_name_verify = asset.name.clone();
            let sha_verify = sha256.clone();
            let locked_handle_res = tokio::task::spawn_blocking(move || {
                open_locked_and_reverify_sha256(
                    &dest_verify,
                    &sums_verify,
                    &asset_name_verify,
                    &sha_verify,
                )
            })
            .await
            .map_err(|e| SweeperError::UpdateFailed(format!("Kurulum dosyası doğrulanamadı: {e}")));

            let locked_handle = match locked_handle_res {
                Ok(Ok(handle)) => handle,
                Ok(Err(err)) => {
                    return self
                        .set_status(|s| {
                            s.phase = UpdateInstallPhase::Error;
                            s.progress_percent = 0;
                            s.error = Some(friendly_update_error(&err));
                            s.message = None;
                        })
                        .await;
                }
                Err(err) => {
                    return self
                        .set_status(|s| {
                            s.phase = UpdateInstallPhase::Error;
                            s.progress_percent = 0;
                            s.error = Some(friendly_update_error(&err));
                            s.message = None;
                        })
                        .await;
                }
            };

            let spawn_res = if ext == ".msi" {
                let msiexec_bin = resolve_system32_binary("msiexec.exe");
                let dest_str = destination_path.to_string_lossy().into_owned();
                std::process::Command::new(&msiexec_bin)
                    .args(["/i", &dest_str, "/passive", "/norestart", "AUTOLAUNCHAPP=1"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            } else {
                std::process::Command::new(&destination_path)
                    .args(["/P", "/UPDATE", "/R"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            };

            drop(locked_handle);

            if let Err(err) = spawn_res {
                return self
                    .set_status(|s| {
                        s.phase = UpdateInstallPhase::Error;
                        s.progress_percent = 0;
                        s.error = Some(format!("Kurulum başlatılamadı: {err}"));
                        s.message = None;
                    })
                    .await;
            }

            if let Some(hook) = self.exit_hook.read().await.clone() {
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(100));
                    hook();
                });
            }

            return self
                .set_status(|s| {
                    s.phase = UpdateInstallPhase::Relaunching;
                    s.sha256 = Some(sha256);
                    s.saved_file_name = Some(safe_name);
                    s.progress_percent = 100;
                    s.auto_launched = true;
                    s.message = Some(
                        "Kurulum başlatıldı. SweeperWin ayarlarınız korunarak otomatik olarak yeniden açılacak."
                            .into(),
                    );
                })
                .await;
        }

        self.set_status(|s| {
            s.phase = UpdateInstallPhase::Ready;
            s.sha256 = Some(sha256);
            s.saved_file_name = Some(safe_name);
            s.progress_percent = 100;
            s.auto_launched = false;
            s.message = Some(
                "Güncelleme indirildi ve doğrulandı. Kurulumu tamamlamak için indirilen paketi Windows üzerinde çalıştırın."
                    .into(),
            );
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn decode_and_parse_sha256sums_handles_boms_utf16_and_malformed_lines() {
        let h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let text = format!("MALFORMED_LINE_WITHOUT_SPACE\n{h1}  SweeperWin_1.0.0_x64-setup.exe\n{h2} *SweeperWin_1.0.0_x64_en-US.msi\n");

        // UTF-8 BOM
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(text.as_bytes());
        let decoded_u8 = decode_sha256sums_bytes(&utf8_bom).unwrap();
        assert_eq!(
            parse_sha256sums_for_asset(&decoded_u8, "SweeperWin_1.0.0_x64-setup.exe").as_deref(),
            Some(h1)
        );
        assert_eq!(
            parse_sha256sums_for_asset(&decoded_u8, "SweeperWin_1.0.0_x64_en-US.msi").as_deref(),
            Some(h2)
        );

        // UTF-16LE BOM
        let mut utf16_le = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            utf16_le.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded_le = decode_sha256sums_bytes(&utf16_le).unwrap();
        assert_eq!(
            parse_sha256sums_for_asset(&decoded_le, "SweeperWin_1.0.0_x64-setup.exe").as_deref(),
            Some(h1)
        );

        // UTF-16BE BOM
        let mut utf16_be = vec![0xFE, 0xFF];
        for unit in text.encode_utf16() {
            utf16_be.extend_from_slice(&unit.to_be_bytes());
        }
        let decoded_be = decode_sha256sums_bytes(&utf16_be).unwrap();
        assert_eq!(
            parse_sha256sums_for_asset(&decoded_be, "SweeperWin_1.0.0_x64_en-US.msi").as_deref(),
            Some(h2)
        );

        // Leading U+FEFF passed directly to parse_sha256sums_for_asset
        let bom_manifest = format!("\u{FEFF}{h1}  SweeperWin-Setup.exe\n");
        assert_eq!(
            parse_sha256sums_for_asset(&bom_manifest, "SweeperWin-Setup.exe").as_deref(),
            Some(h1)
        );

        // Odd-length UTF-16 rejected
        assert!(decode_sha256sums_bytes(&[0xFF, 0xFE, 0x41]).is_err());
        assert!(decode_sha256sums_bytes(&[0xFE, 0xFF, 0x41]).is_err());
    }

    #[test]
    fn scope_aware_asset_selection_prefers_matching_installer() {
        let assets = vec![
            GitHubAssetPayload {
                name: Some("SweeperWin_1.1.0_x64-setup.exe".into()),
                size: Some(20_000_000),
                content_type: None,
                browser_download_url: Some(
                    "https://github.com/rradaa/SweeperWin/releases/download/v1.1.0/SweeperWin_1.1.0_x64-setup.exe".into(),
                ),
            },
            GitHubAssetPayload {
                name: Some("SweeperWin_1.1.0_x64_en-US.msi".into()),
                size: Some(21_000_000),
                content_type: None,
                browser_download_url: Some(
                    "https://github.com/rradaa/SweeperWin/releases/download/v1.1.0/SweeperWin_1.1.0_x64_en-US.msi".into(),
                ),
            },
        ];

        let nsis_pick = select_best_windows_asset_for_scope(&assets, InstallerScope::Nsis).unwrap();
        assert_eq!(nsis_pick.name, "SweeperWin_1.1.0_x64-setup.exe");

        let msi_pick = select_best_windows_asset_for_scope(&assets, InstallerScope::Msi).unwrap();
        assert_eq!(msi_pick.name, "SweeperWin_1.1.0_x64_en-US.msi");
    }

    #[test]
    fn rate_limit_message_formats_turkish_output() {
        let msg_retry =
            format_github_rate_limit_message(429, Some("0"), None, Some("125")).unwrap();
        assert!(msg_retry.contains("istek sınırı") && msg_retry.contains("3 dakika"));

        let future_epoch = (Utc::now().timestamp() + 300).to_string();
        let msg_reset =
            format_github_rate_limit_message(403, Some("0"), Some(&future_epoch), None).unwrap();
        assert!(msg_reset.contains("istek sınırı") && msg_reset.contains("dakika"));

        assert!(format_github_rate_limit_message(403, Some("10"), None, None).is_none());
        assert!(format_github_rate_limit_message(500, Some("0"), None, None).is_none());
    }
}
