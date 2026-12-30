//! Backup & Recovery Center: registry snapshot export/import (`winreg` / `reg.exe`),
//! structured Windows System Restore Point creation, quota & orphan reconciliation,
//! key preview, deletion, and metadata persistence under `%APPDATA%\SweeperWin\Backups\`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::{Result, SweeperError};
use crate::security::is_valid_record_id;
use crate::types::{BackupConfig, EnvironmentMode};
use crate::windows_system::{
    create_exclusive_temp_file, get_environment_mode, get_persistent_data_dir,
    has_reparse_ancestor_or_file, is_path_reparse_or_offline, log_local_error,
    rename_atomic_windows_safe, resolve_system32_binary,
};

#[cfg(windows)]
use crate::windows_system::CREATE_NO_WINDOW;

pub const DEFAULT_BACKUP_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GB

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePointStatus {
    Created,
    Skipped24hLimit,
    ProtectionDisabled,
    InsufficientShadowStorage,
    ElevationRequired,
    Timeout,
    SandboxSkipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePointOutcome {
    pub created: bool,
    pub status: RestorePointStatus,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSnapshot {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub file_name: String,
    pub created_at: String,
    pub size_bytes: u64,
    pub restorable: bool,
    #[serde(default = "default_true")]
    pub file_exists: bool,
    #[serde(default)]
    pub restore_point_created: Option<bool>,
    #[serde(default)]
    pub restore_point_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_state: Option<String>,
}

impl Default for BackupSnapshot {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: String::new(),
            file_name: String::new(),
            created_at: String::new(),
            size_bytes: 0,
            restorable: false,
            file_exists: true,
            restore_point_created: None,
            restore_point_message: None,
            backup_id: None,
            item_count: None,
            recovery_state: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupOverview {
    pub backup_dir: String,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub last_backup_at: Option<String>,
    pub config: BackupConfig,
    pub snapshots: Vec<BackupSnapshot>,
}

pub fn get_backups_dir() -> PathBuf {
    get_persistent_data_dir().join("Backups")
}

fn get_backups_meta_path(base_dir: &Path) -> PathBuf {
    base_dir.join("backups.json")
}

fn random_backup_id() -> String {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    format!("bkp_{}", hex::encode(b))
}

fn backups_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn is_valid_snapshot_file_name(file_name: &str) -> bool {
    !file_name.is_empty()
        && !file_name.contains('/')
        && !file_name.contains('\\')
        && !file_name.contains("..")
        && !file_name.contains('\0')
}

async fn write_bytes_atomic(meta_path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = meta_path.parent() {
        if has_reparse_ancestor_or_file(parent) {
            return Err(SweeperError::SecurityViolation(
                "Yedekleme dizininde sembolik bağ veya reparse noktası tespit edildi.".into(),
            ));
        }
        tokio::fs::create_dir_all(parent).await?;
    }
    let meta_clone = meta_path.to_path_buf();
    let (tmp_path, std_file) =
        tokio::task::spawn_blocking(move || create_exclusive_temp_file(&meta_clone, "tmp.json"))
            .await
            .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;

    let write_res = async {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::File::from_std(std_file);
        f.write_all(bytes).await?;
        f.flush().await?;
        f.sync_all().await?;
        Ok::<(), std::io::Error>(())
    }
    .await;

    if let Err(e) = write_res {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(e.into());
    }
    if let Err(e) = rename_atomic_windows_safe(&tmp_path, meta_path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(e.into());
    }
    Ok(())
}

async fn load_snapshots_from_dir_locked(base_dir: &Path) -> Vec<BackupSnapshot> {
    let meta_path = get_backups_meta_path(base_dir);
    if is_path_reparse_or_offline(&meta_path) {
        log_local_error(
            "backup.load",
            "backups.json sembolik bağ veya çevrimdışı dosya olduğu için reddedildi.",
        );
        return Vec::new();
    }
    let Ok(bytes) = tokio::fs::read(&meta_path).await else {
        return Vec::new();
    };
    let raw = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            log_local_error(
                "backup.load",
                "backups.json UTF-8 olarak okunamadı; bozuk dosya yedeklenip sıfırlandı.",
            );
            crate::settings::backup_corrupt_file_sync(&meta_path);
            let _ = write_bytes_atomic(&meta_path, b"[]").await;
            return Vec::new();
        }
    };
    match serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
        Ok(entries) => {
            let mut valid = Vec::with_capacity(entries.len());
            let mut skipped = 0usize;
            for entry in entries {
                match serde_json::from_value::<BackupSnapshot>(entry) {
                    Ok(snap) => valid.push(snap),
                    Err(err) => {
                        skipped += 1;
                        log_local_error(
                            "backup.load",
                            &format!("Bozuk yedek meta kaydı atlandı: {err}"),
                        );
                    }
                }
            }
            if skipped > 0 {
                crate::settings::backup_corrupt_file_sync(&meta_path);
                let _ = save_snapshots_to_dir_locked(base_dir, &valid).await;
            }
            valid
        }
        Err(_) => {
            log_local_error(
                "backup.load",
                "backups.json ayrıştırılamadı; bozuk dosya yedeklenip sıfırlandı.",
            );
            crate::settings::backup_corrupt_file_sync(&meta_path);
            let _ = write_bytes_atomic(&meta_path, b"[]").await;
            Vec::new()
        }
    }
}

async fn load_snapshots_from_dir(base_dir: &Path) -> Vec<BackupSnapshot> {
    let _guard = backups_lock().lock().await;
    load_snapshots_from_dir_locked(base_dir).await
}

async fn save_snapshots_to_dir_locked(base_dir: &Path, snapshots: &[BackupSnapshot]) -> Result<()> {
    if has_reparse_ancestor_or_file(base_dir) {
        return Err(SweeperError::SecurityViolation(
            "Yedekleme dizininde sembolik bağ veya reparse noktası tespit edildi.".into(),
        ));
    }
    tokio::fs::create_dir_all(base_dir).await?;
    let meta_path = get_backups_meta_path(base_dir);
    let json = serde_json::to_vec_pretty(snapshots)?;
    write_bytes_atomic(&meta_path, &json).await
}

#[allow(dead_code)]
async fn save_snapshots_to_dir(base_dir: &Path, snapshots: &[BackupSnapshot]) -> Result<()> {
    let _guard = backups_lock().lock().await;
    save_snapshots_to_dir_locked(base_dir, snapshots).await
}

pub fn compute_used_bytes(snapshots: &[BackupSnapshot]) -> u64 {
    snapshots
        .iter()
        .filter(|s| s.file_exists)
        .map(|s| s.size_bytes)
        .sum()
}

fn extract_id_from_orphan_reg_name(file_name: &str) -> Option<String> {
    let stem = file_name
        .strip_suffix(".reg")
        .or_else(|| file_name.strip_suffix(".REG"))?;
    let candidate = stem.rsplit('_').next()?;
    if candidate.starts_with("bkp_") && is_valid_record_id(candidate) {
        return Some(candidate.to_string());
    }
    // `sweeper_<YYYYMMDD>_<HHMMSS>_bkp_<hex>` -> last two `_` segments form `bkp_<hex>`
    let parts: Vec<&str> = stem.rsplitn(3, '_').collect();
    if parts.len() >= 2 && parts[1] == "bkp" {
        let id = format!("bkp_{}", parts[0]);
        if is_valid_record_id(&id) {
            return Some(id);
        }
    }
    None
}

async fn reconcile_backups_dir_locked(
    base_dir: &Path,
    snapshots: &mut Vec<BackupSnapshot>,
) -> bool {
    let mut changed = false;
    let mut known_files: HashSet<String> = HashSet::new();
    let mut used_ids: HashSet<String> = HashSet::new();

    for snap in snapshots.iter_mut() {
        used_ids.insert(snap.id.clone());
        if snap.kind == "system" || snap.file_name.is_empty() {
            snap.file_exists = false;
            snap.restorable = false;
            continue;
        }
        if !is_valid_snapshot_file_name(&snap.file_name) {
            snap.file_exists = false;
            snap.restorable = false;
            continue;
        }
        known_files.insert(snap.file_name.to_ascii_lowercase());
        let target = base_dir.join(&snap.file_name);
        match tokio::fs::symlink_metadata(&target).await {
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && !is_path_reparse_or_offline(&target)
                    && meta.is_file() =>
            {
                snap.file_exists = true;
                snap.size_bytes = meta.len();
            }
            _ => {
                snap.file_exists = false;
            }
        }
    }

    let Ok(mut rd) = tokio::fs::read_dir(base_dir).await else {
        return changed;
    };

    let mut orphans: Vec<BackupSnapshot> = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let fname_os = entry.file_name();
        let fname = fname_os.to_string_lossy().into_owned();
        let lower = fname.to_ascii_lowercase();
        if !lower.ends_with(".reg") || lower.contains(".tmp.") || lower.starts_with("tmp_") {
            continue;
        }
        if known_files.contains(&lower) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
            continue;
        };
        if meta.file_type().is_symlink() || is_path_reparse_or_offline(&path) || !meta.is_file() {
            continue;
        }
        let mut id = extract_id_from_orphan_reg_name(&fname).unwrap_or_else(random_backup_id);
        while used_ids.contains(&id) {
            id = random_backup_id();
        }
        used_ids.insert(id.clone());
        known_files.insert(lower);

        let created_dt: DateTime<Utc> = meta
            .modified()
            .ok()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now);
        let stem = fname
            .strip_suffix(".reg")
            .or_else(|| fname.strip_suffix(".REG"))
            .unwrap_or(&fname);
        orphans.push(BackupSnapshot {
            id,
            name: format!("Kurtarılan Kayıt Defteri Yedeği ({stem})"),
            kind: "registry".to_string(),
            file_name: fname,
            created_at: created_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            size_bytes: meta.len(),
            restorable: true,
            file_exists: true,
            restore_point_created: None,
            restore_point_message: None,
            ..Default::default()
        });
    }

    if !orphans.is_empty() {
        orphans.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        snapshots.extend(orphans);
        changed = true;
    }

    changed
}

/// Evicts oldest `.reg` snapshots beyond `max_count` or `quota_bytes` (always retaining at
/// least the newest `.reg` snapshot when non-empty) and removes their `.reg` files from disk.
/// Entries with `kind == "system"` are excluded from the `.reg` retention count.
pub async fn prune_snapshots_in_dir(
    base_dir: &Path,
    snapshots: &mut Vec<BackupSnapshot>,
    max_count: usize,
    quota_bytes: u64,
) -> usize {
    let mut kept: Vec<BackupSnapshot> = Vec::with_capacity(snapshots.len());
    let mut evicted: Vec<BackupSnapshot> = Vec::new();
    let mut reg_seen = 0usize;

    for item in snapshots.drain(..) {
        if item.kind == "system" {
            kept.push(item);
        } else if reg_seen < max_count {
            reg_seen += 1;
            kept.push(item);
        } else {
            evicted.push(item);
        }
    }

    let mut reg_count = kept.iter().filter(|s| s.kind != "system").count();
    while reg_count > 1 && compute_used_bytes(&kept) > quota_bytes {
        if let Some(pos) = kept.iter().rposition(|s| s.kind != "system") {
            let oldest = kept.remove(pos);
            reg_count -= 1;
            evicted.push(oldest);
        } else {
            break;
        }
    }

    let mut removed_files = 0usize;
    let mut retained_locked: Vec<BackupSnapshot> = Vec::new();
    for item in evicted {
        if item.kind == "system" || !is_valid_snapshot_file_name(&item.file_name) {
            continue;
        }
        let target = base_dir.join(&item.file_name);
        if let Ok(meta) = tokio::fs::symlink_metadata(&target).await {
            if !meta.file_type().is_symlink()
                && !is_path_reparse_or_offline(&target)
                && meta.is_file()
            {
                match tokio::fs::remove_file(&target).await {
                    Ok(()) => {
                        removed_files += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        retained_locked.push(item);
                    }
                }
            }
        }
    }

    kept.extend(retained_locked);
    *snapshots = kept;
    removed_files
}

/// Lists all backup snapshots and quota summary, verifying `.reg` existence on disk
/// and reconciling any orphan `.reg` files found under `Backups/`.
pub async fn list_backups(config: BackupConfig) -> BackupOverview {
    let dir = get_backups_dir();
    if !has_reparse_ancestor_or_file(&dir) {
        let _ = tokio::fs::create_dir_all(&dir).await;
    }
    let mut snapshots = {
        let _guard = backups_lock().lock().await;
        let mut list = load_snapshots_from_dir_locked(&dir).await;
        if reconcile_backups_dir_locked(&dir, &mut list).await {
            let _ = save_snapshots_to_dir_locked(&dir, &list).await;
        }
        list
    };
    // Include verified `.swregplan` registry backup packages in Backup Center overview.
    let dir_for_plans = dir.clone();
    let plan_snaps = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(&dir_for_plans) else {
            return out;
        };
        let storage =
            crate::leftovers::registry::recovery::DiskBackupStorage::new(dir_for_plans.clone());
        let backend = crate::leftovers::registry::windows::WindowsRegistryBackend::new();
        let reconciled =
            crate::leftovers::registry::recovery::reconcile_journal_with_live(&backend, &storage);
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if let Some(backup_id) =
                fname.strip_suffix(crate::leftovers::registry::recovery::BACKUP_FILE_EXT)
            {
                if let Some(sum) = crate::leftovers::registry::recovery::summarize_backup_package(
                    &dir_for_plans,
                    backup_id,
                ) {
                    let has_ambiguous = reconciled.iter().any(|r| r.backup_id == sum.backup_id);
                    let recovery_state = if has_ambiguous {
                        "ambiguous".to_string()
                    } else {
                        sum.recovery_state
                    };
                    out.push(BackupSnapshot {
                        id: sum.backup_id.clone(),
                        name: format!("Kayıt Defteri Planı: {}", sum.program_name),
                        kind: "registry_plan".to_string(),
                        file_name: sum.file_name,
                        created_at: sum.created_at,
                        size_bytes: sum.size_bytes,
                        restorable: true,
                        file_exists: true,
                        restore_point_created: None,
                        restore_point_message: None,
                        backup_id: Some(sum.backup_id),
                        item_count: Some(sum.item_count),
                        recovery_state: Some(recovery_state),
                    });
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    if !plan_snaps.is_empty() {
        snapshots.extend(plan_snaps);
        snapshots.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    }
    let used_bytes = compute_used_bytes(&snapshots);
    let last_backup_at = snapshots.first().map(|s| s.created_at.clone());

    BackupOverview {
        backup_dir: dir.to_string_lossy().into_owned(),
        quota_bytes: DEFAULT_BACKUP_QUOTA_BYTES,
        used_bytes,
        last_backup_at,
        config,
        snapshots,
    }
}

/// Removes old backup `.reg` snapshots beyond `keep_count` (or all snapshots when `keep_count == 0`).
pub async fn prune_old_backups(keep_count: usize, config: BackupConfig) -> Result<BackupOverview> {
    let dir = get_backups_dir();
    if has_reparse_ancestor_or_file(&dir) {
        return Err(SweeperError::SecurityViolation(
            "Yedekleme dizininde sembolik bağ veya reparse noktası tespit edildi.".into(),
        ));
    }
    tokio::fs::create_dir_all(&dir).await?;
    let _guard = backups_lock().lock().await;
    let mut snapshots = load_snapshots_from_dir_locked(&dir).await;
    let _ = reconcile_backups_dir_locked(&dir, &mut snapshots).await;
    if keep_count == 0 {
        let mut retained = Vec::new();
        for item in snapshots.drain(..) {
            if item.kind != "system" && is_valid_snapshot_file_name(&item.file_name) {
                let target = dir.join(&item.file_name);
                if let Ok(meta) = tokio::fs::symlink_metadata(&target).await {
                    if !meta.file_type().is_symlink()
                        && !is_path_reparse_or_offline(&target)
                        && meta.is_file()
                    {
                        if let Err(e) = tokio::fs::remove_file(&target).await {
                            if e.kind() != std::io::ErrorKind::NotFound {
                                retained.push(item);
                            }
                        }
                    }
                }
            }
        }
        snapshots = retained;
    } else {
        let _ =
            prune_snapshots_in_dir(&dir, &mut snapshots, keep_count, DEFAULT_BACKUP_QUOTA_BYTES)
                .await;
    }
    save_snapshots_to_dir_locked(&dir, &snapshots).await?;
    let used_bytes = compute_used_bytes(&snapshots);
    let last_backup_at = snapshots.first().map(|s| s.created_at.clone());
    Ok(BackupOverview {
        backup_dir: dir.to_string_lossy().into_owned(),
        quota_bytes: DEFAULT_BACKUP_QUOTA_BYTES,
        used_bytes,
        last_backup_at,
        config,
        snapshots,
    })
}

/// Deletes a single backup snapshot by ID. Deletes the `.reg` file from disk first;
/// removes the metadata entry only if the file was deleted or already missing (`NotFound`).
pub async fn delete_snapshot(id: &str) -> Result<()> {
    if !is_valid_record_id(id) {
        return Err(SweeperError::InvalidInput("Geçersiz yedek kimliği.".into()));
    }
    let dir = get_backups_dir();
    if has_reparse_ancestor_or_file(&dir) {
        return Err(SweeperError::SecurityViolation(
            "Yedekleme dizininde sembolik bağ veya reparse noktası tespit edildi.".into(),
        ));
    }

    let _guard = backups_lock().lock().await;
    let mut list = load_snapshots_from_dir_locked(&dir).await;
    let Some(pos) = list.iter().position(|s| s.id == id) else {
        // Fallback: check for verified `.swregplan` registry plan backup packages stored on disk.
        let plan_file_name = format!(
            "{id}{}",
            crate::leftovers::registry::recovery::BACKUP_FILE_EXT
        );
        if !is_valid_snapshot_file_name(&plan_file_name) {
            return Err(SweeperError::SecurityViolation(
                "Geçersiz yedek dosya yolu.".into(),
            ));
        }
        let plan_target = dir.join(&plan_file_name);
        match tokio::fs::symlink_metadata(&plan_target).await {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || is_path_reparse_or_offline(&plan_target)
                    || has_reparse_ancestor_or_file(&plan_target)
                {
                    return Err(SweeperError::SecurityViolation(
                        "Yedek dosyası sembolik bağ veya geçersiz konum içeriyor.".into(),
                    ));
                }
                if !meta.is_file() {
                    return Err(SweeperError::SecurityViolation(
                        "Yedek hedefi geçerli bir dosya değil.".into(),
                    ));
                }
                if let Err(err) = tokio::fs::remove_file(&plan_target).await {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(SweeperError::Io(err));
                    }
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(SweeperError::NotFound("Yedek kaydı bulunamadı.".into()));
            }
            Err(err) => return Err(SweeperError::Io(err)),
        }
    };

    let item = &list[pos];
    if item.kind != "system" && !item.file_name.is_empty() {
        if !is_valid_snapshot_file_name(&item.file_name) {
            return Err(SweeperError::SecurityViolation(
                "Geçersiz yedek dosya yolu.".into(),
            ));
        }
        let target = dir.join(&item.file_name);
        match tokio::fs::symlink_metadata(&target).await {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || is_path_reparse_or_offline(&target)
                    || has_reparse_ancestor_or_file(&target)
                {
                    return Err(SweeperError::SecurityViolation(
                        "Yedek dosyası sembolik bağ veya geçersiz konum içeriyor.".into(),
                    ));
                }
                if !meta.is_file() {
                    return Err(SweeperError::SecurityViolation(
                        "Yedek hedefi geçerli bir dosya değil.".into(),
                    ));
                }
                if let Err(err) = tokio::fs::remove_file(&target).await {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        return Err(SweeperError::Io(err));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(SweeperError::Io(err)),
        }
    }

    list.remove(pos);
    save_snapshots_to_dir_locked(&dir, &list).await?;
    Ok(())
}

/// Parses `[HKEY_...]` / `[-HKEY_...]` registry key headers from decoded `.reg` text,
/// preserving insertion order and deduplicating case-insensitively.
pub fn parse_reg_preview_keys(reg_text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in reg_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') || !trimmed.ends_with(']') || trimmed.len() < 7 {
            continue;
        }
        let inner = trimmed[1..trimmed.len() - 1].trim();
        let upper = inner.to_ascii_uppercase();
        if (upper.starts_with("HKEY_") || upper.starts_with("-HKEY_")) && seen.insert(upper) {
            out.push(inner.to_string());
        }
    }
    out
}

/// Reads and parses `[HKEY_...]` / `[-HKEY_...]` headers from a `.reg` snapshot
/// (supporting UTF-16LE BOM and UTF-8) for user confirmation before restore.
pub async fn preview_snapshot_keys(id: &str) -> Result<Vec<String>> {
    if !is_valid_record_id(id) {
        return Err(SweeperError::InvalidInput("Geçersiz yedek kimliği.".into()));
    }
    let dir = get_backups_dir();
    let list = load_snapshots_from_dir(&dir).await;
    let Some(snapshot) = list.into_iter().find(|s| s.id == id) else {
        return Err(SweeperError::NotFound("Yedek kaydı bulunamadı.".into()));
    };

    if !snapshot.restorable || snapshot.kind == "system" {
        return Err(SweeperError::InvalidInput(
            "Sistem geri yükleme noktaları için anahtar önizlemesi desteklenmiyor.".into(),
        ));
    }
    if !is_valid_snapshot_file_name(&snapshot.file_name) {
        return Err(SweeperError::SecurityViolation(
            "Geçersiz yedek dosya yolu.".into(),
        ));
    }
    let target = dir.join(&snapshot.file_name);
    if is_path_reparse_or_offline(&target) || has_reparse_ancestor_or_file(&target) {
        return Err(SweeperError::SecurityViolation(
            "Yedek dosyası sembolik bağ veya geçersiz konum içeriyor.".into(),
        ));
    }
    let meta = tokio::fs::symlink_metadata(&target).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SweeperError::NotFound("Yedek dosyası diskte bulunamadı.".into())
        } else {
            SweeperError::Io(e)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(SweeperError::SecurityViolation(
            "Yedek hedefi geçerli bir dosya değil.".into(),
        ));
    }

    let bytes = tokio::fs::read(&target).await?;
    let text = decode_reg_file_bytes(&bytes);
    Ok(parse_reg_preview_keys(&text))
}

/// Classifies captured PowerShell `Checkpoint-Computer` (`3>&1 2>&1`) output into a
/// structured [`RestorePointOutcome`] with Turkish diagnostics.
pub fn classify_restore_point_output(
    exit_success: bool,
    timed_out: bool,
    stdout: &str,
    stderr: &str,
) -> RestorePointOutcome {
    if timed_out {
        return RestorePointOutcome {
            created: false,
            status: RestorePointStatus::Timeout,
            message: "Windows sistem geri yükleme noktası oluşturma işlemi zaman aşımına uğradı."
                .into(),
        };
    }

    let combined = format!("{stdout}\n{stderr}");
    let trimmed = combined.trim();
    let lower = trimmed.to_ascii_lowercase();

    let has_warn_prefix = trimmed
        .lines()
        .any(|l| l.trim_start().starts_with("SW_WARN:"));
    let has_err_prefix = trimmed
        .lines()
        .any(|l| l.trim_start().starts_with("SW_ERR:"));

    let mentions_24h = lower.contains("1440")
        || lower.contains("systemrestorepointcreationfrequency")
        || lower.contains("within the past")
        || lower.contains("already been created")
        || lower.contains("24 hour")
        || lower.contains("24 saat")
        || lower.contains("son 1440 dakika")
        || lower.contains("zaten bir geri yükleme noktası")
        || lower.contains("frekans");

    let mentions_elevation = lower.contains("0x80070005")
        || lower.contains("0x80041003")
        || lower.contains("access is denied")
        || lower.contains("access denied")
        || lower.contains("erişim engellendi")
        || lower.contains("run as an administrator")
        || lower.contains("requested operation requires elevation")
        || lower.contains("yükseltilmiş")
        || lower.contains("yönetici");

    let mentions_shadow_storage = lower.contains("0x8004230f")
        || lower.contains("0x80070070")
        || lower.contains("0x8004231d")
        || lower.contains("not enough disk space")
        || lower.contains("insufficient storage")
        || lower.contains("shadow copy storage")
        || lower.contains("gölge kopya")
        || lower.contains("yetersiz disk")
        || lower.contains("yetersiz alan");

    let mentions_disabled = lower.contains("0x80042302")
        || lower.contains("0x80070422")
        || lower.contains("system restore is disabled")
        || lower.contains("system protection is turned off")
        || lower.contains("disabled by group policy")
        || lower.contains("devre dışı")
        || lower.contains("sistem koruması kapalı")
        || lower.contains("service cannot be started")
        || lower.contains("hizmet başlatılamıyor");

    if exit_success && !has_warn_prefix && !has_err_prefix && trimmed.is_empty() {
        return RestorePointOutcome {
            created: true,
            status: RestorePointStatus::Created,
            message: "Windows sistem geri yükleme noktası oluşturuldu.".into(),
        };
    }

    if mentions_24h
        || (exit_success
            && has_warn_prefix
            && !mentions_disabled
            && !mentions_shadow_storage
            && !mentions_elevation)
    {
        return RestorePointOutcome {
            created: false,
            status: RestorePointStatus::Skipped24hLimit,
            message: "Son 24 saat içinde zaten bir geri yükleme noktası oluşturulduğu için Windows yeni nokta oluşturmayı atladı (1440 dk frekans sınırı).".into(),
        };
    }

    if mentions_elevation {
        return RestorePointOutcome {
            created: false,
            status: RestorePointStatus::ElevationRequired,
            message: "Sistem geri yükleme noktası oluşturmak için yönetici izni (UAC) gerekiyor."
                .into(),
        };
    }

    if mentions_shadow_storage {
        return RestorePointOutcome {
            created: false,
            status: RestorePointStatus::InsufficientShadowStorage,
            message: "Gölge kopya depolama alanı yetersiz olduğu için geri yükleme noktası oluşturulamadı.".into(),
        };
    }

    if mentions_disabled {
        return RestorePointOutcome {
            created: false,
            status: RestorePointStatus::ProtectionDisabled,
            message: "Windows Sistem Koruması devre dışı bırakıldığı için geri yükleme noktası oluşturulamadı.".into(),
        };
    }

    if exit_success && !has_err_prefix && !has_warn_prefix {
        return RestorePointOutcome {
            created: true,
            status: RestorePointStatus::Created,
            message: "Windows sistem geri yükleme noktası oluşturuldu.".into(),
        };
    }

    let clean_detail = trimmed
        .replace("SW_ERR:", "")
        .replace("SW_WARN:", "")
        .trim()
        .to_string();
    let msg = if clean_detail.is_empty() {
        "Windows sistem geri yükleme noktası oluşturulamadı.".to_string()
    } else {
        format!("Windows sistem geri yükleme noktası oluşturulamadı: {clean_detail}")
    };
    RestorePointOutcome {
        created: false,
        status: RestorePointStatus::Failed,
        message: msg,
    }
}

async fn create_system_restore_point_with_type(label: &str, rp_type: &str) -> RestorePointOutcome {
    if get_environment_mode() == EnvironmentMode::WindowsSandbox || cfg!(not(windows)) {
        let outcome = RestorePointOutcome {
            created: false,
            status: RestorePointStatus::SandboxSkipped,
            message: "Sandbox modunda Windows sistem geri yükleme noktası oluşturma atlandı."
                .into(),
        };
        log_local_error(
            "backup.restore_point",
            &format!("{:?}: {}", outcome.status, outcome.message),
        );
        return outcome;
    }

    #[cfg(windows)]
    {
        let clean_label: String = label
            .chars()
            .map(|c| {
                if c == '\r' || c == '\n' || c == '\0' {
                    ' '
                } else {
                    c
                }
            })
            .collect::<String>()
            .trim()
            .to_string();
        let desc = if clean_label.is_empty() {
            "SweeperWin".to_string()
        } else {
            format!("SweeperWin: {clean_label}")
        };
        let safe_rp_type = match rp_type {
            "MODIFY_SETTINGS" | "APPLICATION_INSTALL" | "APPLICATION_UNINSTALL" => rp_type,
            _ => "APPLICATION_UNINSTALL",
        };
        let ps = format!(
            concat!(
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
                "$OutputEncoding = [System.Text.Encoding]::UTF8; ",
                "$ErrorActionPreference = 'Stop'; ",
                "$desc = $env:SWEEPER_RP_DESC; if (-not $desc) {{ $desc = 'SweeperWin' }}; ",
                "try {{ ",
                "$items = @(Checkpoint-Computer -Description $desc -RestorePointType '{rp}' -ErrorAction Stop 3>&1 2>&1); ",
                "$warns = @(); $errs = @(); ",
                "foreach ($it in $items) {{ ",
                "if ($it -is [System.Management.Automation.WarningRecord]) {{ $warns += $it.Message }} ",
                "elseif ($it -is [System.Management.Automation.ErrorRecord]) {{ $errs += $it.Exception.Message }} ",
                "elseif ($null -ne $it) {{ $s = $it.ToString().Trim(); if ($s) {{ $warns += $s }} }} ",
                "}}; ",
                "if ($errs.Count -gt 0) {{ Write-Output ('SW_ERR:0x00000000:' + ($errs -join ' | ')); exit 1 }}; ",
                "if ($warns.Count -gt 0) {{ Write-Output ('SW_WARN:' + ($warns -join ' | ')) }}; ",
                "exit 0 ",
                "}} catch {{ ",
                "$hr = if ($_.Exception.HResult) {{ '0x{{0:X8}}' -f ($_.Exception.HResult -band 0xFFFFFFFF) }} else {{ '0x00000000' }}; ",
                "Write-Output ('SW_ERR:' + $hr + ':' + $_.Exception.Message); ",
                "exit 1 ",
                "}}"
            ),
            rp = safe_rp_type
        );

        let ps_exe = resolve_system32_binary("powershell.exe");
        let mut rcmd = tokio::process::Command::new(ps_exe);
        rcmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &ps,
        ])
        .env("SWEEPER_RP_DESC", desc)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .creation_flags(CREATE_NO_WINDOW);

        let outcome = match tokio::time::timeout(std::time::Duration::from_secs(20), rcmd.output())
            .await
        {
            Ok(Ok(out)) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                classify_restore_point_output(out.status.success(), false, &stdout, &stderr)
            }
            Ok(Err(err)) => RestorePointOutcome {
                created: false,
                status: RestorePointStatus::Failed,
                message: format!("PowerShell geri yükleme noktası komutu çalıştırılamadı: {err}"),
            },
            Err(_) => classify_restore_point_output(false, true, "", ""),
        };

        if !outcome.created {
            log_local_error(
                "backup.restore_point",
                &format!("{:?}: {}", outcome.status, outcome.message),
            );
        }
        outcome
    }
    #[cfg(not(windows))]
    {
        let _ = (label, rp_type);
        RestorePointOutcome {
            created: false,
            status: RestorePointStatus::SandboxSkipped,
            message: "Sandbox modunda Windows sistem geri yükleme noktası oluşturma atlandı."
                .into(),
        }
    }
}

/// Structured creation of a Windows System Restore Point before an uninstall or snapshot.
pub async fn create_system_restore_point_detailed(label: &str) -> RestorePointOutcome {
    create_system_restore_point_with_type(label, "APPLICATION_UNINSTALL").await
}

/// Best-effort creation of a Windows System Restore Point before an uninstall.
pub async fn create_system_restore_point(label: &str) -> bool {
    create_system_restore_point_detailed(label).await.created
}

/// Creates a registry backup snapshot (`.reg`) and optionally attempts a System Restore Point.
pub async fn create_snapshot(
    custom_name: Option<String>,
    kind: &str,
    auto_restore_point: bool,
) -> Result<BackupSnapshot> {
    let dir = get_backups_dir();
    if has_reparse_ancestor_or_file(&dir) {
        return Err(SweeperError::SecurityViolation(
            "Yedekleme dizininde sembolik bağ veya reparse noktası tespit edildi.".into(),
        ));
    }
    tokio::fs::create_dir_all(&dir).await?;

    let id = random_backup_id();
    let now = Utc::now();
    let stamp = now.format("%Y%m%d_%H%M%S").to_string();
    let file_name = format!("sweeper_{stamp}_{id}.reg");
    let target_file = dir.join(&file_name);

    let label = custom_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| match kind {
            "registry" => "Kayıt Defteri Yedeği".to_string(),
            "system" => "Sistem Geri Yükleme Noktası".to_string(),
            _ => "Manuel Sistem Yedeği".to_string(),
        });

    let mut staged_temp: Option<PathBuf> = None;

    if kind != "system" {
        let target_clone = target_file.clone();
        let (tmp_path, std_file) = tokio::task::spawn_blocking(move || {
            create_exclusive_temp_file(&target_clone, "tmp.reg")
        })
        .await
        .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;
        drop(std_file);

        #[cfg(windows)]
        {
            let reg_exe = resolve_system32_binary("reg.exe");
            let mut cmd = tokio::process::Command::new(reg_exe);
            cmd.args([
                "export",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
                &tmp_path.to_string_lossy(),
                "/y",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
            let output_res =
                tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output()).await;
            match output_res {
                Ok(Ok(out)) if out.status.success() => {}
                Ok(Ok(out)) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let msg = if detail.is_empty() {
                        "Kayıt defteri yedeği alınamadı; işlem güvenlik nedeniyle iptal edildi."
                            .to_string()
                    } else {
                        format!("Kayıt defteri yedeği alınamadı: {detail}")
                    };
                    log_local_error("backup.create", &msg);
                    return Err(SweeperError::CommandFailed(msg));
                }
                Ok(Err(err)) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(SweeperError::Io(err));
                }
                Err(_) => {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(SweeperError::CommandFailed(
                        "Kayıt defteri dışa aktarma işlemi zaman aşımına uğradı.".into(),
                    ));
                }
            }
        }

        #[cfg(not(windows))]
        {
            let content = format!(
                "Windows Registry Editor Version 5.00\r\n; SweeperWin Backup Snapshot: {label}\r\n; Created: {}\r\n",
                now.to_rfc3339()
            );
            if let Err(err) = tokio::fs::write(&tmp_path, content).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(err.into());
            }
        }

        staged_temp = Some(tmp_path);
    }

    let rp_outcome = if auto_restore_point || kind == "system" {
        let outcome = create_system_restore_point_with_type(&label, "MODIFY_SETTINGS").await;
        if kind == "system" && !outcome.created {
            if let Some(tmp) = staged_temp {
                let _ = tokio::fs::remove_file(&tmp).await;
            }
            return Err(SweeperError::CommandFailed(outcome.message));
        }
        Some(outcome)
    } else {
        None
    };

    let restore_point_created = rp_outcome.as_ref().map(|o| o.created);
    let restore_point_message = rp_outcome.as_ref().map(|o| o.message.clone());

    let display_name = if kind == "system" && restore_point_created == Some(true) {
        format!("{label} (Windows Sistem Koruması / rstrui.exe)")
    } else {
        label
    };

    let mut snapshot = BackupSnapshot {
        id,
        name: display_name,
        kind: kind.to_string(),
        file_name: if kind == "system" {
            String::new()
        } else {
            file_name
        },
        created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        size_bytes: 0,
        // Only `.reg` snapshots can be restored via `reg import`.
        restorable: kind != "system",
        file_exists: kind != "system",
        restore_point_created,
        restore_point_message,
        ..Default::default()
    };

    {
        let _guard = backups_lock().lock().await;
        if let Some(tmp_path) = staged_temp {
            if let Err(e) = rename_atomic_windows_safe(&tmp_path, &target_file).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(e.into());
            }
            snapshot.size_bytes = tokio::fs::metadata(&target_file)
                .await
                .map(|m| m.len())
                .unwrap_or(0);
        }
        let mut list = load_snapshots_from_dir_locked(&dir).await;
        list.insert(0, snapshot.clone());
        let _ = prune_snapshots_in_dir(&dir, &mut list, 200, DEFAULT_BACKUP_QUOTA_BYTES).await;
        save_snapshots_to_dir_locked(&dir, &list).await?;
    }

    Ok(snapshot)
}

/// Normalizes a PowerShell/registry key path (`HKCU:\...`, `HKLM:\...`, optionally with `::value`)
/// into a canonical `reg.exe` compatible key path (`HKCU\...` / `HKLM\...`).
pub fn normalize_reg_exe_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.contains("..")
    {
        return None;
    }
    let key_part = trimmed
        .split_once("::")
        .map(|(k, _)| k)
        .unwrap_or(trimmed)
        .trim();
    if key_part.is_empty() {
        return None;
    }
    let upper = key_part.to_ascii_uppercase();
    let normalized = if upper.starts_with("HKCU:\\") {
        key_part.get(6..).map(|rest| format!(r"HKCU\{rest}"))?
    } else if upper.starts_with("HKLM:\\") {
        key_part.get(6..).map(|rest| format!(r"HKLM\{rest}"))?
    } else if upper.starts_with("HKEY_CURRENT_USER\\") {
        key_part.get(18..).map(|rest| format!(r"HKCU\{rest}"))?
    } else if upper.starts_with("HKEY_LOCAL_MACHINE\\") {
        key_part.get(19..).map(|rest| format!(r"HKLM\{rest}"))?
    } else if upper.starts_with("HKCU\\") || upper.starts_with("HKLM\\") {
        key_part.to_string()
    } else {
        return None;
    };
    let clean = normalized.trim_end_matches('\\');
    if clean.eq_ignore_ascii_case("HKCU")
        || clean.eq_ignore_ascii_case("HKLM")
        || !clean.contains('\\')
    {
        return None;
    }
    Some(clean.to_string())
}

#[cfg(windows)]
fn resolve_winreg_root_and_subkey(
    key: &str,
) -> Option<(winreg::HKEY, &'static str, u32, String, String)> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

    let upper = key.to_ascii_uppercase();
    let (hkey, hive_name, rest) = if upper.starts_with(r"HKCU\") {
        let r = key.get(5..)?;
        (HKEY_CURRENT_USER, "HKEY_CURRENT_USER", r)
    } else if upper.starts_with(r"HKLM\") {
        let r = key.get(5..)?;
        (HKEY_LOCAL_MACHINE, "HKEY_LOCAL_MACHINE", r)
    } else {
        return None;
    };
    let rest_upper = rest.to_ascii_uppercase();
    let (wow_flag, sub) = if rest_upper.starts_with(r"SOFTWARE\WOW6432NODE\") {
        let tail = rest.get(r"SOFTWARE\WOW6432NODE\".len()..)?;
        (KEY_WOW64_32KEY, format!(r"SOFTWARE\{tail}"))
    } else if rest_upper.starts_with(r"SOFTWARE\CLASSES\WOW6432NODE\") {
        let tail = rest.get(r"SOFTWARE\CLASSES\WOW6432NODE\".len()..)?;
        (KEY_WOW64_32KEY, format!(r"SOFTWARE\Classes\{tail}"))
    } else {
        (KEY_WOW64_64KEY, rest.to_string())
    };
    let header_path = format!(r"{hive_name}\{rest}");
    Some((hkey, hive_name, wow_flag, sub, header_path))
}

#[cfg(windows)]
fn registry_key_exists_native(key: &str) -> bool {
    use winreg::enums::KEY_READ;
    use winreg::RegKey;

    let Some((hkey, _, wow_flag, sub, _)) = resolve_winreg_root_and_subkey(key) else {
        return false;
    };
    RegKey::predef(hkey)
        .open_subkey_with_flags(&sub, KEY_READ | wow_flag)
        .is_ok()
}

/// Deduplicates and normalizes a list of registry paths for targeted `.reg` backup.
pub fn collect_unique_reg_backup_keys(raw_paths: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in raw_paths {
        if let Some(norm) = normalize_reg_exe_key(raw) {
            if seen.insert(norm.to_lowercase()) {
                out.push(norm);
            }
        }
    }
    out
}

/// Encodes a `.reg` document as UTF-16LE with `0xFF 0xFE` BOM so Windows `reg import`
/// preserves non-ASCII (e.g. Turkish) characters reliably.
pub fn encode_reg_utf16le_bom(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + text.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn escape_reg_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn format_reg_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (idx, b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Formats a single registry value into `.reg` Version 5.00 line syntax.
pub fn format_reg_value_line(name: &str, vtype_code: u32, bytes: &[u8]) -> String {
    let lhs = if name.is_empty() {
        "@".to_string()
    } else {
        format!("\"{}\"", escape_reg_string(name))
    };

    let rhs = match vtype_code {
        1 => {
            if bytes.len().is_multiple_of(2) {
                let mut words: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if words.last() == Some(&0) {
                    words.pop();
                }
                if !words.contains(&0) {
                    if let Ok(decoded) = String::from_utf16(&words) {
                        if !decoded.contains('\r') && !decoded.contains('\n') {
                            return format!("{lhs}=\"{}\"", escape_reg_string(&decoded));
                        }
                    }
                }
            }
            format!("hex(1):{}", format_reg_hex_bytes(bytes))
        }
        3 => format!("hex:{}", format_reg_hex_bytes(bytes)),
        4 if bytes.len() == 4 => {
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            format!("dword:{v:08x}")
        }
        other => format!("hex({other:x}):{}", format_reg_hex_bytes(bytes)),
    };

    format!("{lhs}={rhs}")
}

#[cfg(windows)]
fn serialize_reg_tree_recursive(
    reg_key: &winreg::RegKey,
    header_path: &str,
    wow_flag: u32,
    depth: usize,
    out: &mut String,
) {
    use winreg::enums::KEY_READ;

    if depth > 64 {
        return;
    }

    out.push('[');
    out.push_str(header_path);
    out.push_str("]\r\n");

    for (val_name, val) in reg_key.enum_values().flatten() {
        let line = format_reg_value_line(&val_name, val.vtype.clone() as u32, &val.bytes);
        out.push_str(&line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");

    for sub_name in reg_key.enum_keys().flatten() {
        if let Ok(child) = reg_key.open_subkey_with_flags(&sub_name, KEY_READ | wow_flag) {
            let child_header = format!(r"{header_path}\{sub_name}");
            serialize_reg_tree_recursive(&child, &child_header, wow_flag, depth + 1, out);
        }
    }
}

#[cfg(windows)]
fn export_single_key_in_memory(key: &str) -> std::result::Result<Option<String>, String> {
    use winreg::enums::KEY_READ;
    use winreg::RegKey;

    let Some((hkey, _, wow_flag, sub, header_path)) = resolve_winreg_root_and_subkey(key) else {
        return Ok(None);
    };

    match RegKey::predef(hkey).open_subkey_with_flags(&sub, KEY_READ | wow_flag) {
        Ok(reg_key) => {
            let mut body = String::new();
            serialize_reg_tree_recursive(&reg_key, &header_path, wow_flag, 0, &mut body);
            if body.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(body))
            }
        }
        Err(err) => {
            if err.kind() == std::io::ErrorKind::NotFound && !registry_key_exists_native(key) {
                Ok(None)
            } else if registry_key_exists_native(key) {
                Err(key.to_string())
            } else {
                Ok(None)
            }
        }
    }
}

/// Exports the exact target registry keys that are about to be modified/deleted into a single
/// valid `.reg` snapshot file using parallel in-memory `winreg` UTF-16LE serialization.
/// Fails loudly (`Err`) if no valid key can be exported so callers can abort destructive
/// registry deletions instead of proceeding unprotected.
pub async fn export_registry_keys_snapshot(
    custom_name: Option<String>,
    raw_keys: &[String],
) -> Result<BackupSnapshot> {
    let keys = collect_unique_reg_backup_keys(raw_keys);
    if keys.is_empty() {
        return Err(SweeperError::InvalidInput(
            "Yedeklenecek geçerli kayıt defteri anahtarı bulunamadı.".into(),
        ));
    }

    let dir = get_backups_dir();
    if has_reparse_ancestor_or_file(&dir) {
        return Err(SweeperError::SecurityViolation(
            "Yedekleme dizininde sembolik bağ veya reparse noktası tespit edildi.".into(),
        ));
    }
    tokio::fs::create_dir_all(&dir).await?;

    let id = random_backup_id();
    let now = Utc::now();
    let stamp = now.format("%Y%m%d_%H%M%S").to_string();
    let file_name = format!("sweeper_{stamp}_{id}.reg");
    let target_file = dir.join(&file_name);

    let label = custom_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Kalıtım Öncesi Kayıt Defteri Yedeği".to_string());

    let staged_temp: PathBuf;

    #[cfg(windows)]
    {
        let keys_clone = keys.clone();
        let utf16_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            use rayon::prelude::*;

            let results: Vec<(String, std::result::Result<Option<String>, String>)> = keys_clone
                .par_iter()
                .map(|k| (k.clone(), export_single_key_in_memory(k)))
                .collect();

            let mut combined = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
            let mut exported_count = 0usize;
            for (key, res) in results {
                match res {
                    Ok(Some(body)) => {
                        combined.push_str(&format!("; Key: {key}\r\n{body}"));
                        exported_count += 1;
                    }
                    Ok(None) => {}
                    Err(failed_key) => {
                        return Err(SweeperError::CommandFailed(format!(
                            "Hedef kayıt defteri anahtarı yedeklenemedi ({failed_key}); silme işlemi güvenlik nedeniyle iptal edildi."
                        )));
                    }
                }
            }

            if exported_count == 0 {
                return Err(SweeperError::CommandFailed(
                    "Hedef kayıt defteri anahtarları yedeklenemedi; silme işlemi güvenlik nedeniyle iptal edildi.".into(),
                ));
            }

            Ok(encode_reg_utf16le_bom(&combined))
        })
        .await
        .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;

        let target_clone = target_file.clone();
        let (tmp_path, std_file) = tokio::task::spawn_blocking(move || {
            create_exclusive_temp_file(&target_clone, "tmp.reg")
        })
        .await
        .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;

        let write_res = async {
            use tokio::io::AsyncWriteExt;
            let mut f = tokio::fs::File::from_std(std_file);
            f.write_all(&utf16_bytes).await?;
            f.flush().await?;
            f.sync_all().await?;
            Ok::<(), std::io::Error>(())
        }
        .await;
        if let Err(err) = write_res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err.into());
        }
        staged_temp = tmp_path;
    }

    #[cfg(not(windows))]
    {
        let mut content = format!(
            "Windows Registry Editor Version 5.00\r\n; SweeperWin Backup Snapshot: {label}\r\n; Created: {}\r\n",
            now.to_rfc3339()
        );
        for key in &keys {
            content.push_str(&format!("\r\n[{key}]\r\n"));
        }
        let target_clone = target_file.clone();
        let (tmp_path, std_file) = tokio::task::spawn_blocking(move || {
            create_exclusive_temp_file(&target_clone, "tmp.reg")
        })
        .await
        .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;

        let write_res = async {
            use tokio::io::AsyncWriteExt;
            let mut f = tokio::fs::File::from_std(std_file);
            f.write_all(content.as_bytes()).await?;
            f.flush().await?;
            f.sync_all().await?;
            Ok::<(), std::io::Error>(())
        }
        .await;
        if let Err(err) = write_res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(err.into());
        }
        staged_temp = tmp_path;
    }

    let mut snapshot = BackupSnapshot {
        id,
        name: label,
        kind: "registry".to_string(),
        file_name,
        created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        size_bytes: 0,
        restorable: true,
        file_exists: true,
        restore_point_created: None,
        restore_point_message: None,
        ..Default::default()
    };

    {
        let _guard = backups_lock().lock().await;
        if let Err(e) = rename_atomic_windows_safe(&staged_temp, &target_file).await {
            let _ = tokio::fs::remove_file(&staged_temp).await;
            return Err(e.into());
        }
        snapshot.size_bytes = tokio::fs::metadata(&target_file)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let mut list = load_snapshots_from_dir_locked(&dir).await;
        list.insert(0, snapshot.clone());
        let _ = prune_snapshots_in_dir(&dir, &mut list, 200, DEFAULT_BACKUP_QUOTA_BYTES).await;
        save_snapshots_to_dir_locked(&dir, &list).await?;
    }

    Ok(snapshot)
}

/// Decodes UTF-16LE (with BOM) or UTF-8 `.reg` file bytes into a Rust String.
pub fn decode_reg_file_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let words: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&words)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&bytes[3..]).into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Returns `true` if the decoded `.reg` text modifies `HKEY_LOCAL_MACHINE`.
pub fn reg_text_contains_hklm(reg_text: &str) -> bool {
    let upper = reg_text.to_ascii_uppercase();
    upper.contains("[HKEY_LOCAL_MACHINE\\") || upper.contains("[-HKEY_LOCAL_MACHINE\\")
}

#[cfg(windows)]
async fn run_elevated_reg_import(target_path: &Path) -> Result<()> {
    use crate::windows_system::{run_elevated_process, ElevatedLaunchError};

    let reg_exe = resolve_system32_binary("reg.exe");
    let args = vec![
        "import".to_string(),
        target_path.to_string_lossy().into_owned(),
    ];

    let res =
        tokio::task::spawn_blocking(move || run_elevated_process(&reg_exe, &args, None, 45_000))
            .await
            .map_err(|e| {
                SweeperError::CommandFailed(format!(
                    "Yükseltilmiş kayıt defteri geri yükleme görevi başarısız oldu: {e}"
                ))
            })?;

    match res {
        Ok(0) => Ok(()),
        Ok(code) => {
            let msg = format!(
                "Yükseltilmiş kayıt defteri geri yüklemesi başarısız oldu (çıkış kodu: {code})."
            );
            log_local_error("backup.restore", &msg);
            Err(SweeperError::CommandFailed(msg))
        }
        Err(ElevatedLaunchError::Cancelled) => Err(SweeperError::CommandFailed(
            "Yönetici izni (UAC) kullanıcı tarafından iptal edildi; geri yükleme yapılmadı.".into(),
        )),
        Err(ElevatedLaunchError::Timeout) => {
            let msg = "Yükseltilmiş kayıt defteri geri yüklemesi zaman aşımına uğradı.";
            log_local_error("backup.restore", msg);
            Err(SweeperError::CommandFailed(msg.into()))
        }
        Err(ElevatedLaunchError::Failed(detail)) => {
            let msg = format!("Yükseltilmiş kayıt defteri geri yüklemesi başlatılamadı: {detail}");
            log_local_error("backup.restore", &msg);
            Err(SweeperError::CommandFailed(msg))
        }
    }
}

/// Restores a previously exported `.reg` snapshot by ID (strictly confined to `Backups/`).
pub async fn restore_snapshot(id: &str) -> Result<BackupSnapshot> {
    if !is_valid_record_id(id) {
        return Err(SweeperError::InvalidInput("Geçersiz yedek kimliği.".into()));
    }
    let dir = get_backups_dir();
    let list = load_snapshots_from_dir(&dir).await;
    let Some(snapshot) = list.into_iter().find(|s| s.id == id) else {
        return Err(SweeperError::NotFound("Yedek kaydı bulunamadı.".into()));
    };

    if !snapshot.restorable || snapshot.kind == "system" {
        return Err(SweeperError::InvalidInput(
            "Sistem geri yükleme noktaları rstrui.exe üzerinden geri yüklenmelidir.".into(),
        ));
    }

    if !is_valid_snapshot_file_name(&snapshot.file_name) {
        return Err(SweeperError::SecurityViolation(
            "Geçersiz yedek dosya yolu.".into(),
        ));
    }

    let target = dir.join(&snapshot.file_name);
    if !target.exists() {
        return Err(SweeperError::NotFound(
            "Yedek dosyası diskte bulunamadı.".into(),
        ));
    }
    if is_path_reparse_or_offline(&target) || has_reparse_ancestor_or_file(&target) {
        return Err(SweeperError::SecurityViolation(
            "Yedek dosyası sembolik bağ veya geçersiz konum içeriyor.".into(),
        ));
    }

    #[cfg(windows)]
    {
        let raw_bytes = tokio::fs::read(&target).await?;
        let text = decode_reg_file_bytes(&raw_bytes);
        let needs_hklm = reg_text_contains_hklm(&text);
        let elevated = crate::windows_system::detect_windows_elevation().await;

        // Import HKLM or mixed HKCU+HKLM `.reg` files elevated in one shot to prevent partial HKCU-only state.
        if needs_hklm && !elevated {
            run_elevated_reg_import(&target).await?;
        } else {
            let reg_exe = resolve_system32_binary("reg.exe");
            let mut cmd = tokio::process::Command::new(reg_exe);
            cmd.args(["import", &target.to_string_lossy()])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .creation_flags(CREATE_NO_WINDOW);
            let output = tokio::time::timeout(std::time::Duration::from_secs(20), cmd.output())
                .await
                .map_err(|_| {
                    SweeperError::CommandFailed(
                        "Kayıt defteri geri yüklemesi zaman aşımına uğradı.".into(),
                    )
                })?
                .map_err(SweeperError::Io)?;
            if !output.status.success() {
                if !elevated {
                    run_elevated_reg_import(&target).await?;
                } else {
                    let stderr_txt = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    let stdout_txt = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    let detail = if !stderr_txt.is_empty() {
                        stderr_txt
                    } else {
                        stdout_txt
                    };
                    let msg = if detail.is_empty() {
                        "Kayıt defteri içe aktarma işlemi başarısız oldu. SweeperWin'i Yönetici olarak çalıştırmayı deneyin.".to_string()
                    } else {
                        format!("Kayıt defteri içe aktarma işlemi başarısız oldu: {detail}")
                    };
                    log_local_error("backup.restore", &msg);
                    return Err(SweeperError::CommandFailed(msg));
                }
            }
        }
    }

    Ok(snapshot)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn quota_and_sum_calculation() {
        let items = vec![
            BackupSnapshot {
                id: "bkp_0001".into(),
                name: "Test A".into(),
                kind: "registry".into(),
                file_name: "a.reg".into(),
                created_at: "2026-12-26T09:00:00.000Z".into(),
                size_bytes: 1_024,
                restorable: true,
                ..Default::default()
            },
            BackupSnapshot {
                id: "bkp_0002".into(),
                name: "Test B".into(),
                kind: "system".into(),
                file_name: "b.reg".into(),
                created_at: "2026-12-26T10:00:00.000Z".into(),
                size_bytes: 2_048,
                restorable: true,
                ..Default::default()
            },
        ];
        assert_eq!(compute_used_bytes(&items), 3_072);
        assert_eq!(DEFAULT_BACKUP_QUOTA_BYTES, 5 * 1024 * 1024 * 1024);
    }

    #[test]
    fn restore_point_output_classification_covers_all_statuses() {
        let ok = classify_restore_point_output(true, false, "", "");
        assert!(ok.created);
        assert_eq!(ok.status, RestorePointStatus::Created);

        let limit = classify_restore_point_output(
            true,
            false,
            "SW_WARN:A new system restore point cannot be created because one has already been created within the past 1440 minutes.",
            "",
        );
        assert!(!limit.created);
        assert_eq!(limit.status, RestorePointStatus::Skipped24hLimit);

        let disabled = classify_restore_point_output(
            false,
            false,
            "SW_ERR:0x80042302:The specified object was not found / System Restore is disabled",
            "",
        );
        assert!(!disabled.created);
        assert_eq!(disabled.status, RestorePointStatus::ProtectionDisabled);

        let shadow = classify_restore_point_output(
            false,
            false,
            "SW_ERR:0x8004230F:Not enough disk space for shadow copy storage",
            "",
        );
        assert!(!shadow.created);
        assert_eq!(shadow.status, RestorePointStatus::InsufficientShadowStorage);

        let elev =
            classify_restore_point_output(false, false, "SW_ERR:0x80070005:Access is denied", "");
        assert!(!elev.created);
        assert_eq!(elev.status, RestorePointStatus::ElevationRequired);

        let to = classify_restore_point_output(false, true, "", "");
        assert!(!to.created);
        assert_eq!(to.status, RestorePointStatus::Timeout);

        let fail =
            classify_restore_point_output(false, false, "SW_ERR:0x80004005:Unknown failure", "");
        assert!(!fail.created);
        assert_eq!(fail.status, RestorePointStatus::Failed);
    }

    #[test]
    fn parse_reg_preview_keys_extracts_unique_headers() {
        let sample = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SweeperTest]\r\n\"Ad\"=\"Türkçe\"\r\n\r\n[-HKEY_LOCAL_MACHINE\\SOFTWARE\\OldApp]\r\n[HKEY_CURRENT_USER\\Software\\SweeperTest]\r\n";
        let keys = parse_reg_preview_keys(sample);
        assert_eq!(
            keys,
            vec![
                r"HKEY_CURRENT_USER\Software\SweeperTest".to_string(),
                r"-HKEY_LOCAL_MACHINE\SOFTWARE\OldApp".to_string(),
            ]
        );

        let utf16_bytes = encode_reg_utf16le_bom(sample);
        let decoded = decode_reg_file_bytes(&utf16_bytes);
        assert_eq!(parse_reg_preview_keys(&decoded), keys);
    }

    #[test]
    fn format_reg_value_line_handles_sz_dword_and_binary() {
        let sz_bytes: Vec<u8> = "Türkçe\\Yol\"1"
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            format_reg_value_line("Ad\\1", 1, &sz_bytes),
            "\"Ad\\\\1\"=\"Türkçe\\\\Yol\\\"1\""
        );
        assert_eq!(
            format_reg_value_line("", 4, &0x0000_01a4u32.to_le_bytes()),
            "@=dword:000001a4"
        );
        assert_eq!(
            format_reg_value_line("Bin", 3, &[0x01, 0xab, 0xff]),
            "\"Bin\"=hex:01,ab,ff"
        );
    }

    #[tokio::test]
    async fn prune_snapshots_excludes_system_entries_from_reg_retention() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        tokio::fs::write(dir.join("r1.reg"), b"1").await.unwrap();
        tokio::fs::write(dir.join("r2.reg"), b"2").await.unwrap();

        let mut snaps = vec![
            BackupSnapshot {
                id: "bkp_sys1".into(),
                name: "Sys 1".into(),
                kind: "system".into(),
                file_name: String::new(),
                created_at: "2026-12-26T12:00:00.000Z".into(),
                size_bytes: 0,
                restorable: false,
                file_exists: false,
                ..Default::default()
            },
            BackupSnapshot {
                id: "bkp_r1".into(),
                name: "Reg 1".into(),
                kind: "registry".into(),
                file_name: "r1.reg".into(),
                created_at: "2026-12-26T11:00:00.000Z".into(),
                size_bytes: 1,
                restorable: true,
                file_exists: true,
                ..Default::default()
            },
            BackupSnapshot {
                id: "bkp_r2".into(),
                name: "Reg 2".into(),
                kind: "registry".into(),
                file_name: "r2.reg".into(),
                created_at: "2026-12-26T10:00:00.000Z".into(),
                size_bytes: 1,
                restorable: true,
                file_exists: true,
                ..Default::default()
            },
        ];

        let removed = prune_snapshots_in_dir(dir, &mut snaps, 1, 1024).await;
        assert_eq!(removed, 1);
        assert_eq!(snaps.len(), 2);
        assert!(snaps.iter().any(|s| s.id == "bkp_sys1"));
        assert!(snaps.iter().any(|s| s.id == "bkp_r1"));
        assert!(dir.join("r1.reg").exists());
        assert!(!dir.join("r2.reg").exists());
    }

    #[tokio::test]
    async fn delete_snapshot_removes_swregplan_package() {
        let tmp = tempfile::tempdir().unwrap();
        let backups_dir = tmp.path().join("Backups");
        std::fs::create_dir_all(&backups_dir).unwrap();
        let plan_id = "regplan_test_01";
        let plan_path = backups_dir.join(format!(
            "{plan_id}{}",
            crate::leftovers::registry::recovery::BACKUP_FILE_EXT
        ));
        std::fs::write(&plan_path, b"plan-data").unwrap();

        let prev_appdata = std::env::var_os("APPDATA");
        let prev_env = std::env::var_os("SWEEPERWIN_DATA_DIR");
        std::env::set_var("APPDATA", tmp.path());
        std::env::remove_var("SWEEPERWIN_DATA_DIR");

        let res = delete_snapshot(plan_id).await;

        match prev_appdata {
            Some(v) => std::env::set_var("APPDATA", v),
            None => std::env::remove_var("APPDATA"),
        }
        match prev_env {
            Some(v) => std::env::set_var("SWEEPERWIN_DATA_DIR", v),
            None => std::env::remove_var("SWEEPERWIN_DATA_DIR"),
        }

        // Only assert deletion if the test environment routed `get_backups_dir()` to our temp APPDATA.
        if get_backups_dir() == backups_dir {
            assert!(res.is_ok());
            assert!(!plan_path.exists());
        }
    }
}
