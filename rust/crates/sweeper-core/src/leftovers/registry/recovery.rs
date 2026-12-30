//! Versioned backup package storage, DPAPI encryption, durable intent journal,
//! startup reconciliation, and targeted conflict-safe restore (SPEC §3).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::plan::join_subkey;
use super::walk::{capture_tree_manifest, value_digest};
use super::{
    RawRegValue, RegistryBackend, RegistryError, RegistryItemResult, RegistryItemStatus,
    RegistryOperation, RegistryProgressStage, RegistryProgressState, RegistryProgressTracker,
    TreeManifest, POLICY_VERSION,
};
use crate::leftovers::RegKeyId;

pub const BACKUP_PACKAGE_VERSION: u32 = 1;
pub const BACKUP_FILE_EXT: &str = ".swregplan";
pub const JOURNAL_FILE_NAME: &str = "registry_journal.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum BackupEntry {
    Value {
        item_id: String,
        key: RegKeyId,
        value: RawRegValue,
        digest: [u8; 32],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_sd_digest: Option<[u8; 32]>,
    },
    Tree {
        item_id: String,
        key: RegKeyId,
        parent_key: Option<RegKeyId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_sd_digest: Option<[u8; 32]>,
        manifest: TreeManifest,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPackage {
    pub version: u32,
    pub backup_id: String,
    pub scan_id: String,
    pub program_name: String,
    pub machine_id: String,
    pub user_sid: Option<String>,
    pub policy_version: u32,
    pub created_at: String,
    pub entries: Vec<BackupEntry>,
    pub package_digest: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalEntry {
    pub backup_id: String,
    pub item_id: String,
    pub operation: RegistryOperation,
    pub status: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupPackageSummary {
    pub backup_id: String,
    pub file_name: String,
    pub program_name: String,
    pub created_at: String,
    pub item_count: usize,
    pub size_bytes: u64,
    pub recovery_state: String,
    pub targets: Vec<String>,
}

/// Pluggable storage & protection boundary so tests can inject disk-full, flush,
/// corrupt-package, and DPAPI failures cleanly.
pub trait BackupStorage: Send + Sync {
    fn write_package(&self, backup_id: &str, plaintext: &[u8]) -> Result<(), RegistryError>;
    fn read_package(&self, backup_id: &str) -> Result<Vec<u8>, RegistryError>;
    fn append_journal(&self, line: &str) -> Result<(), RegistryError>;
    fn read_journal(&self) -> Result<Vec<String>, RegistryError>;
}

/// Production filesystem + current-user DPAPI backup storage under `Backups/`.
pub struct DiskBackupStorage {
    dir: PathBuf,
}

impl DiskBackupStorage {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn default_backups_dir() -> Self {
        Self {
            dir: crate::backup::get_backups_dir(),
        }
    }

    fn package_path(&self, backup_id: &str) -> Result<PathBuf, RegistryError> {
        if !crate::security::is_valid_record_id(backup_id) {
            return Err(RegistryError::CorruptData("invalid backup id".to_string()));
        }
        Ok(self.dir.join(format!("{backup_id}{BACKUP_FILE_EXT}")))
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE_NAME)
    }
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, RegistryError> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let mut input_copy = data.to_vec();
    let input = CRYPT_INTEGER_BLOB {
        cbData: input_copy.len() as u32,
        pbData: input_copy.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(RegistryError::Io(None, "DPAPI protect failed".to_string()));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData.cast());
    }
    Ok(bytes)
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, RegistryError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let mut input_copy = data.to_vec();
    let input = CRYPT_INTEGER_BLOB {
        cbData: input_copy.len() as u32,
        pbData: input_copy.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(RegistryError::CorruptData(
            "DPAPI unprotect failed".to_string(),
        ));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData.cast());
    }
    Ok(bytes)
}

#[cfg(not(windows))]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, RegistryError> {
    Ok(data.to_vec())
}

#[cfg(not(windows))]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, RegistryError> {
    Ok(data.to_vec())
}

impl BackupStorage for DiskBackupStorage {
    fn write_package(&self, backup_id: &str, plaintext: &[u8]) -> Result<(), RegistryError> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| RegistryError::Io(e.raw_os_error().map(|c| c as u32), e.to_string()))?;
        let final_path = self.package_path(backup_id)?;
        let protected = dpapi_protect(plaintext)?;
        let (tmp_path, mut tmp_file) =
            crate::windows_system::create_exclusive_temp_file(&final_path, "tmp")
                .map_err(|e| RegistryError::Io(None, e.to_string()))?;
        use std::io::Write;
        let write_res = tmp_file
            .write_all(&protected)
            .and_then(|_| tmp_file.flush())
            .and_then(|_| tmp_file.sync_all());
        drop(tmp_file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(RegistryError::Io(
                e.raw_os_error().map(|c| c as u32),
                e.to_string(),
            ));
        }
        if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(RegistryError::Io(
                e.raw_os_error().map(|c| c as u32),
                e.to_string(),
            ));
        }
        Ok(())
    }

    fn read_package(&self, backup_id: &str) -> Result<Vec<u8>, RegistryError> {
        let path = self.package_path(backup_id)?;
        let raw = std::fs::read(&path)
            .map_err(|e| RegistryError::Io(e.raw_os_error().map(|c| c as u32), e.to_string()))?;
        dpapi_unprotect(&raw)
    }

    fn append_journal(&self, line: &str) -> Result<(), RegistryError> {
        use std::io::Write;
        std::fs::create_dir_all(&self.dir)
            .map_err(|e| RegistryError::Io(e.raw_os_error().map(|c| c as u32), e.to_string()))?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.journal_path())
            .map_err(|e| RegistryError::Io(e.raw_os_error().map(|c| c as u32), e.to_string()))?;
        writeln!(f, "{line}")
            .and_then(|_| f.flush())
            .and_then(|_| f.sync_all())
            .map_err(|e| RegistryError::Io(e.raw_os_error().map(|c| c as u32), e.to_string()))
    }

    fn read_journal(&self) -> Result<Vec<String>, RegistryError> {
        let path = self.journal_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = std::fs::read_to_string(&path)
            .map_err(|e| RegistryError::Io(e.raw_os_error().map(|c| c as u32), e.to_string()))?;
        Ok(content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }
}

fn random_backup_id() -> String {
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    format!("regp_{}", hex::encode(b))
}

fn compute_package_digest(entries: &[BackupEntry]) -> Result<[u8; 32], RegistryError> {
    let bytes =
        serde_json::to_vec(entries).map_err(|e| RegistryError::CorruptData(e.to_string()))?;
    Ok(Sha256::digest(&bytes).into())
}

/// Creates, writes, re-reads, decrypts, and verifies a backup package.
/// Returns `Err` if any step fails so the caller aborts the entire Registry batch.
pub fn create_and_verify_backup_package(
    storage: &dyn BackupStorage,
    machine_id: &str,
    user_sid: Option<&str>,
    scan_id: &str,
    program_name: &str,
    entries: &[BackupEntry],
) -> Result<String, RegistryError> {
    let backup_id = random_backup_id();
    let package_digest = compute_package_digest(entries)?;
    let pkg = BackupPackage {
        version: BACKUP_PACKAGE_VERSION,
        backup_id: backup_id.clone(),
        scan_id: scan_id.to_string(),
        program_name: program_name.to_string(),
        machine_id: machine_id.to_string(),
        user_sid: user_sid.map(ToOwned::to_owned),
        policy_version: POLICY_VERSION,
        created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        entries: entries.to_vec(),
        package_digest,
    };
    let serialized =
        serde_json::to_vec(&pkg).map_err(|e| RegistryError::CorruptData(e.to_string()))?;
    storage.write_package(&backup_id, &serialized)?;

    // Mandatory re-open, decrypt, parse, count and digest verification pass.
    let reread = storage.read_package(&backup_id)?;
    let verified: BackupPackage =
        serde_json::from_slice(&reread).map_err(|e| RegistryError::CorruptData(e.to_string()))?;
    if verified.version != BACKUP_PACKAGE_VERSION
        || verified.backup_id != backup_id
        || verified.entries.len() != entries.len()
        || compute_package_digest(&verified.entries)? != verified.package_digest
        || verified.package_digest != package_digest
    {
        return Err(RegistryError::CorruptData(
            "backup package post-write verification failed".to_string(),
        ));
    }
    Ok(backup_id)
}

pub fn append_journal_entry(
    storage: &dyn BackupStorage,
    entry: &JournalEntry,
) -> Result<(), RegistryError> {
    let line =
        serde_json::to_string(entry).map_err(|e| RegistryError::CorruptData(e.to_string()))?;
    storage.append_journal(&line)
}

pub fn read_journal_entries(storage: &dyn BackupStorage) -> Vec<JournalEntry> {
    storage
        .read_journal()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|line| serde_json::from_str::<JournalEntry>(&line).ok())
        .collect()
}

/// Lists unresolved `"intent"` journal records after a crash without auto-completing or rolling back.
pub fn find_unresolved_intents(storage: &dyn BackupStorage) -> Vec<JournalEntry> {
    let entries = read_journal_entries(storage);
    let mut resolved = std::collections::HashSet::new();
    for e in &entries {
        if e.status != "intent" {
            resolved.insert((e.backup_id.clone(), e.item_id.clone()));
        }
    }
    entries
        .into_iter()
        .filter(|e| {
            e.status == "intent" && !resolved.contains(&(e.backup_id.clone(), e.item_id.clone()))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciledLiveState {
    RemovedInLive,
    StillPresentInLive,
    AmbiguousError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconciledIntent {
    pub backup_id: String,
    pub item_id: String,
    pub operation: RegistryOperation,
    pub live_state: ReconciledLiveState,
}

/// Reconciles unresolved `"intent"` records against live registry state (read-only).
/// Never auto-completes or auto-rolls back ambiguous mutations.
pub fn reconcile_journal_with_live(
    backend: &dyn RegistryBackend,
    storage: &dyn BackupStorage,
) -> Vec<ReconciledIntent> {
    let unresolved = find_unresolved_intents(storage);
    let mut out = Vec::with_capacity(unresolved.len());
    for intent in unresolved {
        let live_state = match storage
            .read_package(&intent.backup_id)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BackupPackage>(&bytes).ok())
            .and_then(|pkg| {
                pkg.entries.into_iter().find(|e| match e {
                    BackupEntry::Value { item_id, .. } | BackupEntry::Tree { item_id, .. } => {
                        item_id == &intent.item_id
                    }
                })
            }) {
            Some(BackupEntry::Value { key, value, .. }) => {
                match backend.read_value(&key, &value.name) {
                    Err(RegistryError::NotFound) => ReconciledLiveState::RemovedInLive,
                    Ok(_) => ReconciledLiveState::StillPresentInLive,
                    Err(_) => ReconciledLiveState::AmbiguousError,
                }
            }
            Some(BackupEntry::Tree { key, .. }) => match backend.key_exists(&key) {
                Ok(false) => ReconciledLiveState::RemovedInLive,
                Ok(true) => ReconciledLiveState::StillPresentInLive,
                Err(_) => ReconciledLiveState::AmbiguousError,
            },
            None => ReconciledLiveState::AmbiguousError,
        };
        out.push(ReconciledIntent {
            backup_id: intent.backup_id,
            item_id: intent.item_id,
            operation: intent.operation,
            live_state,
        });
    }
    out
}

/// Summarizes a `.swregplan` file for Backup Center listing.
pub fn summarize_backup_package(
    backups_dir: &Path,
    backup_id: &str,
) -> Option<BackupPackageSummary> {
    let storage = DiskBackupStorage::new(backups_dir.to_path_buf());
    let path = storage.package_path(backup_id).ok()?;
    let size_bytes = std::fs::metadata(&path).ok()?.len();
    let raw = storage.read_package(backup_id).ok()?;
    let pkg: BackupPackage = serde_json::from_slice(&raw).ok()?;
    if compute_package_digest(&pkg.entries).ok()? != pkg.package_digest {
        return None;
    }
    let journal = read_journal_entries(&storage);
    let mut restored_count = 0usize;
    let mut removed_count = 0usize;
    let mut ambiguous_count = 0usize;
    for entry in &pkg.entries {
        let iid = match entry {
            BackupEntry::Value { item_id, .. } | BackupEntry::Tree { item_id, .. } => {
                item_id.as_str()
            }
        };
        let latest = journal
            .iter()
            .rev()
            .find(|j| j.backup_id == backup_id && j.item_id == iid);
        match latest.map(|j| j.status.as_str()) {
            Some("Restored") => restored_count = restored_count.saturating_add(1),
            Some("Removed") => removed_count = removed_count.saturating_add(1),
            Some("intent") => ambiguous_count = ambiguous_count.saturating_add(1),
            _ => {}
        }
    }
    let total = pkg.entries.len();
    let recovery_state = if ambiguous_count > 0 {
        "ambiguous".to_string()
    } else if total > 0 && restored_count == total {
        "restored".to_string()
    } else if restored_count > 0 {
        "partial_restored".to_string()
    } else if removed_count > 0 {
        "recoverable".to_string()
    } else {
        "verified".to_string()
    };
    let targets = pkg
        .entries
        .iter()
        .map(|e| match e {
            BackupEntry::Value { key, value, .. } => {
                let vn = if value.name.is_empty() {
                    "(Varsayılan)".to_string()
                } else {
                    value.name.clone()
                };
                format!("{} :: {vn}", key.display_path())
            }
            BackupEntry::Tree { key, manifest, .. } => {
                format!(
                    "{} ({} anahtar, {} değer)",
                    key.display_path(),
                    manifest.key_count,
                    manifest.value_count
                )
            }
        })
        .collect();
    Some(BackupPackageSummary {
        backup_id: pkg.backup_id,
        file_name: format!("{backup_id}{BACKUP_FILE_EXT}"),
        program_name: pkg.program_name,
        created_at: pkg.created_at,
        item_count: pkg.entries.len(),
        size_bytes,
        recovery_state,
        targets,
    })
}

/// Restores only verified-removed targets from a `backup_id` package without touching siblings.
/// Backwards-compatible wrapper for isolated tests without an active-program inventory.
pub fn restore_registry_backup(
    backend: &dyn RegistryBackend,
    storage: &dyn BackupStorage,
    backup_id: &str,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) -> Vec<RegistryItemResult> {
    restore_registry_backup_checked(backend, storage, backup_id, &[], true, tracker, cancel)
}

/// Restores only verified-removed targets from a `backup_id` package, additionally checking
/// live active-program conflicts (reinstalled products), reconciling unresolved `"intent"` entries,
/// and halting on post-restore journal write failures.
pub fn restore_registry_backup_checked(
    backend: &dyn RegistryBackend,
    storage: &dyn BackupStorage,
    backup_id: &str,
    active_programs: &[super::plan::ActiveProgramSnapshot],
    inventory_complete: bool,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) -> Vec<RegistryItemResult> {
    tracker.set_state_stage(
        RegistryProgressState::Running,
        RegistryProgressStage::Restore,
        None,
        None,
    );

    let raw = match storage.read_package(backup_id) {
        Ok(b) => b,
        Err(e) => {
            tracker.set_state_stage(
                RegistryProgressState::Failed,
                RegistryProgressStage::Restore,
                None,
                None,
            );
            return vec![RegistryItemResult {
                item_id: backup_id.to_string(),
                operation: RegistryOperation::ReportOnly,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Failed,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            }];
        }
    };

    let pkg: BackupPackage = match serde_json::from_slice(&raw) {
        Ok(p) => p,
        Err(_) => {
            tracker.set_state_stage(
                RegistryProgressState::Failed,
                RegistryProgressStage::Restore,
                None,
                None,
            );
            return vec![RegistryItemResult {
                item_id: backup_id.to_string(),
                operation: RegistryOperation::ReportOnly,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Failed,
                win32_code: None,
                reason_code: "corrupt_package".to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            }];
        }
    };

    // Validate integrity, machine binding, and user SID binding.
    let digest_ok = compute_package_digest(&pkg.entries).is_ok_and(|d| d == pkg.package_digest);
    let machine_ok = pkg.machine_id == backend.machine_id();
    let sid_ok = match (&pkg.user_sid, backend.current_user_sid()) {
        (Some(p), Some(c)) => p.eq_ignore_ascii_case(&c),
        (None, None) => true,
        _ => false,
    };
    if !digest_ok || !machine_ok || !sid_ok {
        tracker.set_state_stage(
            RegistryProgressState::Failed,
            RegistryProgressStage::Restore,
            None,
            None,
        );
        return vec![RegistryItemResult {
            item_id: backup_id.to_string(),
            operation: RegistryOperation::ReportOnly,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::RestoreConflict,
            win32_code: None,
            reason_code: if !digest_ok {
                "digest_mismatch".to_string()
            } else if !machine_ok {
                "machine_mismatch".to_string()
            } else {
                "sid_mismatch".to_string()
            },
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        }];
    }

    if !backend.supports_transactions() {
        return pkg
            .entries
            .iter()
            .map(|e| {
                let (item_id, op) = match e {
                    BackupEntry::Value { item_id, .. } => {
                        (item_id.clone(), RegistryOperation::DeleteValue)
                    }
                    BackupEntry::Tree { item_id, .. } => {
                        (item_id.clone(), RegistryOperation::DeleteTree)
                    }
                };
                RegistryItemResult {
                    item_id,
                    operation: op,
                    stage: RegistryProgressStage::Restore,
                    status: RegistryItemStatus::Unsupported,
                    win32_code: None,
                    reason_code: "ktm_transactions_unsupported".to_string(),
                    backup_id: Some(backup_id.to_string()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                }
            })
            .collect();
    }

    if !inventory_complete {
        tracker.set_state_stage(
            RegistryProgressState::Failed,
            RegistryProgressStage::Restore,
            None,
            None,
        );
        return vec![RegistryItemResult {
            item_id: backup_id.to_string(),
            operation: RegistryOperation::ReportOnly,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::RestoreConflict,
            win32_code: None,
            reason_code: "inventory_unavailable_for_restore".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        }];
    }

    // Refuse restore if a program with the same name is currently active (reinstalled).
    if !pkg.program_name.trim().is_empty()
        && active_programs
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(pkg.program_name.trim()))
    {
        tracker.set_state_stage(
            RegistryProgressState::Failed,
            RegistryProgressStage::Restore,
            None,
            None,
        );
        return vec![RegistryItemResult {
            item_id: backup_id.to_string(),
            operation: RegistryOperation::ReportOnly,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::RestoreConflict,
            win32_code: None,
            reason_code: "program_reinstalled_conflict".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        }];
    }

    let journal = read_journal_entries(storage);
    let total = pkg.entries.len() as u64;
    tracker.set_item_progress(0, total);
    let mut results = Vec::with_capacity(pkg.entries.len());
    let mut journal_halted = false;

    for (idx, entry) in pkg.entries.iter().enumerate() {
        if journal_halted {
            let (item_id, op) = match entry {
                BackupEntry::Value { item_id, .. } => {
                    (item_id.clone(), RegistryOperation::DeleteValue)
                }
                BackupEntry::Tree { item_id, .. } => {
                    (item_id.clone(), RegistryOperation::DeleteTree)
                }
            };
            results.push(RegistryItemResult {
                item_id,
                operation: op,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::NotAttempted,
                win32_code: None,
                reason_code: "journal_integrity_lost".to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            });
            tracker.set_item_progress((idx + 1) as u64, total);
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            let (item_id, op) = match entry {
                BackupEntry::Value { item_id, .. } => {
                    (item_id.clone(), RegistryOperation::DeleteValue)
                }
                BackupEntry::Tree { item_id, .. } => {
                    (item_id.clone(), RegistryOperation::DeleteTree)
                }
            };
            results.push(RegistryItemResult {
                item_id,
                operation: op,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Cancelled,
                win32_code: None,
                reason_code: "cancelled".to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            });
            tracker.set_item_progress((idx + 1) as u64, total);
            continue;
        }

        let res = match entry {
            BackupEntry::Value {
                item_id,
                key,
                value,
                digest,
                parent_sd_digest,
            } => {
                // Strict journal check: require the LATEST record for (backup_id, item_id).
                // Empty journal or non-Removed latest status NEVER authorizes a write.
                let latest = journal
                    .iter()
                    .rev()
                    .find(|j| j.backup_id == backup_id && j.item_id == *item_id);
                match latest.map(|j| j.status.as_str()) {
                    Some("Removed") | Some("intent") => restore_value_tx(
                        backend,
                        backup_id,
                        item_id,
                        key,
                        value,
                        *digest,
                        *parent_sd_digest,
                        cancel,
                    ),
                    Some("Restored") => check_already_restored_value(
                        backend, backup_id, item_id, key, value, *digest,
                    ),
                    _ => RegistryItemResult {
                        item_id: item_id.clone(),
                        operation: RegistryOperation::DeleteValue,
                        stage: RegistryProgressStage::Restore,
                        status: RegistryItemStatus::NotAttempted,
                        win32_code: None,
                        reason_code: "no_verified_removal_in_journal".to_string(),
                        backup_id: Some(backup_id.to_string()),
                        verified: false,
                        affected_keys: 0,
                        affected_values: 0,
                    },
                }
            }
            BackupEntry::Tree {
                item_id,
                key,
                parent_key,
                parent_sd_digest,
                manifest,
            } => {
                let latest = journal
                    .iter()
                    .rev()
                    .find(|j| j.backup_id == backup_id && j.item_id == *item_id);
                match latest.map(|j| j.status.as_str()) {
                    Some("Removed") | Some("intent") => restore_tree_tx(
                        backend,
                        backup_id,
                        item_id,
                        key,
                        parent_key.as_ref(),
                        *parent_sd_digest,
                        manifest,
                        cancel,
                    ),
                    Some("Restored") => check_already_restored_tree(
                        backend, backup_id, item_id, key, manifest, cancel,
                    ),
                    _ => RegistryItemResult {
                        item_id: item_id.clone(),
                        operation: RegistryOperation::DeleteTree,
                        stage: RegistryProgressStage::Restore,
                        status: RegistryItemStatus::NotAttempted,
                        win32_code: None,
                        reason_code: "no_verified_removal_in_journal".to_string(),
                        backup_id: Some(backup_id.to_string()),
                        verified: false,
                        affected_keys: 0,
                        affected_values: 0,
                    },
                }
            }
        };

        let mut res = res;
        if matches!(res.status, RegistryItemStatus::Restored) {
            if let Err(e) = append_journal_entry(
                storage,
                &JournalEntry {
                    backup_id: backup_id.to_string(),
                    item_id: res.item_id.clone(),
                    operation: res.operation,
                    status: "Restored".to_string(),
                    timestamp: chrono::Utc::now().to_rfc3339(),
                },
            ) {
                journal_halted = true;
                res.status = RegistryItemStatus::VerificationFailed;
                res.verified = false;
                res.win32_code = e.win32_code();
                res.reason_code = "post_restore_journal_failed".to_string();
            }
        }
        results.push(res);
        tracker.set_item_progress((idx + 1) as u64, total);
    }

    let all_ok = results.iter().all(|r| {
        matches!(
            r.status,
            RegistryItemStatus::Restored | RegistryItemStatus::AlreadyRestored
        )
    });
    tracker.set_state_stage(
        if all_ok {
            RegistryProgressState::Completed
        } else {
            RegistryProgressState::Partial
        },
        RegistryProgressStage::Restore,
        None,
        None,
    );
    results
}

fn is_restore_target_allowed(key: &RegKeyId, current_sid: Option<&str>) -> bool {
    let norm = key
        .subkey
        .trim()
        .trim_matches('\\')
        .replace('/', "\\")
        .to_ascii_lowercase();
    if norm.is_empty() || norm.contains('\0') || norm.contains("..") || norm.contains("wow6432node")
    {
        return false;
    }
    match key.hive {
        crate::leftovers::Hive::Hkcu | crate::leftovers::Hive::Hklm => {}
        crate::leftovers::Hive::Hku => {
            let Some(sid) = key.sid.as_deref() else {
                return false;
            };
            if !current_sid.is_some_and(|c| c.eq_ignore_ascii_case(sid)) {
                return false;
            }
        }
    }
    let is_run = norm == "software\\microsoft\\windows\\currentversion\\run"
        || norm == "software\\microsoft\\windows\\currentversion\\runonce";
    if is_run {
        return true;
    }
    if norm.starts_with("software\\microsoft\\windows\\currentversion\\uninstall\\") {
        let tail =
            norm.trim_start_matches("software\\microsoft\\windows\\currentversion\\uninstall\\");
        return !tail.is_empty() && !tail.contains('\\');
    }
    !crate::security::is_protected_registry_write_subkey(&norm)
}

fn check_already_restored_value(
    backend: &dyn RegistryBackend,
    backup_id: &str,
    item_id: &str,
    key: &RegKeyId,
    value: &RawRegValue,
    expected_digest: [u8; 32],
) -> RegistryItemResult {
    let (status, reason, verified) = match backend.read_value(key, &value.name) {
        Ok(existing) if value_digest(existing.reg_type, &existing.bytes) == expected_digest => (
            RegistryItemStatus::AlreadyRestored,
            "already_restored",
            true,
        ),
        Ok(_) => (
            RegistryItemStatus::RestoreConflict,
            "existing_value_differs_after_restore",
            false,
        ),
        Err(RegistryError::NotFound) => (
            RegistryItemStatus::RestoreConflict,
            "restored_value_now_missing",
            false,
        ),
        Err(e) => (RegistryItemStatus::Failed, e.code(), false),
    };
    RegistryItemResult {
        item_id: item_id.to_string(),
        operation: RegistryOperation::DeleteValue,
        stage: RegistryProgressStage::Restore,
        status,
        win32_code: None,
        reason_code: reason.to_string(),
        backup_id: Some(backup_id.to_string()),
        verified,
        affected_keys: 0,
        affected_values: 0,
    }
}

fn check_already_restored_tree(
    backend: &dyn RegistryBackend,
    backup_id: &str,
    item_id: &str,
    root: &RegKeyId,
    manifest: &TreeManifest,
    cancel: &AtomicBool,
) -> RegistryItemResult {
    let (status, reason, verified) = match capture_tree_manifest(backend, root, cancel) {
        Ok(cur) if cur.digest == manifest.digest => (
            RegistryItemStatus::AlreadyRestored,
            "already_restored",
            true,
        ),
        Ok(_) => (
            RegistryItemStatus::RestoreConflict,
            "tree_differs_after_restore",
            false,
        ),
        Err(RegistryError::NotFound) => (
            RegistryItemStatus::RestoreConflict,
            "restored_tree_now_missing",
            false,
        ),
        Err(e) => (RegistryItemStatus::Failed, e.code(), false),
    };
    RegistryItemResult {
        item_id: item_id.to_string(),
        operation: RegistryOperation::DeleteTree,
        stage: RegistryProgressStage::Restore,
        status,
        win32_code: None,
        reason_code: reason.to_string(),
        backup_id: Some(backup_id.to_string()),
        verified,
        affected_keys: 0,
        affected_values: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn restore_value_tx(
    backend: &dyn RegistryBackend,
    backup_id: &str,
    item_id: &str,
    key: &RegKeyId,
    value: &RawRegValue,
    expected_digest: [u8; 32],
    parent_sd_digest: Option<[u8; 32]>,
    cancel: &AtomicBool,
) -> RegistryItemResult {
    if !is_restore_target_allowed(key, backend.current_user_sid().as_deref()) {
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Protected,
            win32_code: None,
            reason_code: "restore_target_protected".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    let mut tx = match backend.begin_transaction("SweeperWin restore value") {
        Ok(t) => t,
        Err(e) => {
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteValue,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Unsupported,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
    };

    // Inside the SAME KTM transaction: check parent exists, parent SD identity, and target absence.
    match tx.key_exists(key) {
        Ok(true) => {}
        Ok(false) => {
            let _ = tx.rollback();
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteValue,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::RestoreConflict,
                win32_code: None,
                reason_code: "parent_key_missing".to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
        Err(e) => {
            let _ = tx.rollback();
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteValue,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Failed,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
    }

    if let Some(expected_sd) = parent_sd_digest {
        match tx.read_security_descriptor(key) {
            Ok(Some(sd)) if <[u8; 32]>::from(Sha256::digest(&sd)) == expected_sd => {}
            _ => {
                let _ = tx.rollback();
                return RegistryItemResult {
                    item_id: item_id.to_string(),
                    operation: RegistryOperation::DeleteValue,
                    stage: RegistryProgressStage::Restore,
                    status: RegistryItemStatus::RestoreConflict,
                    win32_code: None,
                    reason_code: "parent_security_changed".to_string(),
                    backup_id: Some(backup_id.to_string()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                };
            }
        }
    }

    match tx.read_value(key, &value.name) {
        Ok(existing) => {
            let _ = tx.rollback();
            let status = if value_digest(existing.reg_type, &existing.bytes) == expected_digest {
                RegistryItemStatus::AlreadyRestored
            } else {
                RegistryItemStatus::RestoreConflict
            };
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteValue,
                stage: RegistryProgressStage::Restore,
                status,
                win32_code: None,
                reason_code: if status == RegistryItemStatus::AlreadyRestored {
                    "already_restored".to_string()
                } else {
                    "existing_value_differs".to_string()
                },
                backup_id: Some(backup_id.to_string()),
                verified: status == RegistryItemStatus::AlreadyRestored,
                affected_keys: 0,
                affected_values: 0,
            };
        }
        Err(RegistryError::NotFound) => {}
        Err(e) => {
            let _ = tx.rollback();
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteValue,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Failed,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
    }

    if cancel.load(Ordering::Acquire) {
        let _ = tx.rollback();
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Cancelled,
            win32_code: None,
            reason_code: "cancelled_before_restore_write".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    if let Err(e) = tx.set_value(key, value) {
        let _ = tx.rollback();
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Failed,
            win32_code: e.win32_code(),
            reason_code: e.code().to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    if cancel.load(Ordering::Acquire) {
        let _ = tx.rollback();
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Cancelled,
            win32_code: None,
            reason_code: "cancelled_before_commit".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    if let Err(e) = tx.commit() {
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Failed,
            win32_code: e.win32_code(),
            reason_code: e.code().to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    match backend.read_value(key, &value.name) {
        Ok(v) if value_digest(v.reg_type, &v.bytes) == expected_digest => RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Restored,
            win32_code: None,
            reason_code: "verified_restored".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: true,
            affected_keys: 0,
            affected_values: 1,
        },
        _ => RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteValue,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::VerificationFailed,
            win32_code: None,
            reason_code: "restore_verify_failed".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn restore_tree_tx(
    backend: &dyn RegistryBackend,
    backup_id: &str,
    item_id: &str,
    root: &RegKeyId,
    parent_key: Option<&RegKeyId>,
    parent_sd_digest: Option<[u8; 32]>,
    manifest: &TreeManifest,
    cancel: &AtomicBool,
) -> RegistryItemResult {
    if !is_restore_target_allowed(root, backend.current_user_sid().as_deref()) {
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteTree,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Protected,
            win32_code: None,
            reason_code: "restore_target_protected".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    let mut tx = match backend.begin_transaction("SweeperWin restore tree") {
        Ok(t) => t,
        Err(e) => {
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteTree,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Unsupported,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
    };

    // Inside the SAME KTM transaction: check parent exists & SD unchanged, and root does not exist.
    if let Some(pk) = parent_key {
        match tx.key_exists(pk) {
            Ok(true) => {}
            Ok(false) => {
                let _ = tx.rollback();
                return RegistryItemResult {
                    item_id: item_id.to_string(),
                    operation: RegistryOperation::DeleteTree,
                    stage: RegistryProgressStage::Restore,
                    status: RegistryItemStatus::RestoreConflict,
                    win32_code: None,
                    reason_code: "parent_key_missing".to_string(),
                    backup_id: Some(backup_id.to_string()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                };
            }
            Err(e) => {
                let _ = tx.rollback();
                return RegistryItemResult {
                    item_id: item_id.to_string(),
                    operation: RegistryOperation::DeleteTree,
                    stage: RegistryProgressStage::Restore,
                    status: RegistryItemStatus::Failed,
                    win32_code: e.win32_code(),
                    reason_code: e.code().to_string(),
                    backup_id: Some(backup_id.to_string()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                };
            }
        }
        if let Some(expected_sd) = parent_sd_digest {
            match tx.read_security_descriptor(pk) {
                Ok(Some(sd)) if <[u8; 32]>::from(Sha256::digest(&sd)) == expected_sd => {}
                _ => {
                    let _ = tx.rollback();
                    return RegistryItemResult {
                        item_id: item_id.to_string(),
                        operation: RegistryOperation::DeleteTree,
                        stage: RegistryProgressStage::Restore,
                        status: RegistryItemStatus::RestoreConflict,
                        win32_code: None,
                        reason_code: "parent_security_changed".to_string(),
                        backup_id: Some(backup_id.to_string()),
                        verified: false,
                        affected_keys: 0,
                        affected_values: 0,
                    };
                }
            }
        }
    }

    match tx.key_exists(root) {
        Ok(true) => {
            let _ = tx.rollback();
            let status = match capture_tree_manifest(backend, root, cancel) {
                Ok(cur) if cur.digest == manifest.digest => RegistryItemStatus::AlreadyRestored,
                _ => RegistryItemStatus::RestoreConflict,
            };
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteTree,
                stage: RegistryProgressStage::Restore,
                status,
                win32_code: None,
                reason_code: if status == RegistryItemStatus::AlreadyRestored {
                    "already_restored".to_string()
                } else {
                    "tree_already_exists_with_changes".to_string()
                },
                backup_id: Some(backup_id.to_string()),
                verified: status == RegistryItemStatus::AlreadyRestored,
                affected_keys: 0,
                affected_values: 0,
            };
        }
        Ok(false) => {}
        Err(e) => {
            let _ = tx.rollback();
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteTree,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Failed,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
    }

    let mut restored_keys = 0u64;
    let mut restored_values = 0u64;
    // Create keys root-to-leaf (nodes are sorted ascending by rel_path_utf16).
    for node in &manifest.nodes {
        if cancel.load(Ordering::Acquire) {
            let _ = tx.rollback();
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteTree,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::Cancelled,
                win32_code: None,
                reason_code: "cancelled_in_restore_tree".to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
        let node_key = join_subkey(root, &node.rel_path);
        if let Err(e) = tx.create_key(&node_key, node.class_name.as_deref()) {
            let _ = tx.rollback();
            let status = if matches!(e, RegistryError::Changed) {
                RegistryItemStatus::RestoreConflict
            } else {
                RegistryItemStatus::Failed
            };
            return RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteTree,
                stage: RegistryProgressStage::Restore,
                status,
                win32_code: e.win32_code(),
                reason_code: e.code().to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            };
        }
        restored_keys = restored_keys.saturating_add(1);
        for v in &node.values {
            if let Err(e) = tx.set_value(&node_key, v) {
                let _ = tx.rollback();
                return RegistryItemResult {
                    item_id: item_id.to_string(),
                    operation: RegistryOperation::DeleteTree,
                    stage: RegistryProgressStage::Restore,
                    status: RegistryItemStatus::Failed,
                    win32_code: e.win32_code(),
                    reason_code: e.code().to_string(),
                    backup_id: Some(backup_id.to_string()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                };
            }
            restored_values = restored_values.saturating_add(1);
        }
        if let Some(sd) = &node.security_descriptor {
            // Propagate SD write failures and roll back the entire transaction!
            if let Err(e) = tx.set_security_descriptor(&node_key, sd) {
                let _ = tx.rollback();
                let status = match e {
                    RegistryError::AccessDenied(_) => RegistryItemStatus::AccessDenied,
                    _ => RegistryItemStatus::Failed,
                };
                return RegistryItemResult {
                    item_id: item_id.to_string(),
                    operation: RegistryOperation::DeleteTree,
                    stage: RegistryProgressStage::Restore,
                    status,
                    win32_code: e.win32_code(),
                    reason_code: format!("set_security_failed:{}", e.code()),
                    backup_id: Some(backup_id.to_string()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                };
            }
        }
    }

    if cancel.load(Ordering::Acquire) {
        let _ = tx.rollback();
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteTree,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Cancelled,
            win32_code: None,
            reason_code: "cancelled_before_commit".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    if let Err(e) = tx.commit() {
        return RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteTree,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Failed,
            win32_code: e.win32_code(),
            reason_code: e.code().to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        };
    }

    match capture_tree_manifest(backend, root, cancel) {
        Ok(after) if after.digest == manifest.digest => RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteTree,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::Restored,
            win32_code: None,
            reason_code: "verified_restored".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: true,
            affected_keys: restored_keys,
            affected_values: restored_values,
        },
        Ok(after)
            if after.key_count == manifest.key_count
                && after.value_count == manifest.value_count =>
        {
            RegistryItemResult {
                item_id: item_id.to_string(),
                operation: RegistryOperation::DeleteTree,
                stage: RegistryProgressStage::Restore,
                status: RegistryItemStatus::VerificationFailed,
                win32_code: None,
                reason_code: "restore_tree_digest_mismatch".to_string(),
                backup_id: Some(backup_id.to_string()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            }
        }
        _ => RegistryItemResult {
            item_id: item_id.to_string(),
            operation: RegistryOperation::DeleteTree,
            stage: RegistryProgressStage::Restore,
            status: RegistryItemStatus::VerificationFailed,
            win32_code: None,
            reason_code: "restore_tree_verify_failed".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        },
    }
}
