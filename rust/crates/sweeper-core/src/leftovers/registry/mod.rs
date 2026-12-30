//! Deep Registry scanning, correlation, policy, transactional planning, and recovery.
//!
//! All modules in this subtree avoid `.unwrap()` / `.expect()` and route every
//! Win32 read/write through the `RegistryBackend` / `RegistryTx` trait boundary so
//! unit tests run deterministically against an in-memory mock store.

pub mod correlation;
pub mod plan;
pub mod policy;
pub mod recovery;
pub mod walk;
pub mod windows;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{AccessView, Hive, LeftoverConfidence, RegKeyId, Target, View};

/// Current registry policy schema version embedded in plans and backup packages.
pub const POLICY_VERSION: u32 = 1;

/// Process-wide limit: at most 2 concurrent Registry scan/clean workers.
pub static REGISTRY_WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// Process-wide single-writer lock for registry mutation / restore operations.
pub static REGISTRY_WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryOperation {
    ReportOnly,
    DeleteValue,
    DeleteTree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryEvidenceField {
    KeyName,
    ValueName,
    ValueData,
    Registration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryEvidence {
    pub family: String,
    pub field: RegistryEvidenceField,
    pub origin_id: String,
    pub relation: String,
    #[serde(default)]
    pub chain_ids: Vec<String>,
    pub points: u8,
    pub reason_code: String,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverRegistryMeta {
    pub hive: Hive,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid_label: Option<String>,
    pub view: View,
    pub access_view: AccessView,
    pub key_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    pub operation: RegistryOperation,
    #[serde(default)]
    pub evidence: Vec<RegistryEvidence>,
    #[serde(default)]
    pub child_key_count: u64,
    #[serde(default)]
    pub value_count: u64,
}

#[derive(Debug, Clone)]
pub struct RegistryFinding {
    pub target: Target,
    pub evidence: Vec<RegistryEvidence>,
    pub risks: Vec<String>,
    pub score: u8,
    pub confidence: LeftoverConfidence,
    pub operation: RegistryOperation,
    pub selectable: bool,
    pub digest: [u8; 32],
    pub owner_id: Option<String>,
    pub coverage_refs: Vec<String>,
    pub child_key_count: u64,
    pub value_count: u64,
    pub value_type: Option<String>,
    pub tree_manifest: Option<TreeManifest>,
    pub has_shared_client: bool,
    pub value_is_exclusive_single_owner: bool,
    pub is_direct_single_program_command: bool,
    pub ownership_scope_complete: bool,
    pub product_root_verified: bool,
    pub known_rel_paths: HashSet<String>,
    pub known_value_names: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanSource {
    Leftovers,
    Tools,
}

/// Server-side plan binding opaque item IDs to exact verified targets and digests.
/// Intentionally does NOT implement `Deserialize` so IPC callers cannot forge plans.
#[derive(Debug, Clone)]
pub struct RegistryPlan {
    pub scan_id: String,
    pub session_id: String,
    pub source: PlanSource,
    pub program_name: String,
    pub program_id: String,
    pub program_publisher: String,
    pub program_install_location: String,
    pub program_executables: Vec<String>,
    pub program_msi_product: Option<String>,
    pub program_is_msi: bool,
    pub is_system_component: bool,
    pub is_protected_launcher: bool,
    pub pre_uninstall_verified: bool,
    pub uninstall_succeeded: bool,
    pub uninstall_absence_proven: bool,
    pub pre_uninstall_registration: Option<RegKeyId>,
    pub inventory_complete: bool,
    pub policy_version: u32,
    pub created_at: Instant,
    pub expires_in: Duration,
    pub entries: BTreeMap<String, RegistryPlanEntry>,
}

#[derive(Debug, Clone)]
pub struct RegistryPlanEntry {
    pub item_id: String,
    pub key: RegKeyId,
    /// `None` = key tree, `Some("")` = default unnamed value, `Some(name)` = named value.
    pub value_name: Option<String>,
    pub operation: RegistryOperation,
    pub selectable: bool,
    pub expected_digest: [u8; 32],
    pub tree_manifest: Option<TreeManifest>,
    pub value_type: Option<u32>,
    pub child_key_count: u64,
    pub value_count: u64,
    pub owner_id: Option<String>,
    pub score: u8,
    pub evidence: Vec<RegistryEvidence>,
    pub risks: Vec<String>,
    pub has_shared_client: bool,
    pub value_is_exclusive_single_owner: bool,
    pub is_direct_single_program_command: bool,
    pub ownership_scope_complete: bool,
    pub product_root_verified: bool,
    pub known_rel_paths: HashSet<String>,
    pub known_value_names: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryCoverageState {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Excluded,
}

impl RegistryCoverageState {
    pub fn worst(self, other: Self) -> Self {
        let rank = |s: Self| match s {
            Self::Complete => 0,
            Self::Excluded => 1,
            Self::Partial => 2,
            Self::Unavailable => 3,
            Self::Cancelled => 4,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryCoverageIssue {
    pub branch: String,
    pub stage: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub win32_code: Option<u32>,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryCoverage {
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid_label: Option<String>,
    pub view: AccessView,
    pub state: RegistryCoverageState,
    pub keys_visited: u64,
    pub values_visited: u64,
    pub skipped: u64,
    #[serde(default)]
    pub issues: Vec<RegistryCoverageIssue>,
}

impl RegistryCoverage {
    pub const MAX_ISSUES: usize = 32;

    pub fn push_issue(&mut self, branch: &str, stage: &str, code: &str, win32_code: Option<u32>) {
        self.skipped = self.skipped.saturating_add(1);
        if self.state == RegistryCoverageState::Complete {
            self.state = RegistryCoverageState::Partial;
        }
        if let Some(existing) = self
            .issues
            .iter_mut()
            .find(|i| i.code == code && i.stage == stage && i.win32_code == win32_code)
        {
            existing.count = existing.count.saturating_add(1);
            return;
        }
        if self.issues.len() < Self::MAX_ISSUES {
            self.issues.push(RegistryCoverageIssue {
                branch: branch.to_string(),
                stage: stage.to_string(),
                code: code.to_string(),
                win32_code,
                count: 1,
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryProgressState {
    Queued,
    Running,
    Cancelling,
    Cancelled,
    Completed,
    Partial,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryProgressStage {
    Seed,
    Walk,
    Correlate,
    Classify,
    Backup,
    Apply,
    Verify,
    Restore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryProgress {
    pub job_id: String,
    pub seq: u64,
    pub state: RegistryProgressState,
    pub stage: RegistryProgressStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<AccessView>,
    pub keys_visited: u64,
    pub values_visited: u64,
    pub found: u64,
    pub skipped: u64,
    pub completed_items: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_items: Option<u64>,
    pub elapsed_ms: u64,
}

/// Thread-safe progress tracker with 200 ms snapshot coalescing and monotonic `seq`.
#[derive(Clone, Debug)]
pub struct RegistryProgressTracker(Arc<RegistryProgressInner>);

#[derive(Debug)]
struct RegistryProgressInner {
    cancel: Arc<AtomicBool>,
    seq: AtomicU64,
    started: Instant,
    last_emit: Mutex<Instant>,
    snapshot: Mutex<RegistryProgress>,
}

impl RegistryProgressTracker {
    pub fn new(job_id: impl Into<String>, cancel: Arc<AtomicBool>) -> Self {
        let jid = job_id.into();
        let now = Instant::now();
        let snap = RegistryProgress {
            job_id: jid,
            seq: 0,
            state: RegistryProgressState::Queued,
            stage: RegistryProgressStage::Seed,
            active_branch: None,
            view: None,
            keys_visited: 0,
            values_visited: 0,
            found: 0,
            skipped: 0,
            completed_items: 0,
            total_items: None,
            elapsed_ms: 0,
        };
        Self(Arc::new(RegistryProgressInner {
            cancel,
            seq: AtomicU64::new(0),
            started: now,
            last_emit: Mutex::new(now.checked_sub(Duration::from_millis(250)).unwrap_or(now)),
            snapshot: Mutex::new(snap),
        }))
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.cancel.load(Ordering::Acquire)
    }

    pub fn cancel(&self) {
        self.0.cancel.store(true, Ordering::Release);
        if let Ok(mut snap) = self.0.snapshot.lock() {
            if matches!(
                snap.state,
                RegistryProgressState::Queued | RegistryProgressState::Running
            ) {
                snap.state = RegistryProgressState::Cancelling;
                snap.seq = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
                snap.elapsed_ms = self.0.started.elapsed().as_millis() as u64;
            }
        }
    }

    pub fn set_state_stage(
        &self,
        state: RegistryProgressState,
        stage: RegistryProgressStage,
        active_branch: Option<String>,
        view: Option<AccessView>,
    ) {
        if let Ok(mut snap) = self.0.snapshot.lock() {
            snap.state = if self.is_cancelled()
                && matches!(
                    state,
                    RegistryProgressState::Queued | RegistryProgressState::Running
                )
            {
                RegistryProgressState::Cancelling
            } else {
                state
            };
            snap.stage = stage;
            snap.active_branch = active_branch;
            snap.view = view;
            snap.elapsed_ms = self.0.started.elapsed().as_millis() as u64;
            snap.seq = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
        }
        if let Ok(mut last) = self.0.last_emit.lock() {
            *last = Instant::now();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_counts(
        &self,
        active_branch: Option<&str>,
        view: Option<AccessView>,
        keys_delta: u64,
        values_delta: u64,
        found_delta: u64,
        skipped_delta: u64,
        force: bool,
    ) {
        let should_bump = force
            || self
                .0
                .last_emit
                .lock()
                .map(|last| last.elapsed() >= Duration::from_millis(200))
                .unwrap_or(true);
        if let Ok(mut snap) = self.0.snapshot.lock() {
            snap.keys_visited = snap.keys_visited.saturating_add(keys_delta);
            snap.values_visited = snap.values_visited.saturating_add(values_delta);
            snap.found = snap.found.saturating_add(found_delta);
            snap.skipped = snap.skipped.saturating_add(skipped_delta);
            if should_bump {
                if let Some(b) = active_branch {
                    snap.active_branch = Some(b.to_string());
                }
                if view.is_some() {
                    snap.view = view;
                }
                snap.elapsed_ms = self.0.started.elapsed().as_millis() as u64;
                snap.seq = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
                if let Ok(mut last) = self.0.last_emit.lock() {
                    *last = Instant::now();
                }
            }
        }
    }

    pub fn set_item_progress(&self, completed: u64, total: u64) {
        if let Ok(mut snap) = self.0.snapshot.lock() {
            snap.completed_items = completed;
            snap.total_items = Some(total);
            snap.elapsed_ms = self.0.started.elapsed().as_millis() as u64;
            snap.seq = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
        }
    }

    pub fn snapshot(&self) -> RegistryProgress {
        if let Ok(mut snap) = self.0.snapshot.lock() {
            snap.elapsed_ms = self.0.started.elapsed().as_millis() as u64;
            if self.is_cancelled()
                && matches!(
                    snap.state,
                    RegistryProgressState::Queued | RegistryProgressState::Running
                )
            {
                snap.state = RegistryProgressState::Cancelling;
            }
            snap.clone()
        } else {
            RegistryProgress {
                job_id: String::new(),
                seq: 0,
                state: RegistryProgressState::Failed,
                stage: RegistryProgressStage::Walk,
                active_branch: None,
                view: None,
                keys_visited: 0,
                values_visited: 0,
                found: 0,
                skipped: 0,
                completed_items: 0,
                total_items: None,
                elapsed_ms: 0,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryItemStatus {
    Removed,
    AlreadyMissing,
    Protected,
    Changed,
    AccessDenied,
    Locked,
    Unsupported,
    BackupFailed,
    StillPresent,
    VerificationFailed,
    Cancelled,
    NotAttempted,
    Failed,
    Restored,
    AlreadyRestored,
    RestoreConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryItemResult {
    pub item_id: String,
    pub operation: RegistryOperation,
    pub stage: RegistryProgressStage,
    pub status: RegistryItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub win32_code: Option<u32>,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    pub verified: bool,
    pub affected_keys: u64,
    pub affected_values: u64,
}

/// Lossless raw registry value representation preserving UTF-16 names, Win32 type ID, and raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawRegValue {
    /// Lossless UTF-16 value name (`vec![]` = default unnamed value).
    pub name_utf16: Vec<u16>,
    /// Display string (`""` = default unnamed value).
    pub name: String,
    /// Win32 REG_* type constant (e.g. 1=REG_SZ, 2=REG_EXPAND_SZ, 3=REG_BINARY, 4=REG_DWORD, 7=REG_MULTI_SZ, 11=REG_QWORD).
    pub reg_type: u32,
    pub bytes: Vec<u8>,
}

impl RawRegValue {
    pub fn type_label(&self) -> String {
        reg_type_name(self.reg_type).to_string()
    }
}

pub fn reg_type_name(reg_type: u32) -> &'static str {
    match reg_type {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeNodeManifest {
    /// Relative subkey path from the tree root (`""` for the root itself).
    pub rel_path: String,
    pub rel_path_utf16: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_descriptor: Option<Vec<u8>>,
    pub values: Vec<RawRegValue>,
    pub value_digests: Vec<([u16; 0], [u8; 32])>,
    pub is_symlink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeManifest {
    /// All nodes sorted by `rel_path_utf16` (root first, leaves last).
    /// Deletion iterates in reverse order (leaves first, root last).
    pub nodes: Vec<TreeNodeManifest>,
    pub digest: [u8; 32],
    pub key_count: u64,
    pub value_count: u64,
    pub complete: bool,
    pub has_symlink: bool,
    pub has_unknown_type: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    NotFound,
    AccessDenied(Option<u32>),
    Locked(Option<u32>),
    Changed,
    Symlink,
    CorruptData(String),
    Unsupported(String),
    OutOfMemory,
    Cancelled,
    Io(Option<u32>, String),
}

impl RegistryError {
    pub fn win32_code(&self) -> Option<u32> {
        match self {
            Self::AccessDenied(c) | Self::Locked(c) | Self::Io(c, _) => *c,
            _ => None,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::AccessDenied(_) => "access_denied",
            Self::Locked(_) => "locked",
            Self::Changed => "changed",
            Self::Symlink => "symlink",
            Self::CorruptData(_) => "corrupt_data",
            Self::Unsupported(_) => "unsupported",
            Self::OutOfMemory => "out_of_memory",
            Self::Cancelled => "cancelled",
            Self::Io(_, _) => "io_error",
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not_found"),
            Self::AccessDenied(c) => write!(f, "access_denied({c:?})"),
            Self::Locked(c) => write!(f, "locked({c:?})"),
            Self::Changed => write!(f, "changed"),
            Self::Symlink => write!(f, "symlink"),
            Self::CorruptData(m) => write!(f, "corrupt_data: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::OutOfMemory => write!(f, "out_of_memory"),
            Self::Cancelled => write!(f, "cancelled"),
            Self::Io(c, m) => write!(f, "io_error({c:?}): {m}"),
        }
    }
}

impl std::error::Error for RegistryError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumKeyEntry {
    pub name_utf16: Vec<u16>,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReadSnapshot {
    pub subkeys: Vec<EnumKeyEntry>,
    pub values: Vec<RawRegValue>,
}

/// Abstract read-only + transactional registry backend.
/// Implemented by `WindowsRegistryBackend` in production and `MockRegistryBackend` in tests.
pub trait RegistryBackend: Send + Sync {
    fn is_64bit_os(&self) -> bool;
    fn current_user_sid(&self) -> Option<String>;
    fn machine_id(&self) -> String;
    fn supports_transactions(&self) -> bool;

    /// Returns loaded user SIDs under `HKEY_USERS` plus count of excluded system roots
    /// (`.DEFAULT`, `S-1-5-18`, `S-1-5-19`, `S-1-5-20`).
    fn list_loaded_user_sids(&self) -> Result<(Vec<String>, u64), RegistryError>;

    /// Expands `%VAR%` strings within the specified user SID's environment.
    fn expand_env_for_sid(&self, sid: Option<&str>, raw: &str) -> Option<String>;

    /// Checks whether a key exists and whether it is a symbolic link (without following it).
    fn key_exists(&self, key: &RegKeyId) -> Result<bool, RegistryError>;
    fn is_symlink(&self, key: &RegKeyId) -> Result<bool, RegistryError>;

    /// Reads subkeys and values from a single validated, non-symlink handle.
    fn read_key_snapshot(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<KeyReadSnapshot, RegistryError> {
        if self.is_symlink(key)? {
            return Err(RegistryError::Symlink);
        }
        let subkeys = self.enum_subkeys(key, cancel)?;
        let values = self.enum_values(key, cancel)?;
        Ok(KeyReadSnapshot { subkeys, values })
    }

    fn enum_subkeys(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<EnumKeyEntry>, RegistryError>;

    fn enum_values(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<RawRegValue>, RegistryError>;

    fn read_value(&self, key: &RegKeyId, value_name: &str) -> Result<RawRegValue, RegistryError>;

    fn read_security_descriptor(&self, key: &RegKeyId) -> Result<Option<Vec<u8>>, RegistryError>;

    fn read_key_class(&self, key: &RegKeyId) -> Result<Option<String>, RegistryError>;

    fn begin_transaction(&self, description: &str) -> Result<Box<dyn RegistryTx>, RegistryError>;
}

/// Pre-uninstall registry inventory snapshot bound to exact hive, SID, and access view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreUninstallRegistryTree {
    pub hive: Hive,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub view: View,
    pub access_view: AccessView,
    pub root_subkey: String,
    #[serde(default)]
    pub known_rel_paths: Vec<String>,
    #[serde(default)]
    pub known_value_names: Vec<String>,
}

/// Lossless canonical key for deduplicating registry targets without display-string collisions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalRegTargetKey {
    pub hive: Hive,
    pub sid: Option<String>,
    pub access_view: AccessView,
    pub subkey_utf16: Vec<Vec<u16>>,
    pub value_utf16: Option<Vec<u16>>,
}

impl CanonicalRegTargetKey {
    pub fn from_reg(key: &RegKeyId, value_name: Option<&str>) -> Self {
        let subkey_utf16 = if !key.subkey_utf16.is_empty() {
            key.subkey_utf16
                .iter()
                .map(|seg| {
                    // Case-insensitive Windows segment comparison preserving UTF-16 units.
                    let s = String::from_utf16_lossy(seg);
                    s.to_ascii_lowercase().encode_utf16().collect()
                })
                .collect()
        } else {
            key.subkey
                .split('\\')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase().encode_utf16().collect())
                .collect()
        };
        let value_utf16 = value_name.map(|v| v.encode_utf16().collect());
        Self {
            hive: key.hive,
            sid: key.sid.as_ref().map(|s| s.to_ascii_lowercase()),
            access_view: key.access_view,
            subkey_utf16,
            value_utf16,
        }
    }
}

/// RAII transactional handle. Dropping without calling `commit()` rolls back automatically.
pub trait RegistryTx: Send {
    fn key_exists(&self, key: &RegKeyId) -> Result<bool, RegistryError>;
    fn enum_subkeys(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<EnumKeyEntry>, RegistryError>;
    fn enum_values(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<RawRegValue>, RegistryError>;
    fn read_value(&self, key: &RegKeyId, value_name: &str) -> Result<RawRegValue, RegistryError>;
    fn read_security_descriptor(&self, key: &RegKeyId) -> Result<Option<Vec<u8>>, RegistryError>;
    fn read_key_class(&self, key: &RegKeyId) -> Result<Option<String>, RegistryError>;
    fn delete_value(&mut self, key: &RegKeyId, value_name: &str) -> Result<(), RegistryError>;
    fn delete_empty_key(
        &mut self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<(), RegistryError>;
    /// Creates a brand-new key strictly; returns `Err(RegistryError::Changed)` if the key already exists.
    fn create_key(
        &mut self,
        key: &RegKeyId,
        class_name: Option<&str>,
    ) -> Result<(), RegistryError>;
    fn set_value(&mut self, key: &RegKeyId, value: &RawRegValue) -> Result<(), RegistryError>;
    fn set_security_descriptor(
        &mut self,
        key: &RegKeyId,
        sd: &[u8],
    ) -> Result<(), RegistryError>;
    fn commit(self: Box<Self>) -> Result<(), RegistryError>;
    fn rollback(self: Box<Self>) -> Result<(), RegistryError>;
}

/// Masks secret-looking value contents from UI display while keeping metadata visible.
pub fn is_sensitive_value_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    const SECRET_HINTS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "privatekey",
        "private_key",
        "credential",
        "auth",
        "bearer",
        "license",
        "serial",
        "cdkey",
        "productkey",
    ];
    SECRET_HINTS.iter().any(|h| low.contains(h))
}

/// Maps `Hive` + `sid` to a privacy-safe SID label for UI display.
pub fn format_sid_label(hive: Hive, sid: Option<&str>, current_sid: Option<&str>) -> Option<String> {
    match hive {
        Hive::Hkcu => Some("Oturum kullanıcısı".to_string()),
        Hive::Hklm => None,
        Hive::Hku => {
            let s = sid?;
            if current_sid.is_some_and(|cs| cs.eq_ignore_ascii_case(s)) {
                Some("Oturum kullanıcısı".to_string())
            } else {
                // Keep only suffix RID so full SID is not unnecessarily leaked when reporting other profiles.
                let tail = s.rsplit('-').next().unwrap_or("profil");
                Some(format!("Diğer profil (…-{tail})"))
            }
        }
    }
}
