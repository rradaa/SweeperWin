//! Advanced 3-tier post-uninstall leftover scanner and protected cleaner.
//!
//! Layers:
//! - Safe: Registered install path, traces, shortcut targets and uninstall/startup records.
//! - Moderate: Also inspect WER AppPath, registry path values, services and tasks.
//! - Advanced: Also inspect Prefetch, MuiCache, CLSID, user PATH and unselected
//!   name hints outside personal document folders.
//!
//! Safety:
//! - Cross-checks active installed programs to protect shared publishers
//!   (Microsoft, Google, Adobe, etc.) from false positives.
//! - Automatic `.reg` backup before any registry deletion.
//! - Recycle Bin deletion by default, optional permanent delete.
//! - Locked files require revalidation after reboot.

mod associations;
mod deep;
mod evidence;
mod firewall;
pub(crate) mod identity;
pub mod jobs;
mod policy;
pub mod providers;
pub mod registry;
#[cfg(test)]
mod tests;
use jobs::Job;
pub use policy::Decision;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

// ---------------------------------------------------------------------------
// SPEC §2: Canonical V2 type contract
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hive {
    Hkcu,
    Hklm,
    Hku,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum AccessView {
    #[default]
    Native,
    X86,
    X64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Shared,
    X86,
    X64,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "camelCase")]
pub struct FileId {
    pub volume: u64,
    pub index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegKeyId {
    pub hive: Hive,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub view: View,
    #[serde(default)]
    pub access_view: AccessView,
    pub subkey: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subkey_utf16: Vec<Vec<u16>>,
}

impl RegKeyId {
    /// Parses a display registry key string (`HKLM:\SOFTWARE\...`) into a structured `RegKeyId`.
    /// Never folds `WOW6432Node` twice; maps it to `View::X86` with the normalized subkey.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (hive, sid, rest) = if let Some(tail) = trimmed
            .strip_prefix("HKCU:\\")
            .or_else(|| trimmed.strip_prefix("hkcu:\\"))
            .or_else(|| trimmed.strip_prefix("HKCU\\"))
            .or_else(|| trimmed.strip_prefix("hkcu\\"))
        {
            (Hive::Hkcu, None, tail)
        } else if let Some(tail) = trimmed
            .strip_prefix("HKLM:\\")
            .or_else(|| trimmed.strip_prefix("hklm:\\"))
            .or_else(|| trimmed.strip_prefix("HKLM\\"))
            .or_else(|| trimmed.strip_prefix("hklm\\"))
        {
            (Hive::Hklm, None, tail)
        } else {
            let tail = trimmed
                .strip_prefix("HKU:\\")
                .or_else(|| trimmed.strip_prefix("hku:\\"))
                .or_else(|| trimmed.strip_prefix("HKU\\"))
                .or_else(|| trimmed.strip_prefix("hku\\"))?;
            let (s, rem) = tail.split_once('\\')?;
            if s.is_empty() {
                return None;
            }
            (Hive::Hku, Some(s.to_string()), rem)
        };
        let norm = rest.replace('/', "\\").trim_matches('\\').to_string();
        if norm.is_empty() {
            return None;
        }
        let lower = norm.to_ascii_lowercase();
        if let Some(after) = lower.strip_prefix("software\\wow6432node\\") {
            let start = norm.len().saturating_sub(after.len());
            let tail = norm.get(start..)?;
            let subkey = format!(r"SOFTWARE\{tail}");
            let subkey_utf16 = subkey
                .split('\\')
                .map(|s| s.encode_utf16().collect())
                .collect();
            return Some(Self {
                hive,
                sid,
                view: View::X86,
                access_view: AccessView::X86,
                subkey,
                subkey_utf16,
            });
        }
        if let Some(after) = lower.strip_prefix("software\\classes\\wow6432node\\") {
            let start = norm.len().saturating_sub(after.len());
            let tail = norm.get(start..)?;
            let subkey = format!(r"SOFTWARE\Classes\{tail}");
            let subkey_utf16 = subkey
                .split('\\')
                .map(|s| s.encode_utf16().collect())
                .collect();
            return Some(Self {
                hive,
                sid,
                view: View::X86,
                access_view: AccessView::X86,
                subkey,
                subkey_utf16,
            });
        }
        let (view, access_view) = if hive == Hive::Hkcu || hive == Hive::Hku {
            (View::Shared, AccessView::Native)
        } else {
            (View::X64, AccessView::X64)
        };
        let subkey_utf16 = norm
            .split('\\')
            .map(|s| s.encode_utf16().collect())
            .collect();
        Some(Self {
            hive,
            sid,
            view,
            access_view,
            subkey: norm,
            subkey_utf16,
        })
    }

    pub fn new_simple(hive: Hive, view: View, subkey: impl Into<String>) -> Self {
        let subkey = subkey.into();
        let access_view = match view {
            View::X86 => AccessView::X86,
            View::X64 => AccessView::X64,
            View::Shared => AccessView::Native,
        };
        let subkey_utf16 = subkey
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(|s| s.encode_utf16().collect())
            .collect();
        Self {
            hive,
            sid: None,
            view,
            access_view,
            subkey,
            subkey_utf16,
        }
    }

    pub fn display_path(&self) -> String {
        let hive_prefix = match self.hive {
            Hive::Hkcu => "HKCU".to_string(),
            Hive::Hklm => "HKLM".to_string(),
            Hive::Hku => match &self.sid {
                Some(s) => format!(r"HKU\{s}"),
                None => "HKU".to_string(),
            },
        };
        let sub = match (self.hive, self.view) {
            (Hive::Hklm, View::X86)
                if self.subkey.to_ascii_lowercase().starts_with("software\\") =>
            {
                let tail = self.subkey.get(9..).unwrap_or(&self.subkey);
                format!(r"SOFTWARE\WOW6432Node\{tail}")
            }
            _ => self.subkey.clone(),
        };
        format!(r"{hive_prefix}:\{sub}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Target {
    Fs {
        path: PathBuf,
        id: FileId,
    },
    Reg {
        key: RegKeyId,
        /// `None` = registry key, `Some("")` = default unnamed value, `Some(name)` = named value (may contain `::`).
        value: Option<String>,
    },
    Task(String),
    Service(String),
    UserPath(PathBuf),
    Firewall {
        policy_store: String,
        rule_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OwnerKey {
    pub sid: String,
    pub kind: String,
    pub program_id: String,
    pub registration: Option<RegKeyId>,
    pub msi_product: Option<String>,
    pub pfn: Option<String>,
    pub browser: Option<String>,
    pub profile: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Inventory,
    Files,
    Links,
    Wer,
    Registry,
    Associations,
    Tasks,
    Services,
    Environment,
    Packages,
    Extensions,
    Firewall,
    Trace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    Denied,
    Malformed,
    Limit,
    Timeout,
    Unsupported,
    Io,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderResult {
    pub provider: Provider,
    pub coverage: Coverage,
    pub visited: u64,
    #[serde(default)]
    pub issues: Vec<Issue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryRef {
    pub path: PathBuf,
    pub id: FileId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Baseline {
    pub target: Target,
    pub binary: Option<PathBuf>,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    Direct,
    PreExisting,
    ExactName,
    Publisher,
    Token,
    Hint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub provider: Provider,
    pub signal: Signal,
    pub origin: Target,
    pub owner: Option<OwnerKey>,
    pub binary: Option<PathBuf>,
    pub digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Protected,
    Shared,
    Excluded,
    UnsafePath,
    Conflict,
    UserData,
    Inferred,
    Incomplete,
    Changed,
    Unsupported,
    Unverified,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct Candidate {
    pub target: Target,
    pub category: LeftoverCategory,
    pub evidence: Vec<Evidence>,
    pub risks: BTreeSet<Risk>,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Suppress,
    ReportOnly,
    Manual,
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub score: u8,
    pub confidence: LeftoverConfidence,
    pub action: Action,
    pub risks: BTreeSet<Risk>,
}

use chrono::Utc;
use rand::RngCore;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::backup::export_registry_keys_snapshot;
use crate::programs::{
    append_uninstall_history, detect_squirrel_info, expand_windows_env_vars, extract_steam_app_id,
    is_protected_launcher_path, is_protected_launcher_registry_path, is_safe_force_uninstall_dir,
    is_safe_third_party_service_image, is_shared_launcher_or_host, is_target_itself_launcher,
    InstalledProgram, UninstallHistoryEntry,
};
use crate::security::normalize_lexical;

#[cfg(windows)]
use crate::windows_system::CREATE_NO_WINDOW;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverScanLevel {
    Safe,
    #[default]
    Moderate,
    Advanced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverCategory {
    #[serde(rename = "filesystem")]
    FileSystem,
    Registry,
    Shortcut,
    #[serde(rename = "task")]
    ScheduledTask,
    Service,
    Environment,
    Firewall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverConfidence {
    Certain,
    Probable,
    Review,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverDeleteMode {
    #[default]
    RecycleBin,
    Permanent,
}

pub const RECYCLE_BIN_UNAVAILABLE_REASON: &str = "object_lock_unavailable";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverFileCapabilities {
    pub supported_modes: Vec<LeftoverDeleteMode>,
    #[serde(default)]
    pub recycle_bin_unavailable_reason: Option<String>,
}

impl LeftoverFileCapabilities {
    pub fn supports(&self, mode: LeftoverDeleteMode) -> bool {
        self.supported_modes.contains(&mode)
    }
}

pub fn leftover_file_capabilities() -> LeftoverFileCapabilities {
    #[cfg(windows)]
    let supported_modes = vec![LeftoverDeleteMode::Permanent];
    #[cfg(not(windows))]
    let supported_modes = Vec::new();
    LeftoverFileCapabilities {
        supported_modes,
        recycle_bin_unavailable_reason: Some(RECYCLE_BIN_UNAVAILABLE_REASON.to_string()),
    }
}

pub fn is_file_leftover_category(category: LeftoverCategory) -> bool {
    matches!(
        category,
        LeftoverCategory::FileSystem | LeftoverCategory::Shortcut
    )
}

pub fn is_file_delete_mode_supported(mode: LeftoverDeleteMode) -> bool {
    leftover_file_capabilities().supports(mode)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverItem {
    #[serde(flatten, default)]
    pub decision: Decision,
    pub id: String,
    pub category: LeftoverCategory,
    pub kind: String,
    pub path: String,
    pub size_bytes: u64,
    pub confidence: LeftoverConfidence,
    pub score: u8,
    pub selected_by_default: bool,
    pub reason: String,
    #[serde(default)]
    pub match_detail: String,
    #[serde(default)]
    pub risk_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<registry::LeftoverRegistryMeta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverVerificationStatus {
    Removed,
    AlreadyMissing,
    StillPresent,
    AfterRestart,
    Kept,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverVerificationItem {
    #[serde(default)]
    pub item_id: String,
    pub path: String,
    pub status: LeftoverVerificationStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverScanRequest {
    pub program_name: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub install_location: String,
    #[serde(default)]
    pub uninstall_string: String,
    #[serde(default)]
    pub program_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub level: LeftoverScanLevel,
    #[serde(default)]
    pub trace_files: Vec<String>,
    #[serde(default)]
    pub trace_registry_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverScanReport {
    #[serde(default)]
    pub issues: Vec<String>,
    #[serde(default)]
    pub coverage: Vec<ProviderResult>,
    #[serde(default)]
    pub registry_coverage: Vec<registry::RegistryCoverage>,
    #[serde(default)]
    pub registry_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_next_cursor: Option<String>,
    pub program_name: String,
    pub level: LeftoverScanLevel,
    pub items: Vec<LeftoverItem>,
    pub total_bytes: u64,
    pub duration_ms: u64,
    pub protected_publishers: Vec<String>,
    /// Server-side plan binding opaque item IDs to verified targets/digests. Never serialized.
    #[serde(skip)]
    pub registry_plan: Option<registry::RegistryPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverCleanRequest {
    pub program_name: String,
    #[serde(default)]
    pub program_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub browser: String,
    pub items: Vec<LeftoverItem>,
    #[serde(default)]
    pub delete_mode: LeftoverDeleteMode,
    #[serde(default = "default_true")]
    pub schedule_locked_on_reboot: bool,
    /// Verified server-side plan consumed from a live preview. Never accepted from IPC JSON.
    #[serde(skip)]
    pub registry_plan: Option<registry::RegistryPlan>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverCleanReport {
    pub deleted_count: usize,
    pub bytes_freed: u64,
    pub scheduled_for_reboot: Vec<String>,
    pub failed_items: Vec<String>,
    pub registry_backup_file: Option<String>,
    #[serde(default)]
    pub registry_backup_aborted: bool,
    #[serde(default)]
    pub registry_results: Vec<registry::RegistryItemResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_backup_id: Option<String>,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub verification: Vec<LeftoverVerificationItem>,
}

impl LeftoverCleanReport {
    /// Returns true only when every expected item ID is uniquely verified as
    /// `Removed` or `AlreadyMissing`, with no failures, reboot deferrals,
    /// cancellation, or aborted backups.
    pub fn is_completely_verified(&self, expected_item_ids: &[String]) -> bool {
        if expected_item_ids.is_empty()
            || self.cancelled
            || self.registry_backup_aborted
            || !self.failed_items.is_empty()
            || !self.scheduled_for_reboot.is_empty()
        {
            return false;
        }
        let mut expected = HashSet::with_capacity(expected_item_ids.len());
        for id in expected_item_ids {
            if id.is_empty() || !expected.insert(id.as_str()) {
                return false;
            }
        }
        if self.verification.len() != expected.len() {
            return false;
        }
        let mut seen = HashSet::with_capacity(expected.len());
        for item in &self.verification {
            if item.item_id.is_empty()
                || !expected.contains(item.item_id.as_str())
                || !seen.insert(item.item_id.as_str())
            {
                return false;
            }
            if !matches!(
                item.status,
                LeftoverVerificationStatus::Removed | LeftoverVerificationStatus::AlreadyMissing
            ) {
                return false;
            }
        }
        seen.len() == expected.len()
    }
}

fn rejected_clean_report_with<F>(
    items: &[LeftoverItem],
    cancelled: bool,
    mut detail_for: F,
) -> LeftoverCleanReport
where
    F: FnMut(&LeftoverItem) -> &'static str,
{
    let mut verification = Vec::with_capacity(items.len());
    let mut failed_items = Vec::with_capacity(items.len());
    for item in items {
        failed_items.push(item.path.clone());
        verification.push(LeftoverVerificationItem {
            item_id: item.id.clone(),
            path: item.path.clone(),
            status: LeftoverVerificationStatus::Kept,
            detail: detail_for(item).into(),
        });
    }
    LeftoverCleanReport {
        deleted_count: 0,
        bytes_freed: 0,
        scheduled_for_reboot: Vec::new(),
        failed_items,
        registry_backup_file: None,
        registry_backup_aborted: false,
        registry_results: Vec::new(),
        registry_backup_id: None,
        cancelled,
        verification,
    }
}

fn rejected_clean_report(
    items: &[LeftoverItem],
    detail: &'static str,
    cancelled: bool,
) -> LeftoverCleanReport {
    rejected_clean_report_with(items, cancelled, |_| detail)
}

pub(crate) fn reconcile_registry_execution_results(
    reg_items: &[&LeftoverItem],
    exec_results: Vec<registry::RegistryItemResult>,
) -> (
    usize,
    Vec<LeftoverVerificationItem>,
    Vec<String>,
    Vec<registry::RegistryItemResult>,
) {
    let mut expected_by_id: std::collections::HashMap<&str, &LeftoverItem> =
        std::collections::HashMap::with_capacity(reg_items.len());
    for it in reg_items {
        expected_by_id.insert(it.id.as_str(), *it);
    }

    let mut counts: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::with_capacity(exec_results.len());
    let mut failed_items = Vec::new();
    for res in &exec_results {
        if !expected_by_id.contains_key(res.item_id.as_str()) {
            failed_items.push(format!("Beklenmeyen kayıt sonucu: {}", res.item_id));
        } else {
            let entry = counts.entry(res.item_id.as_str()).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    let mut unique_results: std::collections::HashMap<String, &registry::RegistryItemResult> =
        std::collections::HashMap::with_capacity(exec_results.len());
    for res in &exec_results {
        if counts.get(res.item_id.as_str()).copied() == Some(1) {
            unique_results.insert(res.item_id.clone(), res);
        }
    }

    let mut verified_removed = 0usize;
    let mut verification = Vec::with_capacity(reg_items.len());
    for it in reg_items {
        let Some(res) = unique_results.get(it.id.as_str()) else {
            failed_items.push(it.path.clone());
            verification.push(LeftoverVerificationItem {
                item_id: it.id.clone(),
                path: it.path.clone(),
                status: LeftoverVerificationStatus::Kept,
                detail: "Sonuç doğrulanamadı".into(),
            });
            continue;
        };

        let (status, detail) = match (res.status, res.verified) {
            (registry::RegistryItemStatus::Removed, true) => {
                verified_removed = verified_removed.saturating_add(1);
                (
                    LeftoverVerificationStatus::Removed,
                    "Doğrulandı".to_string(),
                )
            }
            (registry::RegistryItemStatus::AlreadyMissing, true) => (
                LeftoverVerificationStatus::AlreadyMissing,
                "Zaten yok".to_string(),
            ),
            (
                registry::RegistryItemStatus::Removed
                | registry::RegistryItemStatus::AlreadyMissing,
                false,
            ) => {
                failed_items.push(it.path.clone());
                (
                    LeftoverVerificationStatus::Kept,
                    "Sonuç doğrulanamadı".to_string(),
                )
            }
            (registry::RegistryItemStatus::AccessDenied, _) => {
                failed_items.push(it.path.clone());
                (
                    LeftoverVerificationStatus::Kept,
                    "Erişim reddedildi".to_string(),
                )
            }
            (registry::RegistryItemStatus::BackupFailed, _) => {
                failed_items.push(it.path.clone());
                (
                    LeftoverVerificationStatus::Kept,
                    "Yedekleme başarısız olduğu için iptal edildi".to_string(),
                )
            }
            (registry::RegistryItemStatus::StillPresent, _) => {
                failed_items.push(it.path.clone());
                (
                    LeftoverVerificationStatus::StillPresent,
                    res.reason_code.clone(),
                )
            }
            (registry::RegistryItemStatus::Cancelled, _) => {
                failed_items.push(it.path.clone());
                (LeftoverVerificationStatus::Kept, "İptal edildi".to_string())
            }
            (registry::RegistryItemStatus::VerificationFailed, _) => {
                failed_items.push(it.path.clone());
                (
                    LeftoverVerificationStatus::Kept,
                    "Sonuç doğrulanamadı".to_string(),
                )
            }
            _ => {
                failed_items.push(it.path.clone());
                let msg = if res.reason_code.trim().is_empty() {
                    "Sonuç doğrulanamadı".to_string()
                } else {
                    res.reason_code.clone()
                };
                (LeftoverVerificationStatus::Kept, msg)
            }
        };

        verification.push(LeftoverVerificationItem {
            item_id: it.id.clone(),
            path: it.path.clone(),
            status,
            detail,
        });
    }

    (verified_removed, verification, failed_items, exec_results)
}

const BUILTIN_PROTECTED_PUBLISHERS: &[&str] = &[
    "microsoft",
    "microsoft corporation",
    "windows",
    "google",
    "google llc",
    "adobe",
    "adobe inc",
    "adobe systems",
    "apple",
    "apple inc",
    "intel",
    "intel corporation",
    "nvidia",
    "nvidia corporation",
    "amd",
    "advanced micro devices",
    "valve",
    "steam",
    "epic games",
    "ubisoft",
    "electronic arts",
    "blizzard entertainment",
    "riot games",
    "gog.com",
    "oracle",
    "meta",
    "mozilla",
];

const STOPWORDS: &[&str] = &[
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "microsoft",
    "common",
    "common files",
    "shared",
    "bin",
    "app",
    "apps",
    "data",
    "temp",
    "cache",
    "config",
    "local",
    "locallow",
    "roaming",
    "users",
    "default",
    "public",
    "desktop",
    "documents",
    "downloads",
    "saved games",
    "setup",
    "installer",
    "uninstall",
    "uninstaller",
    "unins000",
    "msiexec",
    "update",
    "updater",
    "helper",
    "launcher",
    "client",
    "service",
    "user",
    "reader",
    "player",
    "editor",
    "viewer",
    "pro",
    "plus",
    "studio",
    "mobile",
    "manager",
    "monitor",
    "driver",
    "drivers",
    "runtime",
    "tools",
    "tool",
    "utility",
    "utilities",
    "photos",
    "terminal",
    "office",
    "security",
    "backup",
    "sync",
    "agent",
    "core",
    "framework",
    "sdk",
    "kit",
    "suite",
    "home",
    "server",
    "express",
    "standard",
    "enterprise",
    "community",
    "free",
    "beta",
    "preview",
];

fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}_{}", hex::encode(b))
}

fn is_stopword(s: &str) -> bool {
    let low = s.trim().to_lowercase();
    if low.len() < 3 {
        return true;
    }
    STOPWORDS.contains(&low.as_str())
}

const BROWSER_STOPWORDS: &[&str] = &[
    "chrome",
    "google chrome",
    "edge",
    "microsoft edge",
    "brave",
    "opera",
    "opera gx",
    "firefox",
    "mozilla firefox",
    "browser",
    "extension",
    "eklenti",
];

const LAUNCHER_STOPWORDS: &[&str] = &[
    "steam",
    "steamapps",
    "valve",
    "epic",
    "epicgames",
    "epicgameslauncher",
    "ubisoft",
    "ubisoftconnect",
    "uplay",
    "riot",
    "riotclient",
    "riotclientservices",
    "battlenet",
    "battle.net",
    "origin",
    "ea",
    "eadesktop",
    "gog",
    "galaxyclient",
    "games",
    "common",
    "rundll32",
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
];

fn is_launcher_stopword(s: &str) -> bool {
    let low = s.trim().to_lowercase();
    LAUNCHER_STOPWORDS.contains(&low.as_str())
}

/// Derives the UWP PackageFamilyName (`<Name>_<PublisherId>`) from a PackageFullName
/// (`<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`).
pub fn extract_uwp_package_family_name(package_full_name: &str) -> Option<String> {
    let trimmed = package_full_name.trim();
    if !trimmed.contains('_')
        || !trimmed
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('_').collect();
    if parts.len() == 5 {
        let name = parts[0].trim();
        let pub_id = parts.last()?.trim();
        if !name.is_empty() && !pub_id.is_empty() {
            return Some(format!("{name}_{pub_id}"));
        }
    }
    if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        return Some(trimmed.to_string());
    }
    None
}

/// Extracts the raw extension ID from either `Browser:Profile:ExtId` or an extension path.
pub fn extract_extension_id(program_id: &str, install_location: &str) -> Option<String> {
    let raw_id = program_id.trim();
    if let Some((_, last)) = raw_id.rsplit_once(':') {
        let clean = last.trim();
        if !clean.is_empty() {
            return Some(clean.to_string());
        }
    }
    if !raw_id.is_empty() && !raw_id.contains('\\') && !raw_id.contains('/') {
        return Some(raw_id.to_string());
    }
    let loc = install_location.trim().trim_end_matches(['\\', '/']);
    if !loc.is_empty() {
        let p = Path::new(loc);
        let stem = if p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("xpi"))
            .unwrap_or(false)
        {
            p.file_stem()
        } else {
            p.file_name()
        };
        if let Some(s) = stem.map(|x| x.to_string_lossy().trim().to_string()) {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Scans UWP/MSIX package data directories and browser extension storage leftovers.
pub fn scan_special_kind_leftovers(req: &LeftoverScanRequest) -> Vec<LeftoverItem> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    let mut push_path = |path: &Path, tag: &str, reason: &str| {
        let norm = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if !path.exists() || !seen.insert(norm) {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let is_dir = meta.is_dir();
        if is_dir && !is_safe_force_uninstall_dir(path) {
            return;
        }
        let sz = if is_dir {
            dir_size_bounded(path, 2_000)
        } else {
            meta.len()
        };
        let (score, confidence, _) = score_candidate(tag, req.level);
        items.push(LeftoverItem {
            decision: Decision::from_source(policy::Source::Profile),
            id: random_id("lo_sp"),
            category: LeftoverCategory::FileSystem,
            kind: if is_dir {
                "directory".into()
            } else {
                "file".into()
            },
            path: path.to_string_lossy().into_owned(),
            size_bytes: sz,
            confidence,
            score,
            selected_by_default: false,
            reason: reason.to_string(),
            match_detail: "Doğrudan paket/eklenti kimliği".into(),
            risk_flags: vec!["Kullanıcı verisi • yalnızca elle seçim".into()],
            registry: None,
        });
    };

    if req.kind.eq_ignore_ascii_case("uwp") {
        let family = extract_uwp_package_family_name(&req.program_id);
        if let (Some(pfn), Some(local)) = (family, std::env::var_os("LOCALAPPDATA")) {
            push_path(
                &PathBuf::from(local).join("Packages").join(pfn),
                "install_location",
                "UWP paket verileri",
            );
        }
    } else if req.kind.eq_ignore_ascii_case("extension") {
        if let Some(ext_id) = extract_extension_id(&req.program_id, &req.install_location) {
            let ext_path = Path::new(req.install_location.trim());
            if ext_id.contains(['/', '\\', ':', '\0'])
                || ext_id.trim_matches('.').is_empty()
                || !ext_path.is_absolute()
                || ext_path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || !extract_extension_id("", &req.install_location).is_some_and(|s| s == ext_id)
            {
                return items;
            }
            let mut profile_dirs: Vec<PathBuf> = Vec::new();
            // For Chromium: <Profile>/Extensions/<ext_id> -> parent of Extensions is <Profile>
            if let Some(parent) = ext_path.parent() {
                let p_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if p_name.eq_ignore_ascii_case("extensions") {
                    if let Some(prof) = parent.parent() {
                        profile_dirs.push(prof.to_path_buf());
                    }
                }
            }

            let is_firefox = req.browser.eq_ignore_ascii_case("firefox")
                || req.install_location.to_lowercase().ends_with(".xpi");

            for prof in &profile_dirs {
                if is_firefox {
                    push_path(
                        &prof.join("browser-extension-data").join(&ext_id),
                        "install_location",
                        "Firefox eklenti verileri",
                    );
                } else {
                    for sub in [
                        "Extensions",
                        "Local Extension Settings",
                        "Sync Extension Settings",
                        "Managed Extension Settings",
                    ] {
                        push_path(
                            &prof.join(sub).join(&ext_id),
                            "install_location",
                            "Tarayıcı eklenti verileri",
                        );
                    }
                    let idb = prof
                        .join("IndexedDB")
                        .join(format!("chrome-extension_{ext_id}_0.indexeddb.leveldb"));
                    push_path(&idb, "exact_appdata", "Eklenti IndexedDB verisi");
                    let idb_blob = prof
                        .join("IndexedDB")
                        .join(format!("chrome-extension_{ext_id}_0.indexeddb.blob"));
                    push_path(&idb_blob, "exact_appdata", "Eklenti IndexedDB verisi");
                }
            }
        }
    }

    items
}

fn strip_version_and_qualifiers(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    // Drop parenthesized tags like "(x64)", "(64-bit)", "(User)", "(en-US)"
    for tag in [
        "(x64)",
        "(x86)",
        "(64-bit)",
        "(32-bit)",
        "(arm64)",
        "(user)",
        "(system)",
        "(machine)",
        "(portable)",
        "x64",
        "x86",
        "64-bit",
        "32-bit",
    ] {
        let lower = s.to_ascii_lowercase();
        if let Some(pos) = lower.find(tag) {
            let end = pos + tag.len();
            if s.is_char_boundary(pos) && s.is_char_boundary(end) {
                s.replace_range(pos..end, " ");
            }
        }
    }

    // Remove trailing version tokens (e.g., "132.0.2", "v24.08", "2024")
    let parts: Vec<&str> = s.split_whitespace().collect();
    let mut kept: Vec<&str> = Vec::with_capacity(parts.len());
    for (i, part) in parts.iter().enumerate() {
        let p_low = part.to_lowercase();
        if i > 0 {
            let trimmed_v = p_low.strip_prefix('v').unwrap_or(&p_low);
            let is_ver = !trimmed_v.is_empty()
                && trimmed_v
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '_');
            let is_noise = matches!(
                p_low.as_str(),
                "setup" | "installer" | "edition" | "inc." | "llc"
            );
            if is_ver || is_noise {
                break;
            }
        }
        kept.push(part);
    }
    kept.join(" ").trim().to_string()
}

fn extract_exe_stem(raw_cmd: &str) -> Option<String> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe_path = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let low = trimmed.to_ascii_lowercase();
        let idx = low.find(".exe")?;
        trimmed.get(..idx + 4)?.trim()
    };
    if is_shared_launcher_or_host(exe_path) {
        return None;
    }
    let stem = Path::new(exe_path)
        .file_stem()
        .map(|s| s.to_string_lossy().trim().to_string())?;
    if is_stopword(&stem) || is_launcher_stopword(&stem) {
        None
    } else {
        Some(stem)
    }
}

/// Extracts normalized application tokens (display name, stripped name, install folder, exe stem).
pub fn extract_program_tokens(
    name: &str,
    _publisher: &str,
    install_location: &str,
    uninstall_string: &str,
) -> Vec<String> {
    let is_launcher_self = is_target_itself_launcher(name, "").is_some();
    let mut out: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let cleaned = raw.trim();
        if is_stopword(cleaned) {
            return;
        }
        if !is_launcher_self && is_launcher_stopword(cleaned) {
            return;
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(cleaned)) {
            out.push(cleaned.to_string());
        }
    };

    let raw_name = name.trim();
    if !raw_name.is_empty() {
        push(raw_name);
        let stripped = strip_version_and_qualifiers(raw_name);
        if !stripped.is_empty() {
            push(&stripped);
            // Compact form without spaces for folders like "VisualStudioCode"
            let compact: String = stripped.chars().filter(|c| c.is_alphanumeric()).collect();
            if compact.len() >= 4 && !compact.eq_ignore_ascii_case(&stripped) {
                push(&compact);
            }
        }
    }

    let loc_trimmed = install_location.trim().trim_end_matches(['\\', '/']);
    if !loc_trimmed.is_empty() && !is_protected_launcher_path(Path::new(loc_trimmed), name, "") {
        if let Some(base) = Path::new(loc_trimmed).file_name() {
            let base_str = base.to_string_lossy();
            push(&base_str);
        }
    }

    if let Some(stem) = extract_exe_stem(uninstall_string) {
        push(&stem);
    }

    out
}

/// Normalizes a publisher name by trimming trailing legal entity suffixes
/// (`s.r.o.`, `inc.`, `llc`, `gmbh`, `ltd.`, `corp.`, `corporation`, `limited`, etc.).
pub fn normalize_publisher_name(raw: &str) -> String {
    let mut s = raw
        .trim()
        .to_lowercase()
        .replace(',', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    const SUFFIXES: &[&str] = &[
        "pty ltd",
        "co. ltd.",
        "co. ltd",
        "corporation",
        "limited",
        "s.r.o.",
        "s.r.o",
        "inc.",
        "inc",
        "llc.",
        "llc",
        "gmbh",
        "ltd.",
        "ltd",
        "corp.",
        "corp",
        "co.",
        "a.s.",
        "b.v.",
        "s.a.",
    ];
    loop {
        let mut stripped = false;
        for suf in SUFFIXES {
            if let Some(prefix) = s.strip_suffix(suf) {
                let before_ok = prefix.is_empty() || prefix.ends_with(' ');
                if before_ok {
                    s = prefix.trim().to_string();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    s
}

/// Checks whether a registry command/value string references `install_loc_norm`
/// on a proper path boundary (prevents `Acme App` from matching `Acme App Pro`).
pub fn value_references_install_dir(raw_val: &str, install_loc_norm: &str) -> bool {
    let target = install_loc_norm
        .trim()
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if target.len() <= 6 {
        return false;
    }
    let hay = expand_windows_env_vars(raw_val)
        .replace('/', "\\")
        .to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel) = hay.get(from..).and_then(|s| s.find(&target)) {
        let start = from + rel;
        let end = start + target.len();
        let left_ok = start == 0
            || hay
                .get(..start)
                .and_then(|s| s.chars().next_back())
                .map(|c| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '=' | ',' | '('))
                .unwrap_or(false);
        let right_rest = hay.get(end..).unwrap_or("");
        let right_ok = match right_rest.chars().next() {
            None => true,
            Some('\\' | '"' | '\'' | ';' | ',' | ')') => true,
            Some(c) if c.is_whitespace() => {
                // Only treat whitespace as a path terminator if the next non-space token is a CLI flag
                // (e.g. `C:\App\Acme App /SILENT`), not a sibling folder name (`Acme App Pro\app.exe`).
                let next_tok = right_rest.trim_start();
                next_tok.is_empty() || next_tok.starts_with('-') || next_tok.starts_with('/')
            }
            _ => false,
        };
        if left_ok && right_ok {
            return true;
        }
        from = end;
    }
    false
}

// Parse a single path value rather than treating arguments and arbitrary
// substrings of a command as evidence of application ownership.
fn owned_path(value: &str, install: &str) -> bool {
    let expanded = expand_windows_env_vars(value.trim().trim_matches('"'));
    let path = Path::new(&expanded);
    let root = Path::new(install);
    if !path.is_absolute()
        || !root.is_absolute()
        || install.len() < 7
        || expanded.contains([';', '"', '\0'])
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    normalize_lexical(path).to_string_lossy().to_lowercase() == install.to_lowercase()
        || crate::security::is_path_confined(root, path)
}

#[cfg(windows)]
fn owned_command(command: &str, install: &str) -> bool {
    crate::programs::parse_uninstall_command(command)
        .is_some_and(|(exe, _)| owned_path(&exe, install) && !is_shared_launcher_or_host(&exe))
}

// Windows Error Reporting uses arbitrary folder names. Only offer the report
// file whose own AppPath identifies the application, never its parent.
fn scan_error_reports(
    root: &Path,
    install: &str,
    binaries: &mut HashSet<String>,
) -> Vec<LeftoverItem> {
    use std::io::Read;
    if install.is_empty()
        || !root.is_absolute()
        || crate::windows_system::has_reparse_ancestor_or_file(root)
    {
        return Vec::new();
    }
    let Ok(dirs) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    dirs.flatten()
        .take(512)
        .filter_map(|entry| {
            if !entry.file_type().ok()?.is_dir()
                || crate::windows_system::is_path_reparse_or_offline(&entry.path())
            {
                return None;
            }
            let path = entry.path().join("Report.wer");
            let meta = std::fs::symlink_metadata(&path).ok()?;
            if !meta.is_file()
                || meta.len() > 256 * 1024
                || crate::windows_system::has_reparse_ancestor_or_file(&path)
            {
                return None;
            }
            let mut bytes = Vec::new();
            std::fs::File::open(&path)
                .ok()?
                .take(256 * 1024)
                .read_to_end(&mut bytes)
                .ok()?;
            let text = decode_xml_text_bytes(&bytes);
            let exe = text.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                key.eq_ignore_ascii_case("AppPath").then_some(value.trim())
            })?;
            if !exe.to_lowercase().ends_with(".exe") || !owned_path(exe, install) {
                return None;
            }
            if let Some(name) = deep::executable_for_install(exe, install) {
                binaries.insert(name);
            }
            Some(LeftoverItem {
                decision: Decision::from_source(policy::Source::Report(exe.into())),
                id: random_id("lo_wer"),
                category: LeftoverCategory::FileSystem,
                kind: "file".into(),
                path: path.to_str()?.into(),
                size_bytes: meta.len(),
                confidence: LeftoverConfidence::Probable,
                score: 80,
                selected_by_default: false,
                reason: "Windows hata raporu".into(),
                match_detail: format!("AppPath = {exe}"),
                risk_flags: Vec::new(),
                registry: None,
            })
        })
        .collect()
}

/// Collects publishers that must never be matched as standalone top-level folders/keys.
pub fn build_protected_publishers(
    other_programs: &[InstalledProgram],
    target_name: &str,
) -> Vec<String> {
    let mut set: HashSet<String> = BUILTIN_PROTECTED_PUBLISHERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let target_low = target_name.trim().to_lowercase();
    for prog in other_programs {
        if prog.name.trim().eq_ignore_ascii_case(&target_low) {
            continue;
        }
        let pub_low = prog.publisher.trim().to_lowercase();
        if !pub_low.is_empty() && pub_low != "—" && pub_low != "unknown publisher" {
            let norm = normalize_publisher_name(&pub_low);
            set.insert(pub_low);
            if !norm.is_empty() && norm.len() >= 3 {
                set.insert(norm);
            }
        }
    }
    let mut vec: Vec<String> = set.into_iter().collect();
    vec.sort();
    vec
}

/// Returns `true` for short (`< 5` chars) or common multi-version runtime/tool tokens
/// whose filesystem matches should never be auto-selected or scored as `Certain`.
pub fn is_short_or_common_runtime_token(tok: &str) -> bool {
    let low = tok.trim().to_ascii_lowercase();
    if low.len() < 5 {
        return true;
    }
    matches!(
        low.as_str(),
        "python"
            | "java"
            | "node"
            | "nodejs"
            | "git"
            | "arc"
            | "box"
            | "obs"
            | "go"
            | "rust"
            | "ruby"
            | "php"
            | "perl"
            | "code"
    )
}

fn is_shared_runtime_root_path(path: &Path) -> Option<&'static str> {
    let low = normalize_lexical(path)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if low.ends_with(r"\appdata\roaming\python")
        || low.ends_with(r"\appdata\local\programs\python")
        || low.ends_with(r"\programdata\python")
    {
        return Some("python");
    }
    if low.ends_with(r"\programdata\oracle\java")
        || low.ends_with(r"\appdata\roaming\java")
        || low.ends_with(r"\program files\java")
        || low.ends_with(r"\program files (x86)\java")
    {
        return Some("java");
    }
    if low.ends_with(r"\appdata\roaming\npm")
        || low.ends_with(r"\appdata\roaming\nvm")
        || low.ends_with(r"\appdata\local\programs\nodejs")
        || low.ends_with(r"\program files\nodejs")
    {
        return Some("node");
    }
    if low.ends_with(r"\.cargo") || low.ends_with(r"\.rustup") {
        return Some("rust");
    }
    None
}

fn other_program_matches_runtime_family(
    other_programs: &[InstalledProgram],
    family: &str,
    req_name: &str,
    req_id: &str,
) -> bool {
    let rn = req_name.trim().to_lowercase();
    let ri = req_id.trim().to_lowercase();
    other_programs.iter().any(|p| {
        let same_id = !ri.is_empty() && p.id.trim().to_lowercase() == ri;
        let same_name = !rn.is_empty() && p.name.trim().to_lowercase() == rn;
        if same_id || same_name {
            return false;
        }
        let pn = p.name.to_lowercase();
        match family {
            "python" => pn.contains("python"),
            "java" => {
                pn.contains("java")
                    || pn.contains("jdk")
                    || pn.contains("jre")
                    || pn.contains("openjdk")
            }
            "node" => pn.contains("node.js") || pn.contains("nodejs"),
            "rust" => pn.contains("rust") || pn.contains("rustup"),
            _ => false,
        }
    })
}

/// Checks direct token match tag applying `review_only` and short/common runtime downgrades.
pub fn classify_fs_match_tag(tok: &str, exact: bool, review_only: bool) -> &'static str {
    if review_only || is_short_or_common_runtime_token(tok) {
        "review"
    } else if exact && tok.trim().len() >= 4 && !is_stopword(tok) {
        "exact_appdata"
    } else {
        "token_match"
    }
}

/// Checks registry SOFTWARE match tag: requires `tok.len() >= 4` and non-runtime token for `exact_appdata`.
pub fn classify_registry_software_tag(tok: &str, exact: bool) -> &'static str {
    if exact && tok.trim().len() >= 4 && !is_short_or_common_runtime_token(tok) {
        "exact_appdata"
    } else if is_short_or_common_runtime_token(tok) {
        "review"
    } else {
        "token_match"
    }
}

/// Scores a candidate leftover and assigns its confidence tier.
pub fn score_candidate(
    kind_tag: &str,
    _level: LeftoverScanLevel,
) -> (u8, LeftoverConfidence, bool) {
    let score = match kind_tag {
        "install_location" | "trace" | "broken_shortcut" | "clsid_install_path" => 96,
        "exact_appdata" | "uninstall_key" => 90,
        "token_match"
        | "scheduled_task"
        | "temp_cache"
        | "app_paths"
        | "run_key"
        | "classes_app"
        | "service_install_path"
        | "compat_store" => 72,
        "mui_cache" => 52,
        _ => 50,
    };
    let confidence = if score >= 85 {
        LeftoverConfidence::Certain
    } else if score >= 60 {
        LeftoverConfidence::Probable
    } else {
        LeftoverConfidence::Review
    };
    let selected_by_default = matches!(confidence, LeftoverConfidence::Certain);
    (score, confidence, selected_by_default)
}

/// Applies the safety invariant: items with any risk flag or `Review` confidence
/// are never selected by default.
pub fn enforce_default_selection_rules(items: &mut [LeftoverItem]) {
    for item in items.iter_mut() {
        if !item.risk_flags.is_empty() || matches!(item.confidence, LeftoverConfidence::Review) {
            item.selected_by_default = false;
        }
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_c_string_ansi(data: &[u8], off: usize) -> Option<String> {
    let slice = data.get(off..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_c_string_utf16le(data: &[u8], off: usize) -> Option<String> {
    let slice = data.get(off..)?;
    let mut u16s = Vec::new();
    for pair in slice.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([pair[0], pair[1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    let s = String::from_utf16_lossy(&u16s).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn join_lnk_base_and_suffix(base: Option<String>, suffix: Option<String>) -> Option<String> {
    match (base, suffix) {
        (Some(b), Some(s)) if !s.is_empty() => {
            if b.ends_with('\\') || s.starts_with('\\') {
                Some(format!("{b}{s}"))
            } else {
                Some(format!(r"{b}\{s}"))
            }
        }
        (Some(b), _) => Some(b),
        _ => None,
    }
}

/// Parses a Windows Shell Link (`.lnk`) binary payload per MS-SHLLINK without COM/PowerShell
/// and extracts the resolved target path (`LocalBasePath` + `CommonPathSuffix` or `EXP_SZ_LINK`).
pub fn parse_lnk_target_bytes(data: &[u8]) -> Option<String> {
    const HEADER_SIZE: usize = 76;
    const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
    const HAS_LINK_INFO: u32 = 0x0000_0002;
    const HAS_NAME: u32 = 0x0000_0004;
    const HAS_RELATIVE_PATH: u32 = 0x0000_0008;
    const HAS_WORKING_DIR: u32 = 0x0000_0010;
    const HAS_ARGUMENTS: u32 = 0x0000_0020;
    const HAS_ICON_LOCATION: u32 = 0x0000_0040;
    const IS_UNICODE: u32 = 0x0000_0080;
    const EXP_SZ_LINK_SIG: u32 = 0xA000_0001;

    if data.len() < HEADER_SIZE {
        return None;
    }
    if read_u32_le(data, 0)? != 0x0000_004C {
        return None;
    }
    let flags = read_u32_le(data, 0x14)?;
    let mut pos = HEADER_SIZE;

    if (flags & HAS_LINK_TARGET_ID_LIST) != 0 {
        let id_list_len = read_u16_le(data, pos)? as usize;
        pos = pos.checked_add(2)?.checked_add(id_list_len)?;
    }

    if (flags & HAS_LINK_INFO) != 0 {
        if let (Some(info_size), Some(info_hdr_size), Some(info_flags)) = (
            read_u32_le(data, pos),
            read_u32_le(data, pos + 4),
            read_u32_le(data, pos + 8),
        ) {
            let info_end = pos.saturating_add(info_size as usize).min(data.len());
            let info = &data[pos..info_end];
            if (info_flags & 0x0001) != 0 {
                // VolumeIDAndLocalBasePath
                let unicode_path = if info_hdr_size >= 0x24 {
                    let base_off = read_u32_le(info, 0x1C).unwrap_or(0) as usize;
                    let suf_off = read_u32_le(info, 0x20).unwrap_or(0) as usize;
                    let base = if base_off > 0 {
                        read_c_string_utf16le(info, base_off)
                    } else {
                        None
                    };
                    let suf = if suf_off > 0 {
                        read_c_string_utf16le(info, suf_off)
                    } else {
                        None
                    };
                    join_lnk_base_and_suffix(base, suf)
                } else {
                    None
                };
                if let Some(p) = unicode_path {
                    return Some(p);
                }
                let base_off = read_u32_le(info, 0x10).unwrap_or(0) as usize;
                let suf_off = read_u32_le(info, 0x18).unwrap_or(0) as usize;
                let base = if base_off > 0 {
                    read_c_string_ansi(info, base_off)
                } else {
                    None
                };
                let suf = if suf_off > 0 {
                    read_c_string_ansi(info, suf_off)
                } else {
                    None
                };
                if let Some(p) = join_lnk_base_and_suffix(base, suf) {
                    return Some(p);
                }
            }
            pos = info_end;
        } else {
            return None;
        }
    }

    // Skip StringData entries to inspect ExtraData blocks for EXP_SZ_LINK fallback.
    let char_size = if (flags & IS_UNICODE) != 0 { 2 } else { 1 };
    for flag in [
        HAS_NAME,
        HAS_RELATIVE_PATH,
        HAS_WORKING_DIR,
        HAS_ARGUMENTS,
        HAS_ICON_LOCATION,
    ] {
        if (flags & flag) != 0 {
            let count = read_u16_le(data, pos)?;
            pos = match pos
                .checked_add(2)
                .and_then(|p| p.checked_add(count as usize * char_size))
            {
                Some(next) if next <= data.len() => next,
                _ => return None,
            };
        }
    }

    while pos + 8 <= data.len() {
        let block_size = read_u32_le(data, pos).unwrap_or(0) as usize;
        if block_size < 4 {
            break;
        }
        let block_end = pos.saturating_add(block_size).min(data.len());
        let sig = read_u32_le(data, pos + 4).unwrap_or(0);
        if sig == EXP_SZ_LINK_SIG && block_size >= 788 {
            if let Some(uni) = read_c_string_utf16le(data, pos + 268) {
                return Some(expand_windows_env_vars(&uni));
            }
            if let Some(ansi) = read_c_string_ansi(data, pos + 8) {
                return Some(expand_windows_env_vars(&ansi));
            }
        }
        pos = block_end;
    }

    None
}

pub fn parse_lnk_target_path(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    parse_lnk_target_bytes(&bytes)
}

/// Returns `true` only if the `.lnk` binary payload is a plain local single-target shortcut:
/// - No `HAS_ARGUMENTS` flag (0x20)
/// - No network relative link (`CommonNetworkRelativeLink`, LinkInfoFlags 0x02)
/// - No MSI advertised Darwin block (`EXP_DARWIN_ID_SIG`, 0xA000_0006)
/// - Valid local non-UNC target path
pub fn is_plain_local_lnk_bytes(data: &[u8]) -> bool {
    const HEADER_SIZE: usize = 76;
    const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
    const HAS_LINK_INFO: u32 = 0x0000_0002;
    const HAS_NAME: u32 = 0x0000_0004;
    const HAS_RELATIVE_PATH: u32 = 0x0000_0008;
    const HAS_WORKING_DIR: u32 = 0x0000_0010;
    const HAS_ARGUMENTS: u32 = 0x0000_0020;
    const HAS_ICON_LOCATION: u32 = 0x0000_0040;
    const IS_UNICODE: u32 = 0x0000_0080;
    const EXP_DARWIN_ID_SIG: u32 = 0xA000_0006;

    if data.len() < HEADER_SIZE {
        return false;
    }
    if read_u32_le(data, 0) != Some(0x0000_004C) {
        return false;
    }
    let Some(flags) = read_u32_le(data, 0x14) else {
        return false;
    };
    if (flags & HAS_ARGUMENTS) != 0 {
        return false;
    }
    let mut pos = HEADER_SIZE;
    if (flags & HAS_LINK_TARGET_ID_LIST) != 0 {
        let Some(id_list_len) = read_u16_le(data, pos) else {
            return false;
        };
        let Some(next) = pos
            .checked_add(2)
            .and_then(|p| p.checked_add(id_list_len as usize))
        else {
            return false;
        };
        pos = next;
    }
    if (flags & HAS_LINK_INFO) != 0 {
        let (Some(info_size), Some(info_flags)) =
            (read_u32_le(data, pos), read_u32_le(data, pos + 8))
        else {
            return false;
        };
        // Reject network-backed shortcuts (CommonNetworkRelativeLink)
        if (info_flags & 0x0002) != 0 || (info_flags & 0x0001) == 0 {
            return false;
        }
        pos = pos.saturating_add(info_size as usize).min(data.len());
    }
    let char_size = if (flags & IS_UNICODE) != 0 { 2 } else { 1 };
    for flag in [
        HAS_NAME,
        HAS_RELATIVE_PATH,
        HAS_WORKING_DIR,
        HAS_ICON_LOCATION,
    ] {
        if (flags & flag) != 0 {
            let Some(count) = read_u16_le(data, pos) else {
                return false;
            };
            let Some(next) = pos
                .checked_add(2)
                .and_then(|p| p.checked_add(count as usize * char_size))
            else {
                return false;
            };
            if next > data.len() {
                return false;
            }
            pos = next;
        }
    }
    while pos + 8 <= data.len() {
        let block_size = read_u32_le(data, pos).unwrap_or(0) as usize;
        if block_size < 4 {
            break;
        }
        let sig = read_u32_le(data, pos + 4).unwrap_or(0);
        if sig == EXP_DARWIN_ID_SIG {
            return false;
        }
        pos = pos.saturating_add(block_size).min(data.len());
    }
    let Some(target) = parse_lnk_target_bytes(data) else {
        return false;
    };
    crate::security::validate_safe_target_path(&target).is_ok()
}

pub fn decode_xml_text_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 {
        let u16s: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        String::from_utf8_lossy(slice).into_owned()
    }
}

fn unescape_xml_basic(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Extracts `<Command>...</Command>` values from Windows Scheduled Task XML bytes (UTF-16LE or UTF-8).
pub fn extract_task_xml_commands(bytes: &[u8]) -> Vec<String> {
    let text = decode_xml_text_bytes(bytes);
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search_from = 0usize;
    const OPEN: &str = "<command>";
    const CLOSE: &str = "</command>";

    while let Some(rel_start) = lower.get(search_from..).and_then(|s| s.find(OPEN)) {
        let start = search_from + rel_start + OPEN.len();
        let Some(rel_end) = lower.get(start..).and_then(|s| s.find(CLOSE)) else {
            break;
        };
        let end = start + rel_end;
        let Some(slice) = text.get(start..end) else {
            break;
        };
        let raw_cmd = unescape_xml_basic(slice.trim());
        let cleaned = raw_cmd.trim().trim_matches('"').to_string();
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
        search_from = end + CLOSE.len();
    }
    out
}

fn collect_files_with_ext_bounded(
    root: &Path,
    ext_lower: Option<&str>,
    max_depth: usize,
    max_files: usize,
    job: &Job,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if crate::windows_system::has_reparse_ancestor_or_file(&dir) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir).inspect_err(|e| job.io(e)) else {
            continue;
        };
        for entry in entries.flatten() {
            if !job.step() {
                break;
            }
            if out.len() >= max_files {
                job.issue("Kısayol tarama sınırı");
                return out;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || crate::windows_system::is_path_reparse_or_offline(&entry.path()) {
                continue;
            }
            let p = entry.path();
            if crate::windows_system::is_path_reparse_or_offline(&p) {
                continue;
            }
            if ft.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() {
                match ext_lower {
                    Some(ext) => {
                        if p.extension()
                            .and_then(|e| e.to_str())
                            .map(|e| e.eq_ignore_ascii_case(ext))
                            .unwrap_or(false)
                        {
                            out.push(p);
                        }
                    }
                    None => out.push(p),
                }
            }
        }
    }
    out
}

fn scan_broken_shortcuts_parallel(
    shortcut_roots: &[PathBuf],
    install_loc_norm: &str,
    steam_app_id: Option<&str>,
    target_name: &str,
    target_id: &str,
    level: LeftoverScanLevel,
    job: &Job,
) -> Vec<LeftoverItem> {
    let has_loc = install_loc_norm.len() > 4;
    let has_steam = steam_app_id.map(|s| !s.is_empty()).unwrap_or(false);
    if !has_loc && !has_steam {
        return Vec::new();
    }
    let lnk_files: Vec<PathBuf> = shortcut_roots
        .par_iter()
        .filter(|r| r.is_dir())
        .flat_map(|r| collect_files_with_ext_bounded(r, Some("lnk"), 3, 1_000, job))
        .collect();

    let mut out: Vec<LeftoverItem> = lnk_files
        .par_iter()
        .filter_map(|lnk| {
            if job.cancelled() {
                return None;
            }
            let target = parse_lnk_target_path(lnk)?;
            if is_shared_launcher_or_host(&target)
                && is_target_itself_launcher(target_name, target_id).is_none()
            {
                return None;
            }
            if !has_loc || !owned_path(&target, install_loc_norm) {
                return None;
            }
            if !matches!(Path::new(&target).try_exists(), Ok(false)) {
                return None;
            }
            let (score, confidence, sel) = score_candidate("broken_shortcut", level);
            Some(LeftoverItem {
                decision: Default::default(),
                id: random_id("lo_lnk"),
                category: LeftoverCategory::Shortcut,
                kind: "lnk_file".into(),
                path: lnk.to_string_lossy().into_owned(),
                size_bytes: std::fs::metadata(lnk).map(|m| m.len()).unwrap_or(0),
                confidence,
                score,
                selected_by_default: sel,
                reason: "Kırık kısayol (.lnk)".into(),
                match_detail: format!("Hedef: {target}"),
                risk_flags: Vec::new(),
                registry: None,
            })
        })
        .collect();

    if let Some(app_id) = steam_app_id {
        let needle = format!("steam://rungameid/{app_id}").to_lowercase();
        let url_files: Vec<PathBuf> = shortcut_roots
            .par_iter()
            .filter(|r| r.is_dir())
            .flat_map(|r| collect_files_with_ext_bounded(r, Some("url"), 3, 500, job))
            .collect();
        let url_hits: Vec<LeftoverItem> = url_files
            .par_iter()
            .filter_map(|uf| {
                let meta = std::fs::symlink_metadata(uf).ok()?;
                if meta.file_type().is_symlink() || meta.len() > 16 * 1024 {
                    return None;
                }
                let txt = std::fs::read_to_string(uf).ok()?;
                if !txt
                    .lines()
                    .any(|line| line.trim().eq_ignore_ascii_case(&format!("URL={needle}")))
                {
                    return None;
                }
                let (score, confidence, sel) = score_candidate("broken_shortcut", level);
                Some(LeftoverItem {
                    decision: Default::default(),
                    id: random_id("lo_url"),
                    category: LeftoverCategory::Shortcut,
                    kind: "url_shortcut".into(),
                    path: uf.to_string_lossy().into_owned(),
                    size_bytes: meta.len(),
                    confidence,
                    score,
                    selected_by_default: sel,
                    reason: "Kırık Steam kısayolu (.url)".into(),
                    match_detail: format!("Hedef: steam://rungameid/{app_id}"),
                    risk_flags: Vec::new(),
                    registry: None,
                })
            })
            .collect();
        out.extend(url_hits);
    }

    out
}

fn dir_size_bounded(path: &Path, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut seen = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > max_entries {
                return total;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || crate::windows_system::is_path_reparse_or_offline(&entry.path())
            {
                continue;
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    total
}

/// Collects normalized install directories of all *other* installed programs
/// so leftover scans veto paths that belong to or contain another installed app.
pub fn build_protected_install_paths(
    other_programs: &[InstalledProgram],
    target_name: &str,
    target_id: &str,
) -> Vec<String> {
    let target_name_low = target_name.trim().to_lowercase();
    let target_id_low = target_id.trim().to_lowercase();
    let mut set: HashSet<String> = HashSet::new();

    for prog in other_programs {
        if !target_id_low.is_empty() && prog.id.trim().eq_ignore_ascii_case(&target_id_low) {
            continue;
        }
        if target_id_low.is_empty()
            && !target_name_low.is_empty()
            && prog.name.trim().eq_ignore_ascii_case(&target_name_low)
        {
            continue;
        }
        let raw_loc = prog.install_location.trim();
        if raw_loc.is_empty() {
            continue;
        }
        let norm = normalize_lexical(Path::new(raw_loc))
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if norm.len() > 3 {
            set.insert(norm);
        }
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort();
    out
}

/// Returns `true` if `candidate` equals, is inside, or is an ancestor directory of
/// another installed program's install location.
pub fn is_path_conflicting_with_installed(candidate: &Path, protected_paths: &[String]) -> bool {
    if protected_paths.is_empty() {
        return false;
    }
    let cand_norm = normalize_lexical(candidate)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if cand_norm.len() <= 3 {
        return true;
    }
    for prot in protected_paths {
        if cand_norm == *prot
            || cand_norm.starts_with(&format!(r"{prot}\"))
            || prot.starts_with(&format!(r"{cand_norm}\"))
        {
            return true;
        }
    }
    false
}

/// Checks whether `entry_name` matches any application token safely.
/// Returns `Some((matched_token, is_exact))` when matched.
/// Deliberately avoids reverse substring checks (`token.contains(entry_name)`)
/// to prevent generic short folder names from causing false positives.
pub fn match_token_detail(entry_name: &str, tokens: &[String]) -> Option<(String, bool)> {
    let low = entry_name.trim().to_lowercase();
    if is_stopword(&low) {
        return None;
    }
    for tok in tokens {
        let t = tok.trim().to_lowercase();
        if t.len() < 3 || is_stopword(&t) {
            continue;
        }
        if low == t {
            return Some((tok.clone(), true));
        }
        if t.len() >= 4 {
            if let Some(idx) = low.find(&t) {
                let before_ok = idx == 0
                    || !low[..idx]
                        .chars()
                        .next_back()
                        .map(|c| c.is_alphanumeric())
                        .unwrap_or(false);
                let after_idx = idx + t.len();
                let after_ok = after_idx == low.len()
                    || !low[after_idx..]
                        .chars()
                        .next()
                        .map(|c| c.is_alphanumeric())
                        .unwrap_or(false);
                if before_ok && after_ok {
                    return Some((tok.clone(), false));
                }
            }
        }
    }
    None
}

fn matches_any_token(entry_name: &str, tokens: &[String]) -> (bool, bool) {
    match match_token_detail(entry_name, tokens) {
        Some((_, exact)) => (true, exact),
        None => (false, false),
    }
}

fn is_safe_registry_path(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty()
        || t.contains('\0')
        || t.contains('\r')
        || t.contains('\n')
        || t.contains('*')
        || t.contains('?')
        || t.contains("..")
    {
        return false;
    }
    let up = t.to_uppercase();
    up.starts_with("HKCU:")
        || up.starts_with("HKLM:")
        || up.starts_with("HKCU\\")
        || up.starts_with("HKLM\\")
}

// Separator-insensitive matches are only evidence for manual review.
fn compact_app_name(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect()
}

fn skip_leftover_tree(name: &str) -> bool {
    matches!(
        name,
        "user data"
            | "profiles"
            | "opera stable"
            | "opera gx stable"
            | "extensions"
            | "browser-extension-data"
            | "local extension settings"
            | "sync extension settings"
            | "managed extension settings"
            | "indexeddb"
            | "local storage"
            | "service worker"
            | "node_modules"
            | ".git"
            | "windowsapps"
            | "virtualstore"
            | "packages"
    )
}

/// Scans filesystem directories under standard Windows roots using parallel token matching
/// and publisher cross-checking. Exposed for deterministic temp-dir testing.
pub fn scan_fs_roots_for_tokens(
    roots: &[(PathBuf, &'static str, bool)],
    tokens: &[String],
    publisher: &str,
    protected_publishers: &HashSet<String>,
    level: LeftoverScanLevel,
) -> Vec<LeftoverItem> {
    scan_roots(
        roots,
        tokens,
        publisher,
        protected_publishers,
        level,
        &Job::default(),
    )
}

fn scan_roots(
    roots: &[(PathBuf, &'static str, bool)],
    tokens: &[String],
    publisher: &str,
    protected_publishers: &HashSet<String>,
    level: LeftoverScanLevel,
    job: &Job,
) -> Vec<LeftoverItem> {
    let publisher_key = normalize_publisher_name(publisher);
    let aliases: Vec<_> = tokens
        .iter()
        .map(|t| (compact_app_name(t), t))
        .filter(|(key, _)| !is_short_or_common_runtime_token(key) && !is_stopword(key))
        .collect();

    let per_root: Vec<Vec<LeftoverItem>> = roots
        .par_iter()
        .map(|(root, label, review_only)| {
            let mut local_items = Vec::new();
            let make_fs = |path: &Path,
                           kind_tag: &str,
                           category: LeftoverCategory,
                           reason: &str,
                           match_detail: String|
             -> Option<LeftoverItem> {
                let p_str = path.to_string_lossy().into_owned();
                if p_str.is_empty()
                    || crate::windows_system::has_reparse_ancestor_or_file(path)
                    || crate::security::is_protected_browser_data_path(&p_str)
                {
                    return None;
                }
                let meta = std::fs::symlink_metadata(path).ok()?;
                if meta.file_type().is_symlink() {
                    return None;
                }
                let is_dir = meta.is_dir();
                if is_dir
                    && (!is_safe_force_uninstall_dir(path)
                        || path.join("User Data").is_dir()
                        || path.join("Profiles").is_dir())
                {
                    return None;
                }
                let size_bytes = if is_dir {
                    dir_size_bounded(path, 2_000)
                } else {
                    meta.len()
                };
                let (score, confidence, selected_by_default) = score_candidate(kind_tag, level);
                let full_reason = if match_detail.is_empty() {
                    reason.to_string()
                } else {
                    format!("{reason} • {match_detail}")
                };
                Some(LeftoverItem {
                    decision: Default::default(),
                    id: random_id("lo_fs"),
                    category,
                    kind: if is_dir {
                        "directory".into()
                    } else {
                        "file".into()
                    },
                    path: p_str,
                    size_bytes,
                    confidence,
                    score,
                    selected_by_default,
                    reason: full_reason,
                    match_detail,
                    risk_flags: Vec::new(),
                    registry: None,
                })
            };

            if !root.is_absolute() || crate::windows_system::has_reparse_ancestor_or_file(root) {
                return local_items;
            }
            // Do not recursively search personal folders or other packages.
            let expand = !*review_only && !matches!(*label, "AppData\\Local\\Packages" | "Temp");
            let max_depth = match level {
                LeftoverScanLevel::Safe => 0,
                LeftoverScanLevel::Moderate => 1,
                LeftoverScanLevel::Advanced => 2,
            };
            let mut budget = if max_depth == 2 { 20_000 } else { 6_000 };
            let mut queue = std::collections::VecDeque::from([(root.clone(), 0, false, false)]);
            while let Some((dir, depth, known_vendor, target_vendor)) = queue.pop_front() {
                if depth > 0 && budget == 0 {
                    job.issue("Dizin tarama sınırı");
                    break;
                }
                let Ok(entries) = std::fs::read_dir(&dir).inspect_err(|e| job.io(e)) else {
                    continue;
                };
                for entry in entries.flatten() {
                    if !job.step() {
                        break;
                    }
                    if depth > 0 {
                        if budget == 0 {
                            break;
                        }
                        budget -= 1;
                    }
                    let Ok(name) = entry.file_name().into_string() else {
                        continue;
                    };
                    let low = name.to_lowercase();
                    if skip_leftover_tree(&low) {
                        continue;
                    }
                    let path = entry.path();
                    let vendor = normalize_publisher_name(&low);
                    let protected = protected_publishers.contains(&low)
                        || protected_publishers.contains(&vendor);
                    let vendor_match =
                        depth == 0 && !publisher_key.is_empty() && vendor == publisher_key;
                    let publisher_dir = depth == 0 && (protected || vendor_match);
                    let expanded = depth > 0 && !known_vendor;
                    if matches!(level, LeftoverScanLevel::Advanced)
                        && !publisher_dir
                        && !protected
                        && !aliases.is_empty()
                        && !matches!(
                            *label,
                            "Çökme dökümleri" | "Başlat Menüsü" | "Ortak Başlat Menüsü"
                        )
                    {
                        let hint = entry
                            .file_type()
                            .ok()
                            .and_then(|ft| deep::storage_hint(&low, ft.is_dir(), &aliases));
                        if let Some(detail) = hint {
                            if let Some(mut item) = make_fs(
                                &path,
                                "review",
                                LeftoverCategory::FileSystem,
                                label,
                                detail,
                            ) {
                                item.risk_flags.push(
                                    "Ad ve dosya türü eşleşti, uygulama sahipliğini kontrol edin"
                                        .into(),
                                );
                                local_items.push(item);
                                continue;
                            }
                        }
                    }
                    let direct = match_token_detail(&name, tokens);
                    let matched = direct.map(|(tok, exact)| (tok, exact, false)).or_else(|| {
                        if max_depth == 0 || *review_only || aliases.is_empty() {
                            return None;
                        }
                        let stem = path.file_stem()?.to_str()?;
                        let key = if entry.file_type().ok()?.is_file() {
                            compact_app_name(stem)
                        } else {
                            String::new()
                        };
                        let full = compact_app_name(&name);
                        aliases
                            .iter()
                            .find(|(alias, _)| alias == &key || alias == &full)
                            .map(|(_, tok)| ((*tok).clone(), false, true))
                    });
                    if let Some((tok, exact, alias)) = matched {
                        let cache_file =
                            path.extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|ext| {
                                    matches!(
                                        ext.to_ascii_lowercase().as_str(),
                                        "tmp" | "log" | "cache" | "dmp" | "mdmp" | "hdmp" | "old"
                                    )
                                });
                        let plausible = (exact || alias)
                            && entry.file_type().is_ok_and(|t| t.is_dir())
                            || cache_file;
                        if plausible
                            && !publisher_dir
                            && !protected
                            && (!expanded || !is_short_or_common_runtime_token(&tok))
                        {
                            // A matching basename never proves ownership, even when exact.
                            let tag = "review";
                            let cat = if low.ends_with(".lnk") {
                                LeftoverCategory::Shortcut
                            } else {
                                LeftoverCategory::FileSystem
                            };
                            let detail = if alias {
                                format!("yazım benzerliği: '{tok}'")
                            } else if exact {
                                format!("tam eşleşme: '{tok}'")
                            } else {
                                format!("kelime eşleşmesi: '{tok}'")
                            };
                            if let Some(mut it) = make_fs(&path, tag, cat, label, detail) {
                                if target_vendor {
                                    it.match_detail.push_str(" • Yayıncı klasörü de eşleşiyor");
                                }
                                it.risk_flags
                                    .push("Yalnızca ad benzerliği, sahiplik doğrulanamadı".into());
                                local_items.push(it);
                                continue;
                            }
                        }
                    }
                    let limit = if target_vendor && max_depth == 2 {
                        5
                    } else {
                        max_depth
                    };
                    if !(publisher_dir || (expand && depth < limit))
                        || queue.len() >= 1500
                        || !entry
                            .file_type()
                            .is_ok_and(|t| t.is_dir() && !t.is_symlink())
                        || crate::windows_system::is_path_reparse_or_offline(&path)
                    {
                        continue;
                    }
                    if publisher_dir {
                        queue.push_front((path, depth + 1, true, vendor_match));
                    } else if target_vendor {
                        queue.push_front((path, depth + 1, false, true));
                    } else {
                        queue.push_back((path, depth + 1, false, target_vendor));
                    }
                }
            }
            local_items
        })
        .collect();

    let mut items = Vec::new();
    let mut seen = HashSet::new();
    for batch in per_root {
        if !job.step() {
            break;
        }
        for it in batch {
            if !job.step() {
                break;
            }
            let norm = it.path.replace('/', "\\").to_lowercase();
            if seen.insert(norm) {
                items.push(it);
            }
        }
    }
    items
}

#[cfg(windows)]
fn is_safe_clsid_server_path(raw: &str, install_loc_norm: &str) -> Option<String> {
    if install_loc_norm.len() <= 6 {
        return None;
    }
    let expanded = expand_windows_env_vars(raw.trim());
    let cleaned = expanded.trim().trim_matches('"');
    let exe_or_dll = if let Some(rest) = expanded.trim().strip_prefix('"') {
        rest.split('"').next().unwrap_or(cleaned).trim()
    } else {
        let low = cleaned.to_ascii_lowercase();
        let cut = [".dll", ".exe", ".ocx", ".ax"]
            .iter()
            .filter_map(|ext| low.find(ext).map(|i| i + ext.len()))
            .next();
        match cut {
            Some(end) => cleaned.get(..end).unwrap_or(cleaned).trim(),
            None => cleaned,
        }
    };
    let norm = normalize_lexical(Path::new(exe_or_dll))
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if norm.contains(r"\windows\system32\")
        || norm.contains(r"\windows\syswow64\")
        || norm.starts_with(r"c:\windows\")
    {
        return None;
    }
    if norm.starts_with(&format!(r"{install_loc_norm}\")) {
        Some(exe_or_dll.to_string())
    } else {
        None
    }
}

#[cfg(windows)]
fn scan_windows_tasks_native(
    install_loc_norm: &str,
    level: LeftoverScanLevel,
    job: &Job,
) -> Vec<LeftoverItem> {
    if install_loc_norm.len() <= 6 {
        return Vec::new();
    }
    let tasks_root = policy::tasks_root();
    if !tasks_root.is_dir() {
        return Vec::new();
    }
    let mut task_files = Vec::new();
    let mut stack = vec![tasks_root.clone()];
    while let Some(dir) = stack.pop() {
        if job.cancelled() {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir).inspect_err(|e| job.io(e)) else {
            continue;
        };
        for entry in entries.flatten() {
            if !job.step() {
                break;
            }
            if task_files.len() >= 1_000 {
                job.issue("Görev tarama sınırı");
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || crate::windows_system::is_path_reparse_or_offline(&entry.path()) {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                let rel_low = p
                    .strip_prefix(&tasks_root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_lowercase();
                if rel_low == "microsoft" || rel_low.starts_with(r"microsoft\") {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file() {
                task_files.push(p);
            }
        }
    }

    task_files
        .par_iter()
        .filter_map(|tf| {
            if job.cancelled() {
                return None;
            }
            let meta = std::fs::metadata(tf).inspect_err(|e| job.io(e)).ok()?;
            if meta.len() > 256 * 1024 {
                return None;
            }
            let bytes = std::fs::read(tf).inspect_err(|e| job.io(e)).ok()?;
            let cmds = extract_task_xml_commands(&bytes);
            for raw_cmd in cmds {
                if !job.step() {
                    break;
                }
                let expanded = expand_windows_env_vars(&raw_cmd);
                let norm = normalize_lexical(Path::new(&expanded))
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_lowercase();
                if norm.contains(r"\windows\system32\")
                    || norm.contains(r"\windows\syswow64\")
                    || norm.starts_with(r"c:\windows\")
                {
                    continue;
                }
                if norm.starts_with(&format!(r"{install_loc_norm}\")) {
                    let rel = tf
                        .strip_prefix(&tasks_root)
                        .ok()?
                        .to_string_lossy()
                        .replace('/', "\\");
                    let task_path = format!(r"\{rel}");
                    let (score, confidence, sel) = score_candidate("scheduled_task", level);
                    return Some(LeftoverItem {
                        decision: Decision::from_source(policy::Source::Task(expanded.clone())),
                        id: random_id("lo_tsk"),
                        category: LeftoverCategory::ScheduledTask,
                        kind: "task".into(),
                        path: task_path,
                        size_bytes: 0,
                        confidence,
                        score,
                        selected_by_default: sel,
                        reason: "Zamanlanmış görev".into(),
                        match_detail: format!("Komut: {expanded}"),
                        risk_flags: Vec::new(),
                        registry: None,
                    });
                }
            }
            None
        })
        .collect()
}

#[cfg(windows)]
fn scan_windows_extras_native(
    req: &LeftoverScanRequest,
    protected_publishers: &HashSet<String>,
    job: &Job,
) -> Vec<LeftoverItem> {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;

    let mut out = Vec::new();
    let install_loc_raw = req.install_location.trim().trim_end_matches(['\\', '/']);
    let install_loc_norm = if install_loc_raw.is_empty() {
        String::new()
    } else {
        normalize_lexical(Path::new(install_loc_raw))
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let prog_id = req.program_id.trim();
    let app_kind = req.kind.trim().to_lowercase();
    let level = req.level;

    let push_item = |out: &mut Vec<LeftoverItem>,
                     category: LeftoverCategory,
                     kind: &str,
                     path: String,
                     tag: &str,
                     reason: &str,
                     match_detail: String| {
        let (score, confidence, sel) = score_candidate(tag, level);
        out.push(LeftoverItem {
            decision: Default::default(),
            id: random_id("lo_win"),
            category,
            kind: kind.to_string(),
            path,
            size_bytes: 0,
            confidence,
            score,
            selected_by_default: sel,
            reason: reason.to_string(),
            match_detail,
            risk_flags: Vec::new(),
            registry: None,
        });
    };

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    // 1. Uninstall keys & UWP AppModel keys (32-bit + 64-bit, Safe+)
    if !prog_id.is_empty() && app_kind != "uwp" && app_kind != "extension" {
        let uninst_views: &[(&RegKey, &str, u32, &str)] = &[
            (
                &hkcu,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            (
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | KEY_WOW64_32KEY,
                r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
        ];
        for &(root, sub, flags, display_prefix) in uninst_views {
            if !job.step() {
                break;
            }
            let full_sub = format!(r"{sub}\{prog_id}");
            let Ok(key) = root.open_subkey_with_flags(&full_sub, flags) else {
                continue;
            };
            let location = key
                .get_value::<String, _>("InstallLocation")
                .unwrap_or_default();
            let cmd = key
                .get_value::<String, _>("UninstallString")
                .unwrap_or_default();
            if owned_path(&location, &install_loc_norm)
                || (!cmd.is_empty() && cmd.trim().eq_ignore_ascii_case(req.uninstall_string.trim()))
            {
                push_item(
                    &mut out,
                    LeftoverCategory::Registry,
                    "registry_key",
                    format!(r"{display_prefix}\{prog_id}"),
                    "uninstall_key",
                    "Uninstall kaydı",
                    "Doğrudan kaldırma anahtarı".into(),
                );
            }
        }
    }
    if app_kind == "uwp" {
        if let Some(pfn) = extract_uwp_package_family_name(prog_id) {
            let sub = format!(
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\{pfn}"
            );
            if hkcu.open_subkey_with_flags(&sub, KEY_READ).is_ok() {
                push_item(
                    &mut out,
                    LeftoverCategory::Registry,
                    "registry_key",
                    format!(r"HKCU:\{sub}"),
                    "uninstall_key",
                    "UWP SystemAppData kaydı",
                    format!("Paket ailesi: {pfn}"),
                );
            }
        }
        if !prog_id.is_empty() {
            let sub = format!(
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\{prog_id}"
            );
            if hkcu.open_subkey_with_flags(&sub, KEY_READ).is_ok() {
                push_item(
                    &mut out,
                    LeftoverCategory::Registry,
                    "registry_key",
                    format!(r"HKCU:\{sub}"),
                    "uninstall_key",
                    "UWP Repository kaydı",
                    format!("Paket kimliği: {prog_id}"),
                );
            }
        }
    }

    // 2. Run / RunOnce (32-bit + 64-bit, Safe+)
    let run_views: &[(&RegKey, &str, u32, &str)] = &[
        (
            &hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ | KEY_WOW64_64KEY,
            r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            &hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            KEY_READ | KEY_WOW64_64KEY,
            r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ | KEY_WOW64_64KEY,
            r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            KEY_READ | KEY_WOW64_64KEY,
            r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ | KEY_WOW64_32KEY,
            r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            KEY_READ | KEY_WOW64_32KEY,
            r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];
    for &(root, sub, flags, display_prefix) in run_views {
        if !job.step() {
            break;
        }
        let Ok(key) = root
            .open_subkey_with_flags(sub, flags)
            .inspect_err(|e| job.io(e))
        else {
            continue;
        };
        for (val_name, val_data) in key.enum_values().flatten() {
            if !job.step() {
                break;
            }
            let text = String::from_utf8_lossy(&val_data.bytes);
            let clean = text.trim_end_matches('\0');
            let val_str: String = key
                .get_value(&val_name)
                .unwrap_or_else(|_| clean.to_string());
            let hit_loc = install_loc_norm.len() > 6 && owned_command(&val_str, &install_loc_norm);
            if hit_loc {
                push_item(
                    &mut out,
                    LeftoverCategory::Registry,
                    "registry_value",
                    format!("{display_prefix}::{val_name}"),
                    "run_key",
                    "Başlangıç kaydı",
                    format!("Kurulum yolu: {val_str}"),
                );
                if let Some(item) = out.last_mut() {
                    item.decision.source = policy::Source::Command(val_str)
                }
            }
        }
    }

    // 3. Moderate (Dengeli) + Advanced (Derin)
    if matches!(
        level,
        LeftoverScanLevel::Moderate | LeftoverScanLevel::Advanced
    ) {
        // 3a. HKCU/HKLM Software (64-bit + 32-bit).
        let publisher_key = normalize_publisher_name(&req.publisher);
        let product_key = compact_app_name(&strip_version_and_qualifiers(&req.program_name));
        let is_product = |name: &str| {
            !is_short_or_common_runtime_token(&product_key)
                && !is_stopword(&product_key)
                && compact_app_name(name) == product_key
        };
        let sw_views: &[(&RegKey, &str, u32, &str)] = &[
            (
                &hkcu,
                "SOFTWARE",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKCU:\SOFTWARE",
            ),
            (
                &hklm,
                "SOFTWARE",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKLM:\SOFTWARE",
            ),
            (
                &hklm,
                "SOFTWARE",
                KEY_READ | KEY_WOW64_32KEY,
                r"HKLM:\SOFTWARE\WOW6432Node",
            ),
        ];
        for &(root, sub, flags, display_prefix) in sw_views {
            if !job.step() {
                break;
            }
            let mut nested_budget = 768usize;
            let Ok(sw_key) = root
                .open_subkey_with_flags(sub, flags)
                .inspect_err(|e| job.io(e))
            else {
                continue;
            };
            for child_name in sw_key.enum_keys().flatten() {
                if !job.step() {
                    break;
                }
                let child_low = child_name.trim().to_lowercase();
                if install_loc_norm.len() <= 6 {
                    break;
                }
                let Ok(child) = sw_key.open_subkey_with_flags(&child_name, flags) else {
                    continue;
                };
                let target_vendor = !publisher_key.is_empty()
                    && normalize_publisher_name(&child_low) == publisher_key;
                let vendor = protected_publishers.contains(&child_low) || target_vendor;
                let mut inspect = |key: &RegKey, key_path: &str| {
                    if key_path.contains("::") || !is_safe_registry_path(key_path) {
                        return;
                    }
                    let basic = [
                        "InstallLocation",
                        "InstallDir",
                        "InstallPath",
                        "ApplicationPath",
                        "Path",
                    ];
                    let extra: &[&str] = if matches!(level, LeftoverScanLevel::Advanced) {
                        &[
                            "InstallFolder",
                            "InstallDirectory",
                            "AppPath",
                            "ExePath",
                            "ExecutablePath",
                            "BaseDir",
                        ]
                    } else {
                        &[]
                    };
                    for field in basic.into_iter().chain(extra.iter().copied()) {
                        if !job.step() {
                            break;
                        }
                        let Ok(value) = key.get_value::<String, _>(field) else {
                            continue;
                        };
                        if owned_path(&value, &install_loc_norm) {
                            push_item(
                                &mut out,
                                LeftoverCategory::Registry,
                                "registry_value",
                                format!("{key_path}::{field}"),
                                "review",
                                "Kayıtlı kurulum yolu",
                                format!("{field} = {value}"),
                            );
                        }
                    }
                };
                let key_path = format!(r"{display_prefix}\{child_name}");
                if !vendor {
                    inspect(&child, &key_path);
                }
                if vendor || matches!(level, LeftoverScanLevel::Advanced) {
                    for sub in child.enum_keys().flatten().take(300) {
                        if !job.step() {
                            break;
                        }
                        if let Ok(key) = child.open_subkey_with_flags(&sub, flags) {
                            let sub_path = format!(r"{key_path}\{sub}");
                            inspect(&key, &sub_path);
                            if matches!(level, LeftoverScanLevel::Advanced)
                                && nested_budget > 0
                                && (target_vendor || is_product(&child_name) || is_product(&sub))
                            {
                                deep::nested_preferences(
                                    &key,
                                    &sub_path,
                                    flags,
                                    &mut nested_budget,
                                    &mut inspect,
                                );
                            }
                        }
                    }
                }
            }
        }

        // 3b. App Paths (32-bit + 64-bit)
        let ap_views: &[(&RegKey, &str, u32, &str)] = &[
            (
                &hkcu,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            ),
            (
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            ),
            (
                &hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
                KEY_READ | KEY_WOW64_32KEY,
                r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
            ),
        ];
        for &(root, sub, flags, display_prefix) in ap_views {
            if !job.step() {
                break;
            }
            let Ok(ap_key) = root
                .open_subkey_with_flags(sub, flags)
                .inspect_err(|e| job.io(e))
            else {
                continue;
            };
            for child_name in ap_key.enum_keys().flatten() {
                if !job.step() {
                    break;
                }
                let def_val: String = ap_key
                    .open_subkey_with_flags(&child_name, flags)
                    .ok()
                    .and_then(|ck| ck.get_value("").ok())
                    .unwrap_or_default();
                let hit_loc = install_loc_norm.len() > 6 && owned_path(&def_val, &install_loc_norm);
                if hit_loc {
                    push_item(
                        &mut out,
                        LeftoverCategory::Registry,
                        "registry_value",
                        format!(r"{display_prefix}\{child_name}::"),
                        "app_paths",
                        "App Paths kaydı",
                        format!("Kurulum yolu: {def_val}"),
                    );
                    if let Some(item) = out.last_mut() {
                        item.decision.source = policy::Source::Executable(def_val)
                    }
                }
            }
        }

        // 3c. Classes\Applications
        let apps_views: &[(&RegKey, &str, u32, &str)] = &[
            (
                &hkcu,
                r"Software\Classes\Applications",
                KEY_READ,
                r"HKCU:\Software\Classes\Applications",
            ),
            (
                &hklm,
                r"SOFTWARE\Classes\Applications",
                KEY_READ | KEY_WOW64_64KEY,
                r"HKLM:\SOFTWARE\Classes\Applications",
            ),
        ];
        for &(root, sub, flags, display_prefix) in apps_views {
            if !job.step() {
                break;
            }
            let Ok(apps_key) = root
                .open_subkey_with_flags(sub, flags)
                .inspect_err(|e| job.io(e))
            else {
                continue;
            };
            for child_name in apps_key.enum_keys().flatten() {
                if !job.step() {
                    break;
                }
                let cmd_val: String = apps_key
                    .open_subkey_with_flags(format!(r"{child_name}\shell\open\command"), flags)
                    .ok()
                    .and_then(|ck| ck.get_value("").ok())
                    .unwrap_or_default();
                let hit_loc =
                    install_loc_norm.len() > 6 && owned_command(&cmd_val, &install_loc_norm);
                if hit_loc {
                    push_item(
                        &mut out,
                        LeftoverCategory::Registry,
                        "registry_key",
                        format!(r"{display_prefix}\{child_name}"),
                        "classes_app",
                        "Classes\\Applications kaydı",
                        format!("Kurulum yolu: {cmd_val}"),
                    );
                }
            }
        }

        // 3d. Compatibility Assistant\Store (exact InstallLocation match)
        if install_loc_norm.len() > 6 {
            let compat_sub = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
            if let Ok(ck) = hkcu.open_subkey_with_flags(compat_sub, KEY_READ) {
                for (val_name, _) in ck.enum_values().flatten() {
                    if !job.step() {
                        break;
                    }
                    let vn_low = val_name.replace('/', "\\").to_lowercase();
                    if vn_low.starts_with(&format!(r"{install_loc_norm}\")) {
                        push_item(
                            &mut out,
                            LeftoverCategory::Registry,
                            "registry_value",
                            format!(r"HKCU:\{compat_sub}::{val_name}"),
                            "compat_store",
                            "Compatibility Assistant önbelleği",
                            "Kurulum dizini eşleşmesi".into(),
                        );
                        if let Some(item) = out.last_mut() {
                            item.decision.source = policy::Source::Preference
                        }
                    }
                }
            }
        }

        // 3e. Third-party Windows Services strictly pointing inside InstallLocation
        if install_loc_norm.len() > 6 {
            if let Ok(svc_root) =
                hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
            {
                let svc_names: Vec<String> = svc_root.enum_keys().flatten().collect();
                let matched_svcs: Vec<(String, String)> = svc_names
                    .par_iter()
                    .filter_map(|svc_name| {
                        let hklm_t = RegKey::predef(HKEY_LOCAL_MACHINE);
                        let sk = hklm_t
                            .open_subkey_with_flags(
                                format!(r"SYSTEM\CurrentControlSet\Services\{svc_name}"),
                                KEY_READ,
                            )
                            .ok()?;
                        let img: String = sk.get_value("ImagePath").ok()?;
                        if is_safe_third_party_service_image(&img, install_loc_raw) {
                            Some((svc_name.clone(), img))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (svc_name, img) in matched_svcs {
                    if !job.step() {
                        break;
                    }
                    push_item(
                        &mut out,
                        LeftoverCategory::Service,
                        "service",
                        svc_name,
                        "service_install_path",
                        "Üçüncü parti servis",
                        format!("ImagePath: {img}"),
                    );
                    if let Some(item) = out.last_mut() {
                        item.decision.source = policy::Source::Service(img)
                    }
                }
            }
        }

        // 3f. Scheduled Tasks strictly pointing inside InstallLocation (native XML scan)
        out.extend(scan_windows_tasks_native(&install_loc_norm, level, job));
    }

    // 4. Advanced (Derin): MuiCache, CLSID (InprocServer32/LocalServer32), User PATH
    if matches!(level, LeftoverScanLevel::Advanced) {
        let mui_sub = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
        if let Ok(mk) = hkcu.open_subkey_with_flags(mui_sub, KEY_READ) {
            for (val_name, _) in mk.enum_values().flatten() {
                if !job.step() {
                    break;
                }
                let hit_loc = install_loc_norm.len() > 6
                    && value_references_install_dir(&val_name, &install_loc_norm);
                if hit_loc {
                    push_item(
                        &mut out,
                        LeftoverCategory::Registry,
                        "registry_value",
                        format!(r"HKCU:\{mui_sub}::{val_name}"),
                        "mui_cache",
                        "MuiCache önbelleği",
                        format!("Kurulum yolu: {val_name}"),
                    );
                }
            }
        }

        // CLSID (InprocServer32 / LocalServer32) strictly matching InstallLocation
        if install_loc_norm.len() > 6 {
            let clsid_specs: &[(bool, &str, u32, &str)] = &[
                (
                    false,
                    r"Software\Classes\CLSID",
                    KEY_READ,
                    r"HKCU:\Software\Classes\CLSID",
                ),
                (
                    true,
                    r"SOFTWARE\Classes\CLSID",
                    KEY_READ | KEY_WOW64_64KEY,
                    r"HKLM:\SOFTWARE\Classes\CLSID",
                ),
                (
                    true,
                    r"SOFTWARE\Classes\CLSID",
                    KEY_READ | KEY_WOW64_32KEY,
                    r"HKLM:\SOFTWARE\Classes\WOW6432Node\CLSID",
                ),
            ];
            for &(is_hklm, sub, flags, display_prefix) in clsid_specs {
                if !job.step() {
                    break;
                }
                let root = RegKey::predef(if is_hklm {
                    HKEY_LOCAL_MACHINE
                } else {
                    HKEY_CURRENT_USER
                });
                let Ok(clsid_root) = root
                    .open_subkey_with_flags(sub, flags)
                    .inspect_err(|e| job.io(e))
                else {
                    continue;
                };
                let guids: Vec<String> = clsid_root
                    .enum_keys()
                    .take_while(|_| job.step())
                    .flatten()
                    .collect();
                let matched_clsids: Vec<(String, String, &'static str)> = guids
                    .par_iter()
                    .filter_map(|guid| {
                        let root_t = RegKey::predef(if is_hklm {
                            HKEY_LOCAL_MACHINE
                        } else {
                            HKEY_CURRENT_USER
                        });
                        for server_kind in ["InprocServer32", "LocalServer32"] {
                            if !job.step() {
                                break;
                            }
                            let Ok(sk) = root_t.open_subkey_with_flags(
                                format!(r"{sub}\{guid}\{server_kind}"),
                                flags,
                            ) else {
                                continue;
                            };
                            let Ok(raw_val) = sk.get_value::<String, _>("") else {
                                continue;
                            };
                            if let Some(hit_path) =
                                is_safe_clsid_server_path(&raw_val, &install_loc_norm)
                            {
                                return Some((guid.clone(), hit_path, server_kind));
                            }
                        }
                        None
                    })
                    .collect();
                for (guid, hit_path, server_kind) in matched_clsids {
                    if !job.step() {
                        break;
                    }
                    push_item(
                        &mut out,
                        LeftoverCategory::Registry,
                        "registry_key",
                        format!(r"{display_prefix}\{guid}"),
                        "clsid_install_path",
                        &format!("CLSID ({server_kind})"),
                        format!("Yüksek kesinlikli yol: {hit_path}"),
                    );
                }
            }
        }

        // User PATH segments pointing inside InstallLocation
        if install_loc_norm.len() > 6 {
            if let Ok(env_key) = hkcu.open_subkey_with_flags("Environment", KEY_READ) {
                if let Ok(user_path) = env_key.get_value::<String, _>("Path") {
                    for seg in user_path.split(';') {
                        if !job.step() {
                            break;
                        }
                        let s = seg.trim();
                        if !s.is_empty() {
                            let seg_norm =
                                normalize_lexical(Path::new(&expand_windows_env_vars(s)))
                                    .to_string_lossy()
                                    .replace('/', "\\")
                                    .trim_end_matches('\\')
                                    .to_ascii_lowercase();
                            if seg_norm == install_loc_norm
                                || seg_norm.starts_with(&format!(r"{install_loc_norm}\"))
                            {
                                push_item(
                                    &mut out,
                                    LeftoverCategory::Environment,
                                    "env_path",
                                    s.to_string(),
                                    "review",
                                    "Kullanıcı PATH girdisi",
                                    "Kurulum dizini segmenti".into(),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    out
}

#[cfg(windows)]
#[allow(dead_code)]
fn delete_registry_item_native(raw_path: &str, expected: Option<[u8; 32]>) -> bool {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        KEY_WRITE,
    };
    use winreg::RegKey;

    let (key_part, val_opt) = match raw_path.split_once("::") {
        Some((k, v)) => (k.trim(), Some(v)),
        None => (raw_path.trim(), None),
    };
    let upper = key_part.to_ascii_uppercase();
    let (root_hkey, rest) = if upper.starts_with(r"HKCU:\") {
        let Some(r) = key_part.get(6..) else {
            return false;
        };
        (HKEY_CURRENT_USER, r)
    } else if upper.starts_with(r"HKLM:\") {
        let Some(r) = key_part.get(6..) else {
            return false;
        };
        (HKEY_LOCAL_MACHINE, r)
    } else if upper.starts_with(r"HKCU\") {
        let Some(r) = key_part.get(5..) else {
            return false;
        };
        (HKEY_CURRENT_USER, r)
    } else if upper.starts_with(r"HKLM\") {
        let Some(r) = key_part.get(5..) else {
            return false;
        };
        (HKEY_LOCAL_MACHINE, r)
    } else {
        return false;
    };

    let rest_upper = rest.to_ascii_uppercase();
    let (wow_flag, subkey) = if rest_upper.starts_with(r"SOFTWARE\WOW6432NODE\") {
        let Some(s) = rest.get(r"SOFTWARE\WOW6432NODE\".len()..) else {
            return false;
        };
        (KEY_WOW64_32KEY, format!(r"SOFTWARE\{s}"))
    } else if rest_upper.starts_with(r"SOFTWARE\CLASSES\WOW6432NODE\") {
        let Some(s) = rest.get(r"SOFTWARE\CLASSES\WOW6432NODE\".len()..) else {
            return false;
        };
        (KEY_WOW64_32KEY, format!(r"SOFTWARE\Classes\{s}"))
    } else {
        (KEY_WOW64_64KEY, rest.to_string())
    };

    let root = RegKey::predef(root_hkey);
    if let Some(val_name) = val_opt {
        if crate::security::is_protected_registry_write_subkey(&subkey) {
            return false;
        }
        let Ok(key) = root.open_subkey_with_flags(&subkey, KEY_READ | KEY_WRITE | wow_flag) else {
            return false;
        };
        let deleted = key
            .get_raw_value(val_name)
            .is_ok_and(|raw| Some(policy::reg_digest(&raw)) == expected)
            && key.delete_value(val_name).is_ok();
        if !deleted {
            return false;
        }
        // Verify absence after deletion. Only NotFound confirms removal.
        matches!(
            key.get_raw_value(val_name),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        )
    } else {
        false // A value or executable reference cannot authorize recursive key deletion.
    }
}

/// Pure helper for REVIEW #4: removes **at most one exact segment** from a verified raw UTF-16LE
/// Windows `PATH` value (`REG_SZ` / `REG_EXPAND_SZ`).
/// - Verifies `(vtype_label, raw_bytes)` matches `expected_digest`.
/// - Decodes directly from `raw_bytes` (single source of truth; no second registry read).
/// - Refuses to write if there are 0 or >= 2 matching segments.
/// - Preserves remaining segment order, exact casing, and empty segments (`;;`).
pub(crate) fn remove_single_path_segment_raw(
    raw_bytes: &[u8],
    vtype_label: &str,
    target: &str,
    expected_digest: [u8; 32],
) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(vtype_label.as_bytes());
    hasher.update(raw_bytes);
    let actual_digest: [u8; 32] = hasher.finalize().into();
    if actual_digest != expected_digest {
        return None;
    }

    let target_norm = target
        .trim()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    if target_norm.is_empty() || !raw_bytes.len().is_multiple_of(2) {
        return None;
    }

    let u16s: Vec<u16> = raw_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let had_trailing_nul = u16s.last() == Some(&0);
    let body = if had_trailing_nul {
        u16s.get(..u16s.len().saturating_sub(1)).unwrap_or(&[])
    } else {
        &u16s[..]
    };
    let decoded = String::from_utf16(body).ok()?;

    let segments: Vec<&str> = decoded.split(';').collect();
    let mut match_index: Option<usize> = None;
    for (idx, seg) in segments.iter().enumerate() {
        let seg_norm = seg
            .trim()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if !seg_norm.is_empty() && seg_norm == target_norm {
            if match_index.is_some() {
                // Ambiguous: multiple matching segments -> refuse write.
                return None;
            }
            match_index = Some(idx);
        }
    }

    let remove_at = match_index?;
    let next: String = segments
        .into_iter()
        .enumerate()
        .filter_map(|(idx, seg)| (idx != remove_at).then_some(seg))
        .collect::<Vec<_>>()
        .join(";");

    let mut out_bytes: Vec<u8> = next
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    if out_bytes == raw_bytes {
        return None;
    }
    if out_bytes.is_empty() {
        out_bytes.extend_from_slice(&0u16.to_le_bytes());
    }
    Some(out_bytes)
}

#[cfg(windows)]
fn remove_user_env_path_segment_native(target: &str, expected: Option<[u8; 32]>) -> bool {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let Some(expected_digest) = expected else {
        return false;
    };
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(env_key) = hkcu.open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE) else {
        return false;
    };
    // Single read of raw bytes + value type.
    let Ok(mut raw) = env_key.get_raw_value("Path") else {
        return false;
    };
    let vtype_label = format!("{:?}", raw.vtype);
    let Some(next_bytes) =
        remove_single_path_segment_raw(&raw.bytes, &vtype_label, target, expected_digest)
    else {
        return false;
    };
    raw.bytes = next_bytes.into();
    if env_key.set_raw_value("Path", &raw).is_err() {
        return false;
    }
    env_key
        .get_raw_value("Path")
        .is_ok_and(|after| after.vtype == raw.vtype && after.bytes == raw.bytes)
}

/// Runs a 3-tier post-uninstall leftover scan with cross-check publisher protection.
pub async fn scan_leftovers(
    req: LeftoverScanRequest,
    other_programs: &[InstalledProgram],
) -> LeftoverScanReport {
    let job = Job::for_level(req.level);
    scan_with_job(req, other_programs, job).await
}

pub async fn scan_with_job(
    req: LeftoverScanRequest,
    other_programs: &[InstalledProgram],
    job: Job,
) -> LeftoverScanReport {
    job.phase("Kimlik doğrulanıyor");
    let _slot = jobs::SCANS.acquire().await;
    let start = Instant::now();
    let app_settings = crate::settings::load_settings().await;
    if job.cancelled() {
        job.issue("Tarama iptal edildi");
    }
    if job.cancelled()
        || crate::settings::is_program_excluded(
            &req.program_name,
            &req.install_location,
            &app_settings,
        )
    {
        if job.cancelled() {
            job.mark_provider_issue(Provider::Inventory, Coverage::Cancelled, Issue::Cancelled);
        }
        return LeftoverScanReport {
            issues: job.issues(),
            coverage: job.coverage(),
            registry_coverage: Vec::new(),
            registry_total: 0,
            registry_next_cursor: None,
            program_name: req.program_name,
            level: req.level,
            items: Vec::new(),
            total_bytes: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            protected_publishers: Vec::new(),
            registry_plan: None,
        };
    }
    let mut candidate = identity::lookup(&req);
    if candidate.is_none() && !req.program_id.is_empty() {
        if let Some(snap) = list_pending_scans()
            .await
            .into_iter()
            .find(|p| {
                p.program_id == req.program_id
                    && p.program_name == req.program_name
                    && p.install_location == req.install_location
                    && p.kind == req.kind
            })
            .and_then(|p| p.snapshot)
        {
            let request = req.clone();
            candidate = tokio::task::spawn_blocking(move || identity::resume(&request, &snap))
                .await
                .ok()
                .flatten();
            if candidate.is_none() {
                job.issue("Bekleyen uygulama kimliği doğrulanamadı")
            }
        }
    }
    let mut inventory = None;
    if candidate.is_some() {
        if let Some(mut entries) = crate::programs::desktop_inventory(true)
            .await
            .filter(|v| !v.is_empty())
        {
            entries.extend(
                other_programs
                    .iter()
                    .filter(|p| matches!(p.kind.as_str(), "uwp" | "watched"))
                    .cloned(),
            );
            inventory = Some(entries);
        } else {
            job.issue("Kurulum envanteri doğrulanamadı")
        }
    }
    let owner = candidate.filter(|id| {
        inventory
            .as_deref()
            .is_some_and(|all| !identity::conflicts(id, all))
    });
    let other_programs = inventory.as_deref().unwrap_or(other_programs);
    let binaries_before = owner
        .as_ref()
        .map(|id| id.snapshot.executables.clone())
        .unwrap_or_default();
    let mut req = req;
    let protected_paths =
        build_protected_install_paths(other_programs, &req.program_name, &req.program_id);
    let mut inferred = false;
    if !req.kind.eq_ignore_ascii_case("extension") && !req.kind.eq_ignore_ascii_case("uwp") {
        if let Some(location) = deep::infer_location(&req) {
            req.install_location = location;
            inferred = true;
        }
        let location = Path::new(req.install_location.trim());
        if !is_safe_force_uninstall_dir(location)
            || crate::windows_system::has_reparse_ancestor_or_file(location)
            || is_path_conflicting_with_installed(location, &protected_paths)
            || is_protected_launcher_path(location, &req.program_name, &req.program_id)
        {
            req.install_location.clear();
            inferred = false;
        }
    }
    let mut tokens = extract_program_tokens(
        &req.program_name,
        &req.publisher,
        &req.install_location,
        &req.uninstall_string,
    );
    if is_target_itself_launcher(&req.program_name, &req.program_id).is_none() {
        tokens.retain(|t| !is_launcher_stopword(t));
    }
    if req.kind.eq_ignore_ascii_case("extension") {
        tokens.retain(|t| {
            let low = t.to_lowercase();
            !BROWSER_STOPWORDS.contains(&low.as_str())
        });
    }
    let protected_list = build_protected_publishers(other_programs, &req.program_name);
    let protected_set: HashSet<String> = protected_list.iter().cloned().collect();
    let is_extension = req.kind.eq_ignore_ascii_case("extension");
    let is_uwp = req.kind.eq_ignore_ascii_case("uwp");
    let req_clone = req.clone();
    let tokens_clone = tokens.clone();
    let prot_clone = protected_set.clone();

    job.phase("Kalıntılar taranıyor");
    let fs_job = job.clone();
    let binaries_fs = binaries_before.clone();
    let fs_task = tokio::task::spawn_blocking(move || {
        let job = fs_job;
        if !job.step() {
            return Vec::new();
        }
        let mut items = Vec::new();
        let mut direct_seen = HashSet::new();

        // 0. Special leftovers for UWP/MSIX packages and Browser Extensions
        for sp in scan_special_kind_leftovers(&req_clone) {
            let norm = sp.path.to_lowercase();
            if direct_seen.insert(norm) {
                items.push(sp);
            }
        }

        // For browser extensions and UWP packages, never run broad Win32 AppData/ProgramData/
        // Registry/Shortcut token sweeps because desktop apps often share the exact same name
        // (e.g. Bitwarden, 1Password, Grammarly, Zoom, Proton VPN).
        if is_extension || is_uwp {
            for tf in &req_clone.trace_files {
                let p = Path::new(tf.trim().trim_start_matches(r"\\?\"));
                let norm = p.to_string_lossy().to_lowercase();
                let Ok(meta) = std::fs::symlink_metadata(p) else {
                    continue;
                };
                if meta.file_type().is_symlink()
                    || crate::windows_system::is_path_reparse_or_offline(p)
                {
                    continue;
                }
                let is_dir = meta.is_dir();
                if !direct_seen.contains(&norm) && (!is_dir || is_safe_force_uninstall_dir(p)) {
                    let sz = if is_dir {
                        dir_size_bounded(p, 1_500)
                    } else {
                        meta.len()
                    };
                    let (score, confidence, sel) = score_candidate("trace", req_clone.level);
                    direct_seen.insert(norm);
                    items.push(LeftoverItem {
                        decision: Default::default(),
                        id: random_id("lo_tr"),
                        category: LeftoverCategory::FileSystem,
                        kind: if is_dir {
                            "directory".into()
                        } else {
                            "file".into()
                        },
                        path: p.to_string_lossy().into_owned(),
                        size_bytes: sz,
                        confidence,
                        score,
                        selected_by_default: sel,
                        reason: "İzleme kaydı".into(),
                        match_detail: "Kurulum izleme günlüğü".into(),
                        risk_flags: Vec::new(),
                        registry: None,
                    });
                }
            }
            return items;
        }

        // 0b. Squirrel / Electron root detection (%LocalAppData%\<App>\Update.exe + packages\/SquirrelSetup.log)
        if !is_shared_launcher_or_host(&req_clone.uninstall_string) {
            if let Some(sq) =
                detect_squirrel_info(&req_clone.install_location, &req_clone.uninstall_string)
            {
                let norm = sq.root_dir.to_string_lossy().to_lowercase();
                if !direct_seen.contains(&norm)
                    && is_safe_force_uninstall_dir(&sq.root_dir)
                    && !is_protected_launcher_path(
                        &sq.root_dir,
                        &req_clone.program_name,
                        &req_clone.program_id,
                    )
                {
                    let sz = dir_size_bounded(&sq.root_dir, 2_500);
                    let (score, confidence, sel) = score_candidate("review", req_clone.level);
                    direct_seen.insert(norm);
                    items.push(LeftoverItem {
                        decision: Default::default(),
                        id: random_id("lo_sq"),
                        category: LeftoverCategory::FileSystem,
                        kind: "directory".into(),
                        path: sq.root_dir.to_string_lossy().into_owned(),
                        size_bytes: sz,
                        confidence,
                        score,
                        selected_by_default: sel,
                        reason: "Squirrel/Electron uygulama kökü • Update.exe".into(),
                        match_detail: if sq.has_packages_dir {
                            "Update.exe + packages\\".into()
                        } else {
                            "Update.exe + SquirrelSetup.log".into()
                        },
                        risk_flags: Vec::new(),
                        registry: None,
                    });
                }
            }
        }

        // 1. Direct install location (never flag a shared launcher root or launcher binary)
        if !req_clone.install_location.trim().is_empty() {
            let p = Path::new(
                req_clone
                    .install_location
                    .trim()
                    .trim_start_matches(r"\\?\"),
            );
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                let is_dir = meta.is_dir();
                if !meta.file_type().is_symlink()
                    && !crate::windows_system::is_path_reparse_or_offline(p)
                    && is_safe_force_uninstall_dir(p)
                    && !crate::security::is_protected_browser_data_path(&p.to_string_lossy())
                    && !p.join("User Data").is_dir()
                    && !p.join("Profiles").is_dir()
                    && !is_protected_launcher_path(
                        p,
                        &req_clone.program_name,
                        &req_clone.program_id,
                    )
                {
                    let sz = if is_dir {
                        dir_size_bounded(p, 2_500)
                    } else {
                        meta.len()
                    };
                    let (score, confidence, sel) = score_candidate("review", req_clone.level);
                    direct_seen.insert(p.to_string_lossy().to_lowercase());
                    items.push(LeftoverItem {
                        decision: Default::default(),
                        id: random_id("lo_dir"),
                        category: LeftoverCategory::FileSystem,
                        kind: if is_dir {
                            "directory".into()
                        } else {
                            "file".into()
                        },
                        path: p.to_string_lossy().into_owned(),
                        size_bytes: sz,
                        confidence,
                        score,
                        selected_by_default: sel,
                        reason: "Kurulum klasörü".into(),
                        match_detail: if inferred {
                            "Kaldırma komutu ve uygulama adı eşleşiyor".into()
                        } else {
                            "Doğrudan kayıtlı InstallLocation".into()
                        },
                        risk_flags: Vec::new(),
                        registry: None,
                    });
                }
            }
        }

        // 2. Trace files
        for tf in &req_clone.trace_files {
            let p = Path::new(tf.trim().trim_start_matches(r"\\?\"));
            let norm = p.to_string_lossy().to_lowercase();
            let Ok(meta) = std::fs::symlink_metadata(p) else {
                continue;
            };
            if meta.file_type().is_symlink() || crate::windows_system::is_path_reparse_or_offline(p)
            {
                continue;
            }
            let is_dir = meta.is_dir();
            if !direct_seen.contains(&norm) && (!is_dir || is_safe_force_uninstall_dir(p)) {
                let sz = if is_dir {
                    dir_size_bounded(p, 1_500)
                } else {
                    meta.len()
                };
                let (score, confidence, sel) = score_candidate("trace", req_clone.level);
                direct_seen.insert(norm);
                items.push(LeftoverItem {
                    decision: Default::default(),
                    id: random_id("lo_tr"),
                    category: LeftoverCategory::FileSystem,
                    kind: if is_dir {
                        "directory".into()
                    } else {
                        "file".into()
                    },
                    path: p.to_string_lossy().into_owned(),
                    size_bytes: sz,
                    confidence,
                    score,
                    selected_by_default: sel,
                    reason: "İzleme kaydı".into(),
                    match_detail: "Kurulum izleme günlüğü".into(),
                    risk_flags: Vec::new(),
                    registry: None,
                });
            }
        }

        // 3. Layered Windows directories (Safe / Moderate / Advanced)
        let mut roots: Vec<(PathBuf, &'static str, bool)> = Vec::new();
        let mut shortcut_roots: Vec<PathBuf> = Vec::new();

        // Use Windows Known Folders (redirected-safe) for standard roots and shortcuts.
        if let Some(p) = crate::windows_system::known_folder_path(
            crate::windows_system::KnownFolder::RoamingAppData,
        ) {
            roots.push((p, "AppData\\Roaming", false));
        }
        if let Some(sm_user) = crate::windows_system::known_folder_path(
            crate::windows_system::KnownFolder::StartMenuPrograms,
        ) {
            roots.push((sm_user.clone(), "Başlat Menüsü", false));
            shortcut_roots.push(sm_user);
        }
        if let Some(startup) =
            crate::windows_system::known_folder_path(crate::windows_system::KnownFolder::Startup)
        {
            if startup.is_dir() {
                shortcut_roots.push(startup);
            }
        }
        if let Some(p) = crate::windows_system::known_folder_path(
            crate::windows_system::KnownFolder::LocalAppData,
        ) {
            roots.push((p.clone(), "AppData\\Local", false));
            if let Some(ll) = crate::windows_system::known_folder_path(
                crate::windows_system::KnownFolder::LocalAppDataLow,
            ) {
                roots.push((ll, "AppData\\LocalLow", false));
            }
            if matches!(
                req_clone.level,
                LeftoverScanLevel::Moderate | LeftoverScanLevel::Advanced
            ) {
                roots.push((p.join("Programs"), "AppData\\Local\\Programs", true));
                roots.push((p.join("CrashDumps"), "Çökme dökümleri", true));
            }
        }
        if let Some(desk) =
            crate::windows_system::known_folder_path(crate::windows_system::KnownFolder::Desktop)
        {
            shortcut_roots.push(desk);
        }
        if let Some(sm_common) = crate::windows_system::known_folder_path(
            crate::windows_system::KnownFolder::CommonStartMenuPrograms,
        ) {
            if matches!(
                req_clone.level,
                LeftoverScanLevel::Moderate | LeftoverScanLevel::Advanced
            ) {
                roots.push((sm_common.clone(), "Ortak Başlat Menüsü", false));
            }
            shortcut_roots.push(sm_common);
        }
        if let Some(pub_desk) = crate::windows_system::known_folder_path(
            crate::windows_system::KnownFolder::CommonDesktop,
        ) {
            if pub_desk.is_dir() {
                shortcut_roots.push(pub_desk);
            }
        }
        if let Ok(home) = std::env::var("USERPROFILE") {
            let h = PathBuf::from(&home);
            if matches!(req_clone.level, LeftoverScanLevel::Advanced) {
                for (folder, label) in [
                    (".cache", "Kullanıcı önbelleği"),
                    (".config", "Kullanıcı yapılandırması"),
                    (r".local\share", "Yerel uygulama verileri"),
                    (r".local\state", "Yerel uygulama durumu"),
                ] {
                    roots.push((h.join(folder), label, true));
                }
            }
        }
        if matches!(
            req_clone.level,
            LeftoverScanLevel::Moderate | LeftoverScanLevel::Advanced
        ) {
            for (env_key, label) in [
                ("ProgramFiles", "Program Files"),
                ("ProgramFiles(x86)", "Program Files (x86)"),
                ("CommonProgramFiles", "Common Files"),
                ("CommonProgramFiles(x86)", "Common Files (x86)"),
            ] {
                if let Ok(v) = std::env::var(env_key) {
                    let p = PathBuf::from(v);
                    if p.is_dir() {
                        roots.push((p, label, false));
                    }
                }
            }
            if let Some(p) = crate::windows_system::known_folder_path(
                crate::windows_system::KnownFolder::ProgramData,
            ) {
                roots.push((p, "ProgramData", false));
            }
            if let Some(common_startup) = crate::windows_system::known_folder_path(
                crate::windows_system::KnownFolder::CommonStartup,
            ) {
                if common_startup.is_dir() {
                    shortcut_roots.push(common_startup);
                }
            }
            if let Ok(v) = std::env::var("TEMP") {
                roots.push((PathBuf::from(v), "Temp", false));
            }
        }
        if matches!(req_clone.level, LeftoverScanLevel::Advanced) {
            let pf = PathBuf::from(r"C:\Windows\Prefetch");
            if pf.is_dir() {
                if let Ok(entries) = std::fs::read_dir(pf) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let low = name.to_lowercase();
                        if low.ends_with(".pf") && matches_any_token(&low, &tokens_clone).0 {
                            let ep = entry.path();
                            let Ok(meta) = std::fs::symlink_metadata(&ep) else {
                                continue;
                            };
                            if meta.file_type().is_symlink()
                                || !meta.is_file()
                                || crate::windows_system::is_path_reparse_or_offline(&ep)
                            {
                                continue;
                            }
                            let sz = meta.len();
                            let (score, confidence, sel) =
                                score_candidate("review", req_clone.level);
                            items.push(LeftoverItem {
                                decision: Default::default(),
                                id: random_id("lo_pf"),
                                category: LeftoverCategory::FileSystem,
                                kind: "file".into(),
                                path: ep.to_string_lossy().into_owned(),
                                size_bytes: sz,
                                confidence,
                                score,
                                selected_by_default: sel,
                                reason: "Prefetch".into(),
                                match_detail: "Çalıştırma önbelleği (*.pf)".into(),
                                risk_flags: Vec::new(),
                                registry: None,
                            });
                        }
                    }
                }
            }
        }

        // 3b. Native broken .lnk shortcut detection (target resolution without COM/PowerShell)
        let install_loc_norm = if req_clone.install_location.trim().is_empty() {
            String::new()
        } else {
            normalize_lexical(Path::new(req_clone.install_location.trim()))
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase()
        };
        if !matches!(req_clone.level, LeftoverScanLevel::Safe) && !install_loc_norm.is_empty() {
            let mut binaries: HashSet<String> = binaries_fs
                .iter()
                .filter_map(|exe| deep::executable_for_install(exe, &install_loc_norm))
                .collect();
            for base in ["PROGRAMDATA", "LOCALAPPDATA"] {
                if let Some(dir) = std::env::var_os(base) {
                    for folder in ["ReportArchive", "ReportQueue"] {
                        let root = PathBuf::from(&dir)
                            .join(r"Microsoft\Windows\WER")
                            .join(folder);
                        for item in scan_error_reports(&root, &install_loc_norm, &mut binaries) {
                            if matches!(req_clone.level, LeftoverScanLevel::Advanced) {
                                for dump in deep::report_dumps(Path::new(&item.path)) {
                                    if direct_seen.insert(dump.path.to_lowercase()) {
                                        items.push(dump);
                                    }
                                }
                            }
                            if direct_seen.insert(item.path.to_lowercase()) {
                                items.push(item);
                            }
                        }
                    }
                }
            }
            if matches!(req_clone.level, LeftoverScanLevel::Advanced) && !job.cancelled() {
                #[cfg(windows)]
                items.extend(deep::executable_preferences(
                    &install_loc_norm,
                    &mut binaries,
                ));
                if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                    let mirror =
                        deep::virtual_store(&local, Path::new(&req_clone.install_location));
                    for item in mirror
                        .into_iter()
                        .chain(deep::crash_dumps(&local.join("CrashDumps"), &binaries))
                    {
                        if direct_seen.insert(item.path.to_lowercase()) {
                            items.push(item);
                        }
                    }
                }
            }
        }
        let steam_app_id = extract_steam_app_id(&req_clone.program_id, &req_clone.uninstall_string);
        for lnk_item in scan_broken_shortcuts_parallel(
            &shortcut_roots,
            &install_loc_norm,
            steam_app_id.as_deref(),
            &req_clone.program_name,
            &req_clone.program_id,
            req_clone.level,
            &job,
        ) {
            let norm = lnk_item.path.to_lowercase();
            if direct_seen.insert(norm) {
                items.push(lnk_item);
            }
        }

        if matches!(req_clone.level, LeftoverScanLevel::Advanced) {
            if let Some(roaming) = std::env::var_os("APPDATA").map(PathBuf::from) {
                let extra = [
                    roaming.join(r"Microsoft\Windows\Recent"),
                    roaming.join(r"Microsoft\Internet Explorer\Quick Launch"),
                ];
                for mut link in scan_broken_shortcuts_parallel(
                    &extra,
                    &install_loc_norm,
                    None,
                    &req_clone.program_name,
                    &req_clone.program_id,
                    req_clone.level,
                    &job,
                ) {
                    if direct_seen.insert(link.path.to_lowercase()) {
                        link.selected_by_default = false;
                        link.risk_flags
                            .push("Son kullanılan veya sabitlenmiş kısayol".into());
                        items.push(link);
                    }
                }
            }
            for item in scan_roots(
                &roots,
                &tokens_clone,
                &req_clone.publisher,
                &prot_clone,
                req_clone.level,
                &job,
            ) {
                if item.category == LeftoverCategory::Shortcut {
                    continue;
                }
                items.push(item);
            }
        }

        items
    });

    #[cfg(windows)]
    let (fs_res, win_res, extra_res) = if is_extension || is_uwp {
        (fs_task.await, Ok(Vec::new()), Ok(Vec::new()))
    } else {
        let req_w = req.clone();
        let prot_w = protected_set.clone();
        let win_job = job.clone();
        let win_task = tokio::task::spawn_blocking(move || {
            let res = scan_windows_extras_native(&req_w, &prot_w, &win_job);
            win_job.mark_provider_complete(Provider::Registry);
            res
        });
        let req_ext = req.clone();
        let exes_ext = binaries_before.clone();
        let ext_job = job.clone();
        let extra_task = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            if matches!(
                req_ext.level,
                LeftoverScanLevel::Moderate | LeftoverScanLevel::Advanced
            ) {
                let assoc = associations::scan_associations(&req_ext, &exes_ext, &ext_job);
                ext_job.record_provider(assoc.result);
                out.extend(assoc.items);
            }
            if matches!(req_ext.level, LeftoverScanLevel::Advanced) {
                let fw = firewall::scan_firewall_rules(&exes_ext, &ext_job);
                ext_job.record_provider(fw.result);
                out.extend(fw.items);
            }
            out
        });
        tokio::join!(fs_task, win_task, extra_task)
    };
    #[cfg(not(windows))]
    let (fs_res, win_res, extra_res): (
        _,
        std::result::Result<Vec<LeftoverItem>, _>,
        std::result::Result<Vec<LeftoverItem>, _>,
    ) = (fs_task.await, Ok(Vec::new()), Ok(Vec::new()));

    let complete = fs_res.is_ok() && win_res.is_ok() && extra_res.is_ok();
    if fs_res.is_err() {
        job.issue("Dosya taraması tamamlanamadı");
        job.mark_provider_issue(Provider::Files, Coverage::Unavailable, Issue::Io);
    } else {
        job.mark_provider_complete(Provider::Files);
    }
    if win_res.is_err() {
        job.issue("Windows taraması tamamlanamadı");
        job.mark_provider_issue(Provider::Registry, Coverage::Unavailable, Issue::Io);
    }
    let mut items = fs_res.unwrap_or_default();
    let win_items = win_res.unwrap_or_default();
    let extra_items = extra_res.unwrap_or_default();

    for tk in &req.trace_registry_keys {
        if is_safe_registry_path(tk) {
            let (score, confidence, sel) = score_candidate("trace", req.level);
            items.push(LeftoverItem {
                decision: Default::default(),
                id: random_id("lo_trreg"),
                category: LeftoverCategory::Registry,
                kind: "registry_key".into(),
                path: tk.clone(),
                size_bytes: 0,
                confidence,
                score,
                selected_by_default: sel,
                reason: "İzleme kaydı".into(),
                match_detail: "Kurulum izleme günlüğü".into(),
                risk_flags: Vec::new(),
                registry: None,
            });
        }
    }

    items.extend(win_items);
    items.extend(extra_items);
    let mut items = evidence::merge(items);

    // Shared multi-version runtime root veto: if another version of Python/Java/Node/Rust is installed,
    // never flag the shared runtime root directory.
    items.retain(|item| {
        if matches!(item.category, LeftoverCategory::FileSystem) {
            if let Some(family) = is_shared_runtime_root_path(Path::new(&item.path)) {
                if other_program_matches_runtime_family(
                    other_programs,
                    family,
                    &req.program_name,
                    &req.program_id,
                ) {
                    return false;
                }
            }
        }
        true
    });

    // Cross-application collision veto: drop any filesystem, environment, or registry
    // candidate overlapping another installed program's install location or exact name.
    let other_names_low: HashSet<String> = other_programs
        .iter()
        .filter(|p| {
            let same_id = !req.program_id.trim().is_empty()
                && p.id.trim().eq_ignore_ascii_case(req.program_id.trim());
            let same_name = req.program_id.trim().is_empty()
                && !req.program_name.trim().is_empty()
                && p.name.trim().eq_ignore_ascii_case(req.program_name.trim());
            !(same_id || same_name)
        })
        .flat_map(|p| {
            let n = p.name.trim().to_lowercase();
            let s = strip_version_and_qualifiers(&n).to_lowercase();
            let mut v = Vec::new();
            if n.len() >= 3 {
                v.push(n);
            }
            if s.len() >= 3 {
                v.push(s);
            }
            v
        })
        .collect();
    if !protected_paths.is_empty() || !other_names_low.is_empty() {
        items.retain(|item| match item.category {
            LeftoverCategory::FileSystem
            | LeftoverCategory::Shortcut
            | LeftoverCategory::Environment => {
                let path = Path::new(&item.path);
                let name_conflict = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| other_names_low.contains(&n.to_lowercase()));
                !name_conflict && !is_path_conflicting_with_installed(path, &protected_paths)
            }
            LeftoverCategory::Registry => {
                let path_conflicts = protected_paths.iter().any(|prot| {
                    value_references_install_dir(&item.path, prot)
                        || value_references_install_dir(&item.match_detail, prot)
                });
                if path_conflicts {
                    return false;
                }
                let leaf = item
                    .path
                    .split_once("::")
                    .map(|(_, v)| v)
                    .unwrap_or_else(|| item.path.rsplit('\\').next().unwrap_or(""))
                    .trim()
                    .to_lowercase();
                leaf.is_empty() || !other_names_low.contains(&leaf)
            }
            _ => true,
        });
    }

    // Hard-block shared launcher binaries, root directories, and launcher registry keys
    // unless the target being uninstalled IS that launcher itself.
    items.retain(|item| match item.category {
        LeftoverCategory::FileSystem | LeftoverCategory::Shortcut => {
            !is_protected_launcher_path(Path::new(&item.path), &req.program_name, &req.program_id)
        }
        LeftoverCategory::Registry => {
            !is_protected_launcher_registry_path(&item.path, &req.program_name, &req.program_id)
        }
        _ => true,
    });

    // User-configured exclusion whitelist (paths)
    if !app_settings.excluded_paths.is_empty() {
        let excluded = deep::excluded_paths(&app_settings);
        items.retain(|item| {
            if matches!(
                item.category,
                LeftoverCategory::FileSystem | LeftoverCategory::Shortcut
            ) {
                !is_path_conflicting_with_installed(Path::new(&item.path), &excluded)
            } else {
                true
            }
        });
    }

    if !is_extension && !is_uwp {
        for item in &mut items {
            if inferred {
                item.confidence = LeftoverConfidence::Review;
                item.score = item.score.min(59);
                item.risk_flags
                    .push("Kurulum yolu kaldırma komutundan tahmin edildi".into());
            }
            // Broad application folders can contain user-created data.
            if item.kind == "directory" {
                item.selected_by_default = false;
                item.risk_flags
                    .push("Klasör içeriğini silmeden önce inceleyin".into());
            }
        }
    }
    job.phase("Sahiplik denetleniyor");
    let guard_job = job.clone();
    let owner_for_policy = owner.clone();
    let mut items = tokio::task::spawn_blocking(move || {
        policy::apply(
            &mut items,
            owner_for_policy.as_ref().filter(|_| complete && !inferred),
            &guard_job,
        );
        items
    })
    .await
    .unwrap_or_else(|_| {
        job.issue("Hedef doğrulaması tamamlanamadı");
        Vec::new()
    });
    let mut registry_coverage: Vec<registry::RegistryCoverage> = Vec::new();
    let mut built_registry_plan: Option<registry::RegistryPlan> = None;

    // Deep Registry walk runs ONLY for Advanced level desktop programs on its own worker slot
    // and progress tracker without consuming the 150k shared budget or 60s timeout.
    if matches!(req.level, LeftoverScanLevel::Advanced)
        && !is_extension
        && !is_uwp
        && !job.cancelled()
    {
        let tracker_q = job.registry_tracker();
        tracker_q.set_state_stage(
            registry::RegistryProgressState::Queued,
            registry::RegistryProgressStage::Seed,
            None,
            None,
        );
        // Cancel immediately while waiting in the worker queue.
        let reg_permit = tokio::select! {
            biased;
            _ = job.cancelled_signal() => None,
            res = registry::REGISTRY_WORKERS.acquire() => res.ok(),
        };
        if let Some(_permit) = reg_permit {
            if job.cancelled() {
                job.registry_tracker().set_state_stage(
                    registry::RegistryProgressState::Cancelled,
                    registry::RegistryProgressStage::Seed,
                    None,
                    None,
                );
            } else {
                let pre_reg = owner
                    .as_ref()
                    .and_then(|o| o.snapshot.owner.as_ref())
                    .and_then(|k| k.registration.clone());
                let uninstall_absence_proven = owner.is_some()
                    && registry::plan::prove_independent_absence(
                        &req.install_location,
                        &binaries_before,
                    );
                let mut pre_known_keys: std::collections::HashMap<String, HashSet<String>> =
                    std::collections::HashMap::new();
                let mut pre_known_vals: std::collections::HashMap<String, HashSet<String>> =
                    std::collections::HashMap::new();
                if let Some(ref o) = owner {
                    for t in &o.snapshot.pre_registry_trees {
                        let k = t.root_subkey.trim_matches('\\').to_ascii_lowercase();
                        pre_known_keys
                            .entry(k.clone())
                            .or_default()
                            .extend(t.known_rel_paths.iter().cloned());
                        pre_known_vals
                            .entry(k)
                            .or_default()
                            .extend(t.known_value_names.iter().cloned());
                    }
                }
                let pre_reg_for_sys = pre_reg.clone();
                let walk_cfg = registry::walk::WalkConfig {
                    program_name: req.program_name.clone(),
                    program_id: req.program_id.clone(),
                    publisher: req.publisher.clone(),
                    install_location: req.install_location.clone(),
                    executables: binaries_before.clone(),
                    msi_product_code: owner.as_ref().and_then(|o| o.snapshot.msi_product.clone()),
                    pre_uninstall_verified: owner.is_some(),
                    uninstall_succeeded: owner.is_some() && uninstall_absence_proven,
                    uninstall_absence_proven,
                    pre_uninstall_registration: pre_reg.clone(),
                    pre_uninstall_known_tree_keys: pre_known_keys,
                    pre_uninstall_known_values: pre_known_vals,
                    inventory_complete: complete,
                    is_msi_product: owner.as_ref().is_some_and(|o| o.program.windows_installer),
                    is_system_component: false,
                    is_protected_launcher: is_target_itself_launcher(
                        &req.program_name,
                        &req.program_id,
                    )
                    .is_some(),
                    has_active_conflict: owner.is_none(),
                    tokens: tokens.clone(),
                    spill_threshold_entries: 50_000,
                };
                let tracker = job.registry_tracker();
                let cancel = job.cancel_flag();
                let deep_res = tokio::task::spawn_blocking(move || {
                    use registry::RegistryBackend;
                    let backend = registry::windows::WindowsRegistryBackend::new();
                    let current_sid = backend.current_user_sid();
                    let mut cfg_live = walk_cfg;
                    // Query live SystemComponent flag on pre-uninstall registration: fail closed
                    // on anything other than NotFound or DWORD == 0.
                    if let Some(ref reg_key) = pre_reg_for_sys {
                        match backend.read_value(reg_key, "SystemComponent") {
                            Err(registry::RegistryError::NotFound) => {}
                            Ok(sc) if sc.reg_type == 4 && sc.bytes.len() == 4 => {
                                let v = u32::from_le_bytes([
                                    sc.bytes[0],
                                    sc.bytes[1],
                                    sc.bytes[2],
                                    sc.bytes[3],
                                ]);
                                if v != 0 {
                                    cfg_live.is_system_component = true;
                                }
                            }
                            _ => {
                                cfg_live.is_system_component = true;
                            }
                        }
                    }
                    let out = registry::walk::run_deep_walk(&backend, &cfg_live, &tracker, &cancel);
                    (out, current_sid, cfg_live.is_system_component)
                })
                .await;
                if let Ok((walk_out, current_sid, is_sys_comp)) = deep_res {
                    let worst = walk_out.coverage.iter().fold(
                        registry::RegistryCoverageState::Complete,
                        |acc, c| {
                            if c.state == registry::RegistryCoverageState::Excluded {
                                acc
                            } else {
                                acc.worst(c.state)
                            }
                        },
                    );
                    match worst {
                        registry::RegistryCoverageState::Cancelled => {
                            job.mark_provider_issue(
                                Provider::Registry,
                                Coverage::Cancelled,
                                Issue::Cancelled,
                            );
                        }
                        registry::RegistryCoverageState::Partial
                        | registry::RegistryCoverageState::Unavailable => {
                            job.mark_provider_issue(
                                Provider::Registry,
                                Coverage::Partial,
                                Issue::Denied,
                            );
                        }
                        _ => {}
                    }
                    registry_coverage = walk_out.coverage;
                    if !walk_out.cancelled {
                        // Lossless deduplication by (hive, sid, access_view, utf16 subkey, utf16 value_name)
                        // so default "" never collides with literal "(Varsayılan)" and views never collide.
                        let mut seen_reg: HashSet<registry::CanonicalRegTargetKey> = HashSet::new();
                        let mut plan_items: Vec<(String, registry::RegistryFinding)> = Vec::new();
                        for finding in walk_out.findings {
                            let Target::Reg { key, value } = &finding.target else {
                                continue;
                            };
                            let canon_key =
                                registry::CanonicalRegTargetKey::from_reg(key, value.as_deref());
                            if !seen_reg.insert(canon_key) {
                                continue;
                            }
                            let key_label = key.display_path();
                            let display = match value {
                                Some(vn) if vn.is_empty() => format!("{key_label}::(Varsayılan)"),
                                Some(vn) => format!("{key_label}::{vn}"),
                                None => key_label.clone(),
                            };
                            if is_protected_launcher_registry_path(
                                &display,
                                &req.program_name,
                                &req.program_id,
                            ) {
                                continue;
                            }
                            let kind = if value.is_some() {
                                "registry_value".to_string()
                            } else {
                                "registry_key".to_string()
                            };
                            let sid_label = registry::format_sid_label(
                                key.hive,
                                key.sid.as_deref(),
                                current_sid.as_deref(),
                            );
                            let item_id = random_id("lo_dreg");
                            let meta = registry::LeftoverRegistryMeta {
                                hive: key.hive,
                                sid_label,
                                view: key.view,
                                access_view: key.access_view,
                                key_label,
                                value_name: value.clone(),
                                value_type: finding.value_type.clone(),
                                operation: finding.operation,
                                evidence: finding.evidence.clone(),
                                child_key_count: finding.child_key_count,
                                value_count: finding.value_count,
                            };
                            let mut decision = policy::Decision::default();
                            decision.set_registry_selectable(finding.selectable);
                            items.push(LeftoverItem {
                                decision,
                                id: item_id.clone(),
                                category: LeftoverCategory::Registry,
                                kind,
                                path: display,
                                size_bytes: 0,
                                confidence: finding.confidence,
                                score: finding.score,
                                selected_by_default: false,
                                reason: "Derin kayıt defteri bulgusu".into(),
                                match_detail: String::new(),
                                risk_flags: finding.risks.clone(),
                                registry: Some(meta),
                            });
                            plan_items.push((item_id, finding));
                        }
                        if !plan_items.is_empty() {
                            let mut plan = registry::plan::build_registry_plan(
                                random_id("rplan"),
                                current_sid.unwrap_or_default(),
                                registry::PlanSource::Leftovers,
                                req.program_name.clone(),
                                req.program_id.clone(),
                                req.publisher.clone(),
                                req.install_location.clone(),
                                binaries_before.clone(),
                                owner.as_ref().and_then(|o| o.snapshot.msi_product.clone()),
                                owner.as_ref().is_some_and(|o| o.program.windows_installer),
                                owner.is_some(),
                                owner
                                    .as_ref()
                                    .and_then(|o| o.snapshot.owner.as_ref())
                                    .and_then(|k| k.registration.clone()),
                                complete,
                                plan_items,
                            );
                            plan.is_system_component = is_sys_comp;
                            plan.uninstall_succeeded = owner.is_some();
                            plan.uninstall_absence_proven = uninstall_absence_proven;
                            plan.is_protected_launcher =
                                is_target_itself_launcher(&req.program_name, &req.program_id)
                                    .is_some();
                            built_registry_plan = Some(plan);
                        }
                    }
                }
            }
        } else {
            job.registry_tracker().set_state_stage(
                registry::RegistryProgressState::Cancelled,
                registry::RegistryProgressStage::Seed,
                None,
                None,
            );
            job.mark_provider_issue(Provider::Registry, Coverage::Cancelled, Issue::Cancelled);
        }
    }

    if job.cancelled() {
        items.clear();
        built_registry_plan = None;
        job.issue("Tarama iptal edildi")
    }
    enforce_default_selection_rules(&mut items);
    items.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });
    let registry_total = items
        .iter()
        .filter(|i| i.category == LeftoverCategory::Registry)
        .count();
    let total_bytes = evidence::unique_total_bytes(&items);

    LeftoverScanReport {
        issues: job.issues(),
        coverage: job.coverage(),
        registry_coverage,
        registry_total,
        registry_next_cursor: None,
        program_name: req.program_name,
        level: req.level,
        items,
        total_bytes,
        duration_ms: start.elapsed().as_millis() as u64,
        protected_publishers: protected_list.into_iter().take(12).collect(),
        registry_plan: built_registry_plan,
    }
}

/// Only a live preview can authorize a mutation. Reboot retries always rescan.
pub async fn clean_leftovers(req: LeftoverCleanRequest) -> LeftoverCleanReport {
    clean_with_job(req, Job::default()).await
}

pub async fn clean_with_job(req: LeftoverCleanRequest, job: Job) -> LeftoverCleanReport {
    job.phase("Hedefler doğrulanıyor");
    let _op_guard = crate::CriticalOpGuard::enter();
    let start = Instant::now();
    let program_name = req.program_name.clone();
    let expected_ids: Vec<String> = req.items.iter().map(|i| i.id.clone()).collect();
    let report = clean_verified(req, job).await;
    let success = report.is_completely_verified(&expected_ids);
    let _ = append_uninstall_history(UninstallHistoryEntry {
        id: random_id("lo_hist"),
        program_name: format!("Kalıntılar: {}", program_name),
        publisher: "SweeperWin".into(),
        version: "—".into(),
        mode: "leftovers".into(),
        bytes_freed: report.bytes_freed,
        leftovers_removed: report.deleted_count,
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        duration_ms: start.elapsed().as_millis() as u64,
        success,
    })
    .await;

    report
}

async fn clean_verified(req: LeftoverCleanRequest, job: Job) -> LeftoverCleanReport {
    clean_verified_with_excluded(req, job, None).await
}

async fn clean_verified_with_excluded(
    req: LeftoverCleanRequest,
    job: Job,
    excluded_override: Option<Vec<String>>,
) -> LeftoverCleanReport {
    let excluded = match excluded_override {
        Some(list) => deep::normalize_exclusions(&list),
        None => {
            let settings = crate::settings::load_settings().await;
            deep::excluded_paths(&settings)
        }
    };
    if req
        .items
        .iter()
        .any(|i| is_file_leftover_category(i.category))
        && !is_file_delete_mode_supported(req.delete_mode)
    {
        return rejected_clean_report_with(&req.items, job.cancelled(), |item| {
            let is_excluded = is_file_leftover_category(item.category)
                && is_path_conflicting_with_installed(
                    &normalize_lexical(Path::new(item.path.trim())),
                    &excluded,
                );
            if is_excluded {
                "Hariç tutulan hedef korundu"
            } else {
                "Geri Dönüşüm Kutusu'na taşıma desteklenmiyor"
            }
        });
    }
    let target_lock_key = format!(
        "{}|{}|{}",
        req.kind.to_ascii_lowercase(),
        req.program_id.to_ascii_lowercase(),
        req.program_name.to_ascii_lowercase()
    );
    let Some(_clean_guard) = jobs::TargetCleanGuard::try_acquire(&target_lock_key) else {
        return rejected_clean_report(
            &req.items,
            "Aynı hedef için başka bir temizlik sürüyor",
            job.cancelled(),
        );
    };
    let is_extension_clean = req.kind.trim().eq_ignore_ascii_case("extension");
    let allow_ext_id = if is_extension_clean {
        extract_extension_id(&req.program_id, "")
    } else {
        None
    };
    #[cfg(windows)]
    let extension_browser_running = if is_extension_clean {
        let inferred_browser = if !req.browser.trim().is_empty() {
            req.browser.trim().to_string()
        } else {
            let sample = req
                .items
                .first()
                .map(|i| i.path.to_lowercase())
                .unwrap_or_default();
            if sample.contains("firefox") {
                "Firefox".into()
            } else if sample.contains("edge") {
                "Edge".into()
            } else if sample.contains("brave") {
                "Brave".into()
            } else if sample.contains("opera") {
                "Opera".into()
            } else {
                "Chrome".into()
            }
        };
        crate::programs::is_browser_running(&inferred_browser).is_some()
    } else {
        false
    };
    #[cfg(not(windows))]
    let extension_browser_running = false;
    let mut reg_paths: Vec<String> = Vec::new();
    if req
        .items
        .iter()
        .any(|i| i.category == LeftoverCategory::Environment)
    {
        reg_paths.push(r"HKCU\Environment".to_string());
    }

    let (registry_backup_file, mut registry_backup_aborted) =
        if !job.cancelled() && !reg_paths.is_empty() {
            match export_registry_keys_snapshot(
                Some(format!("Kalıntı Yedeği: {}", req.program_name)),
                &reg_paths,
            )
            .await
            {
                Ok(snap) => (Some(snap.file_name), false),
                Err(_) => (None, true),
            }
        } else {
            (None, false)
        };

    let mut deleted_count = 0usize;
    let mut bytes_freed = 0u64;
    let scheduled_for_reboot = Vec::new();
    let mut failed_items = Vec::new();
    let mut registry_results: Vec<registry::RegistryItemResult> = Vec::new();
    let mut registry_backup_id: Option<String> = None;
    let mut plan_cancelled = false;
    let mut verification = Vec::with_capacity(req.items.len());
    let mut active = Vec::new();
    if !job.cancelled() && req.items.iter().any(|i| i.decision.selectable) {
        active = crate::programs::desktop_inventory(true)
            .await
            .unwrap_or_default();
        if !active.is_empty() {
            if req.kind == "uwp" {
                let apps = crate::programs::list_uwp_apps().await;
                if apps.is_empty() {
                    active.clear()
                } else {
                    active.extend(apps)
                }
            }
            if !active.is_empty() {
                active.extend(crate::programs::list_traced_programs().await)
            }
        }
    }
    let active = std::sync::Arc::new(active);
    let mut retry = false;
    job.phase("Temizleniyor");

    // Route selected Registry items exclusively through the verified server-side RegistryPlan.
    let reg_items: Vec<&LeftoverItem> = req
        .items
        .iter()
        .filter(|i| i.category == LeftoverCategory::Registry)
        .collect();
    if !reg_items.is_empty() {
        if let Some(mut plan) = req.registry_plan.clone() {
            let selected_ids: Vec<String> = reg_items.iter().map(|i| i.id.clone()).collect();
            // Acquire single-writer lock FIRST, then re-read fresh active inventory INSIDE the lock.
            let _writer_guard = registry::REGISTRY_WRITE_LOCK.lock().await;
            let fresh_inventory = crate::programs::desktop_inventory(true).await;
            let inventory_complete = fresh_inventory.is_some();
            let mut fresh_all = fresh_inventory.unwrap_or_default();
            if inventory_complete {
                if req.kind == "uwp" {
                    fresh_all.extend(crate::programs::list_uwp_apps().await);
                }
                for w in crate::programs::list_traced_programs().await {
                    fresh_all.push(InstalledProgram {
                        id: w.id,
                        name: w.name,
                        install_location: w.install_location,
                        kind: "watched".into(),
                        ..Default::default()
                    });
                }
            }
            let active_snaps: Vec<registry::plan::ActiveProgramSnapshot> = fresh_all
                .iter()
                .map(|p| registry::plan::ActiveProgramSnapshot {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    install_location: p.install_location.clone(),
                    display_icon: p.display_icon.clone(),
                    uninstall_string: p.uninstall_string.clone(),
                    registry_path: p.registry_path.clone(),
                    registry_view: p.registry_view.clone(),
                })
                .collect();
            let active_has_conflict =
                registry::plan::evaluate_active_conflicts(&plan, &active_snaps, inventory_complete);
            plan.inventory_complete = inventory_complete;
            plan.uninstall_absence_proven = registry::plan::prove_independent_absence(
                &plan.program_install_location,
                &plan.program_executables,
            );
            let tracker = job.registry_tracker();
            let cancel = job.cancel_flag();
            let exec_res = tokio::task::spawn_blocking(move || {
                let backend = registry::windows::WindowsRegistryBackend::new();
                let storage = registry::recovery::DiskBackupStorage::default_backups_dir();
                registry::plan::execute_registry_plan(
                    &backend,
                    &storage,
                    &plan,
                    &selected_ids,
                    active_has_conflict,
                    &tracker,
                    &cancel,
                )
            })
            .await;
            match exec_res {
                Ok(exec) => {
                    registry_backup_id = exec.backup_id;
                    registry_backup_aborted |= exec.backup_aborted;
                    plan_cancelled |= exec.cancelled;
                    let (reg_removed, reg_ver, reg_failed, reg_results) =
                        reconcile_registry_execution_results(&reg_items, exec.results);
                    deleted_count = deleted_count.saturating_add(reg_removed);
                    verification.extend(reg_ver);
                    failed_items.extend(reg_failed);
                    registry_results.extend(reg_results);
                }
                Err(_) => {
                    for it in &reg_items {
                        failed_items.push(it.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: it.id.clone(),
                            path: it.path.clone(),
                            status: LeftoverVerificationStatus::Kept,
                            detail: "Kayıt defteri yürütücüsü beklenmeden sonlandı".into(),
                        });
                    }
                }
            }
        } else {
            // CLI or legacy call without a verified server-side RegistryPlan: refuse writes.
            for it in &reg_items {
                failed_items.push(it.path.clone());
                verification.push(LeftoverVerificationItem {
                    item_id: it.id.clone(),
                    path: it.path.clone(),
                    status: LeftoverVerificationStatus::Kept,
                    detail: "Geçerli bir işlem planı olmadan kayıt defteri yazması engellendi"
                        .into(),
                });
                registry_results.push(registry::RegistryItemResult {
                    item_id: it.id.clone(),
                    operation: registry::RegistryOperation::ReportOnly,
                    stage: registry::RegistryProgressStage::Classify,
                    status: registry::RegistryItemStatus::Protected,
                    win32_code: None,
                    reason_code: "missing_registry_plan".to_string(),
                    backup_id: None,
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                });
            }
        }
    }

    for item in &req.items {
        if item.category == LeftoverCategory::Registry {
            continue;
        }
        let excluded_item =
            matches!(
                item.category,
                LeftoverCategory::FileSystem | LeftoverCategory::Shortcut
            ) && is_path_conflicting_with_installed(Path::new(&item.path), &excluded);
        let check = item.clone();
        let inventory = active.clone();
        let guard = job.clone();
        let owner = (
            req.program_id.clone(),
            req.program_name.clone(),
            req.kind.clone(),
        );
        let valid = job.step()
            && item.decision.selectable
            && !excluded_item
            && tokio::task::spawn_blocking(move || {
                policy::valid(&check, &owner, &inventory, &guard)
            })
            .await
            .unwrap_or(false);
        if !valid || job.cancelled() {
            let detail = if job.cancelled() {
                "İptal edildi"
            } else if excluded_item {
                "Hariç tutulan hedef korundu"
            } else {
                "Hedef değişti veya sahiplik doğrulanamadı"
            };
            failed_items.push(item.path.clone());
            verification.push(LeftoverVerificationItem {
                item_id: item.id.clone(),
                path: item.path.clone(),
                status: LeftoverVerificationStatus::Kept,
                detail: detail.into(),
            });
            continue;
        }
        match item.category {
            LeftoverCategory::FileSystem | LeftoverCategory::Shortcut => {
                if extension_browser_running {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Tarayıcı açık olduğu için eklenti verisi temizlenmedi; tarayıcıyı kapatıp tekrar deneyin".into(),
                    });
                    continue;
                }
                let raw_p = Path::new(item.path.trim());
                let lex_p = normalize_lexical(raw_p);
                if is_path_conflicting_with_installed(&lex_p, &excluded) {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Hariç tutulan bir yol veya üst klasörü korundu".into(),
                    });
                    continue;
                }
                if crate::programs::has_reparse_ancestor(&lex_p)
                    || crate::windows_system::is_path_reparse_or_offline(&lex_p)
                {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Symlink, junction veya çevrimdışı hedef korundu".into(),
                    });
                    continue;
                }
                let (clean_real, _) =
                    match crate::security::validate_and_canonicalize_destructive_path(
                        raw_p,
                        crate::security::DestructivePathCheck {
                            target_name: &req.program_name,
                            target_id: &req.program_id,
                            expect_dir: Some(item.kind == "directory"),
                            allow_prefetch_file: true,
                            allow_extension_id: allow_ext_id.as_deref(),
                        },
                    )
                    .await
                    {
                        Ok(v) => v,
                        Err(_) => {
                            failed_items.push(item.path.clone());
                            verification.push(LeftoverVerificationItem {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                status: LeftoverVerificationStatus::Kept,
                                detail: "Güvenlik engeli".into(),
                            });
                            continue;
                        }
                    };
                if is_path_conflicting_with_installed(&clean_real, &excluded) {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Hariç tutulan bir yol veya üst klasörü korundu".into(),
                    });
                    continue;
                }
                #[derive(Debug)]
                enum VerifiedDeleteError {
                    Cancelled,
                    RecycleBinUnsupported,
                    PathVerification(std::io::Error),
                    Permanent(policy::PermanentRemoveError),
                    WorkerJoin,
                }
                let candidate = item.clone();
                let guard = job.clone();
                let mode = req.delete_mode;
                let path = clean_real.clone();
                let removal = tokio::task::spawn_blocking(move || {
                    if guard.cancelled() {
                        return Err(VerifiedDeleteError::Cancelled);
                    }
                    #[cfg(windows)]
                    {
                        crate::windows_system::verify_same_verified_windows_target(
                            Path::new(&candidate.path),
                            &path,
                            candidate.kind == "directory",
                        )
                        .map_err(VerifiedDeleteError::PathVerification)?;
                    }
                    #[cfg(not(windows))]
                    {
                        if normalize_lexical(&path) != normalize_lexical(Path::new(&candidate.path))
                        {
                            return Err(VerifiedDeleteError::PathVerification(
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "Resolved path does not match candidate path",
                                ),
                            ));
                        }
                    }
                    match mode {
                        LeftoverDeleteMode::RecycleBin => {
                            // REVIEW #3: SHFileOperationW re-resolves by path without holding
                            // a write-locked handle across deletion, so it cannot guarantee
                            // TOCTOU-free identity/content/emptiness. Fail closed with Kept.
                            Err(VerifiedDeleteError::RecycleBinUnsupported)
                        }
                        LeftoverDeleteMode::Permanent => {
                            policy::remove_permanent(&candidate, &guard)
                                .map_err(VerifiedDeleteError::Permanent)
                        }
                    }
                })
                .await
                .unwrap_or(Err(VerifiedDeleteError::WorkerJoin));
                match removal {
                    Ok(()) => {
                        let real_exists = tokio::fs::try_exists(&clean_real).await;
                        let raw_exists = tokio::fs::try_exists(raw_p).await;
                        if matches!(real_exists, Ok(false)) && matches!(raw_exists, Ok(false)) {
                            deleted_count += 1;
                            bytes_freed = bytes_freed.saturating_add(item.size_bytes);
                            verification.push(LeftoverVerificationItem {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                status: LeftoverVerificationStatus::Removed,
                                detail: "Doğrulandı".into(),
                            });
                        } else {
                            let detail = match (real_exists, raw_exists) {
                                (Err(e), _) | (_, Err(e)) => match e.raw_os_error() {
                                    Some(code) => {
                                        format!("Silme doğrulanamadı (post_delete_verify, os_error={code})")
                                    }
                                    None => {
                                        format!("Silme doğrulanamadı (post_delete_verify: {e})")
                                    }
                                },
                                _ => "Silme doğrulanamadı (post_delete_verify)".into(),
                            };
                            failed_items.push(item.path.clone());
                            verification.push(LeftoverVerificationItem {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                status: LeftoverVerificationStatus::StillPresent,
                                detail,
                            });
                        }
                    }
                    Err(VerifiedDeleteError::Cancelled) => {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::Kept,
                            detail: "İptal edildi".into(),
                        });
                    }
                    Err(VerifiedDeleteError::RecycleBinUnsupported) => {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::Kept,
                            detail: "Geri Dönüşüm Kutusu işleminde nesne kilidi korunamadığı için hedef korundu".into(),
                        });
                    }
                    Err(VerifiedDeleteError::PathVerification(e)) => {
                        let detail = match e.raw_os_error() {
                            Some(code) => {
                                format!("Silme doğrulanamadı (path_verification, os_error={code})")
                            }
                            None => format!("Silme doğrulanamadı (path_verification: {e})"),
                        };
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail,
                        });
                    }
                    Err(VerifiedDeleteError::Permanent(
                        policy::PermanentRemoveError::HandleDelete(e),
                    )) => {
                        let detail = match e.raw_os_error() {
                            Some(code @ (32 | 33)) => {
                                retry |= req.schedule_locked_on_reboot;
                                format!("Dosya kilitli • yeniden tarayın (os_error={code})")
                            }
                            Some(5) => "Erişim reddedildi (os_error=5)".into(),
                            Some(code) => {
                                format!("Silme doğrulanamadı (handle_delete, os_error={code})")
                            }
                            None => format!("Silme doğrulanamadı (handle_delete: {e})"),
                        };
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail,
                        });
                    }
                    Err(VerifiedDeleteError::Permanent(stage_err)) => {
                        let stage = match stage_err {
                            policy::PermanentRemoveError::MissingProof => "missing_proof",
                            policy::PermanentRemoveError::StampMismatch => "stamp_mismatch",
                            policy::PermanentRemoveError::Cancelled => "cancelled",
                            policy::PermanentRemoveError::ReparseDetected => "reparse_detected",
                            policy::PermanentRemoveError::IdentityChanged => "identity_changed",
                            policy::PermanentRemoveError::HandleDelete(_) => "handle_delete",
                        };
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail: format!("Silme doğrulanamadı ({stage})"),
                        });
                    }
                    Err(VerifiedDeleteError::WorkerJoin) => {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail: "Silme doğrulanamadı (worker_join)".into(),
                        });
                    }
                }
            }
            LeftoverCategory::Firewall => {
                // Firewall rules are strictly report-only and never deleted.
                failed_items.push(item.path.clone());
                verification.push(LeftoverVerificationItem {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    status: LeftoverVerificationStatus::Kept,
                    detail: "Güvenlik duvarı kuralları yalnızca raporlanır".into(),
                });
            }
            LeftoverCategory::Registry => {
                // Direct legacy delete_registry_item_native is disabled per SPEC §3.
                // All Registry mutations must execute via a verified internal `RegistryPlan`
                // with transactional KTM commit and DPAPI backup verification.
                failed_items.push(item.path.clone());
                verification.push(LeftoverVerificationItem {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    status: LeftoverVerificationStatus::Kept,
                    detail: "Geçerli bir işlem planı olmadan kayıt defteri yazması engellendi"
                        .into(),
                });
            }
            LeftoverCategory::ScheduledTask => {
                #[cfg(windows)]
                {
                    let task_name = item.path.trim();
                    let schtasks_bin =
                        crate::windows_system::resolve_system32_binary("schtasks.exe");
                    let mut cmd = tokio::process::Command::new(schtasks_bin);
                    cmd.args(["/Delete", "/TN", task_name, "/F"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(true)
                        .creation_flags(CREATE_NO_WINDOW);
                    if matches!(tokio::time::timeout(std::time::Duration::from_secs(10), cmd.status()).await, Ok(Ok(s)) if s.success())
                    {
                        deleted_count += 1;
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::Removed,
                            detail: "Görev kaldırıldı".into(),
                        });
                    } else {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail: "Kaldırılamadı".into(),
                        });
                    }
                }
                #[cfg(not(windows))]
                {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Bu işlem bu platformda desteklenmiyor".into(),
                    });
                }
            }
            LeftoverCategory::Service => {
                let name = item.path.trim();
                let valid = !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.');
                if !valid {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Geçersiz servis adı".into(),
                    });
                    continue;
                }
                #[cfg(windows)]
                {
                    let sc_bin = crate::windows_system::resolve_system32_binary("sc.exe");
                    let mut stop = tokio::process::Command::new(&sc_bin);
                    stop.args(["stop", name])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(true)
                        .creation_flags(CREATE_NO_WINDOW);
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(8), stop.status())
                        .await;

                    if job.cancelled() || !policy::unchanged(item, &job) {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::Kept,
                            detail: "Silme durduruldu • servis durumu değişmiş olabilir".into(),
                        });
                        continue;
                    }
                    let mut del = tokio::process::Command::new(&sc_bin);
                    del.args(["delete", name])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .kill_on_drop(true)
                        .creation_flags(CREATE_NO_WINDOW);
                    if matches!(tokio::time::timeout(std::time::Duration::from_secs(8), del.status()).await, Ok(Ok(s)) if s.success())
                    {
                        deleted_count += 1;
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::Removed,
                            detail: "Servis silindi".into(),
                        });
                    } else {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail: "Silinemedi".into(),
                        });
                    }
                }
                #[cfg(not(windows))]
                {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Bu işlem bu platformda desteklenmiyor".into(),
                    });
                }
            }
            LeftoverCategory::Environment => {
                if registry_backup_aborted {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Yedekleme başarısız oldu, PATH değişikliği iptal edildi".into(),
                    });
                    continue;
                }
                #[cfg(windows)]
                {
                    let target = item.path.trim().to_string();
                    let expected = policy::expected(item);
                    let ok = tokio::task::spawn_blocking(move || {
                        remove_user_env_path_segment_native(&target, expected)
                    })
                    .await
                    .unwrap_or(false);
                    if ok {
                        deleted_count += 1;
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::Removed,
                            detail: "PATH güncellendi".into(),
                        });
                    } else {
                        failed_items.push(item.path.clone());
                        verification.push(LeftoverVerificationItem {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            status: LeftoverVerificationStatus::StillPresent,
                            detail: "Güncellenemedi".into(),
                        });
                    }
                }
                #[cfg(not(windows))]
                {
                    failed_items.push(item.path.clone());
                    verification.push(LeftoverVerificationItem {
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        status: LeftoverVerificationStatus::Kept,
                        detail: "Bu işlem bu platformda desteklenmiyor".into(),
                    });
                }
            }
        }
    }

    if retry && !job.cancelled() {
        if let Some(entry) = req.items.iter().find_map(policy::pending) {
            let _ = add_pending_scan(entry).await;
        }
    }
    LeftoverCleanReport {
        deleted_count,
        bytes_freed,
        scheduled_for_reboot,
        failed_items,
        registry_backup_file,
        registry_backup_aborted,
        registry_results,
        registry_backup_id,
        cancelled: job.cancelled() || plan_cancelled,
        verification,
    }
}

/// Persistent identity profile for a leftover scan scheduled to run after a system reboot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingLeftoverScan {
    #[serde(default)]
    pub snapshot: Option<identity::Snapshot>,
    pub id: String,
    #[serde(default)]
    pub program_id: String,
    pub program_name: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub install_location: String,
    #[serde(default)]
    pub uninstall_string: String,
    #[serde(default)]
    pub registry_path: String,
    #[serde(default = "default_desktop_kind")]
    pub kind: String,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub created_at: String,
}

fn default_desktop_kind() -> String {
    "desktop".to_string()
}

pub fn pending_scans_path() -> PathBuf {
    crate::windows_system::get_persistent_data_dir().join("pending_scans.json")
}

async fn write_pending_scans_atomic(path: &Path, data: Vec<u8>) -> crate::Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let path_for_write = path.to_path_buf();
    let tmp = tokio::task::spawn_blocking(move || -> std::io::Result<PathBuf> {
        use std::io::Write;
        let (tmp_path, mut file) =
            crate::windows_system::create_exclusive_temp_file(&path_for_write, "tmp.json")?;
        if let Err(err) = file.write_all(&data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(tmp_path)
    })
    .await
    .map_err(|e| crate::SweeperError::Io(std::io::Error::other(e.to_string())))??;
    if let Err(e) = crate::windows_system::rename_atomic_windows_safe(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    Ok(())
}

pub async fn list_pending_scans() -> Vec<PendingLeftoverScan> {
    let path = pending_scans_path();
    let Ok(raw) = tokio::fs::read_to_string(&path).await else {
        return Vec::new();
    };
    match serde_json::from_str::<Vec<PendingLeftoverScan>>(&raw) {
        Ok(list) => list,
        Err(_) => {
            crate::settings::backup_corrupt_file_sync(&path);
            let _ = write_pending_scans_atomic(&path, b"[]".to_vec()).await;
            Vec::new()
        }
    }
}

fn pending_scans_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub async fn add_pending_scan(
    mut entry: PendingLeftoverScan,
) -> crate::Result<Vec<PendingLeftoverScan>> {
    let _guard = pending_scans_lock().lock().await;
    if entry.program_name.trim().is_empty() {
        return Err(crate::SweeperError::InvalidInput(
            "Program name is required for pending scan.".into(),
        ));
    }
    entry.program_name = entry.program_name.trim().to_string();
    if entry.id.trim().is_empty() {
        entry.id = random_id("pscan");
    }
    if entry.created_at.trim().is_empty() {
        entry.created_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }
    if entry.kind.trim().is_empty() {
        entry.kind = default_desktop_kind();
    }

    let mut list = list_pending_scans().await;
    if entry.snapshot.is_none() {
        entry.snapshot = list
            .iter()
            .find(|p| {
                p.program_id == entry.program_id
                    && p.program_name == entry.program_name
                    && p.kind == entry.kind
                    && p.install_location == entry.install_location
            })
            .and_then(|p| p.snapshot.clone());
    }
    list.retain(|existing| {
        let same_id = existing.kind == entry.kind
            && existing.profile == entry.profile
            && existing.browser == entry.browser
            && existing
                .install_location
                .eq_ignore_ascii_case(&entry.install_location)
            && !entry.program_id.trim().is_empty()
            && !existing.program_id.trim().is_empty()
            && existing
                .program_id
                .eq_ignore_ascii_case(entry.program_id.trim());
        let same_name = existing
            .program_name
            .eq_ignore_ascii_case(entry.program_name.trim());
        !(same_id
            || (entry.program_id.is_empty()
                && existing.program_id.is_empty()
                && same_name
                && existing.install_location == entry.install_location))
    });
    list.insert(0, entry);
    list.truncate(50);

    let path = pending_scans_path();
    let data = serde_json::to_vec_pretty(&list)?;
    write_pending_scans_atomic(&path, data).await?;
    Ok(list)
}

pub async fn remove_pending_scan(id: &str) -> crate::Result<Vec<PendingLeftoverScan>> {
    let _guard = pending_scans_lock().lock().await;
    let target = id.trim();
    let mut list = list_pending_scans().await;
    list.retain(|item| item.id != target);

    let path = pending_scans_path();
    let data = serde_json::to_vec_pretty(&list)?;
    write_pending_scans_atomic(&path, data).await?;
    Ok(list)
}

#[cfg(all(test, windows))]
mod evidence_tests {
    use super::*;
    #[test]
    fn error_report_requires_a_real_path_boundary() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        for (folder, value) in [
            ("unrelated-name", r"AppPath=C:\Apps\Widget\bin\worker.exe"),
            ("Widget", r"AppPath=C:\Apps\Widget Pro\worker.exe"),
            ("Widget2", r"AppPath=C:\Apps\Widget\..\Other\worker.exe"),
            ("Widget3", r"OtherField=C:\Apps\Widget\worker.exe"),
        ] {
            let path = root.path().join(folder);
            std::fs::create_dir(&path)?;
            let data: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
            std::fs::write(path.join("Report.wer"), data)?;
        }
        let items = scan_error_reports(root.path(), r"c:\apps\widget", &mut HashSet::new());
        assert_eq!(items.len(), 1);
        assert!(items[0].path.contains("unrelated-name"));
        assert!(!items[0].selected_by_default);
        assert!(!owned_command(
            r#""C:\Other\run.exe" "C:\Apps\Widget\a.exe""#,
            r"c:\apps\widget"
        ));
        assert!(owned_command(
            r#""C:\Apps\Widget\bin\run.exe" /startup"#,
            r"c:\apps\widget"
        ));
        Ok(())
    }
}
