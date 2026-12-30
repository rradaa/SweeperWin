//! Shared domain models with exact JSON compatibility against `backend/types.ts`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunkCategoryId {
    WindowsTemp,
    UserTemp,
    BrowserCache,
    WindowsUpdate,
    PrefetchLogs,
    CrashDumps,
}

impl JunkCategoryId {
    pub const ALL: [JunkCategoryId; 6] = [
        Self::WindowsTemp,
        Self::UserTemp,
        Self::BrowserCache,
        Self::WindowsUpdate,
        Self::PrefetchLogs,
        Self::CrashDumps,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredAlgorithm {
    #[serde(rename = "zero_1pass")]
    Zero1Pass,
    #[serde(rename = "random_1pass")]
    Random1Pass,
    #[serde(rename = "dod_3pass")]
    Dod3Pass,
    #[serde(rename = "dod_7pass")]
    Dod7Pass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleCadence {
    Daily,
    Weekly,
    Monthly,
    OnIdle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguagePreference {
    Auto,
    En,
    Tr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedLanguage {
    En,
    Tr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[serde(
        rename = "siyah",
        alias = "dark",
        alias = "monochrome",
        alias = "system"
    )]
    Siyah,
    #[serde(rename = "mavi", alias = "blue")]
    Mavi,
    #[serde(rename = "beyaz", alias = "light")]
    Beyaz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccentTheme {
    Blue,
    Graphite,
    Pine,
    Copper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DensityMode {
    Comfortable,
    Compact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyLevel {
    Safe,
    Moderate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnvironmentMode {
    WindowsNative,
    WindowsSandbox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Manual,
    Background,
    Scheduled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportTrigger {
    Manual,
    Background,
    Scheduled,
    Shred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredSource {
    ShredQueue,
    ScanResult,
    UserPicked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckStatus {
    UpToDate,
    UpdateAvailable,
    Error,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateInstallPhase {
    Idle,
    Checking,
    Downloading,
    Verifying,
    Installing,
    Ready,
    Relaunching,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineProfileTier {
    Eco,
    Balanced,
    Performance,
}

/// Static definition of a Windows cleanup target directory.
#[derive(Debug, Clone)]
pub struct ScanTargetDefinition {
    pub id: JunkCategoryId,
    pub windows_path: &'static str,
    pub sandbox_rel_path: &'static str,
    pub safety_level: SafetyLevel,
    pub extensions: &'static [&'static str],
    pub allow_extensionless_in_native: bool,
    pub default_selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedFileRecord {
    pub id: String,
    pub category_id: JunkCategoryId,
    pub file_name: String,
    pub display_path: String,
    pub relative_path: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub age_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryScanSummary {
    pub id: JunkCategoryId,
    pub windows_path: String,
    pub safety_level: SafetyLevel,
    pub file_count: usize,
    pub total_bytes: u64,
    pub directories_traversed: usize,
    pub skipped_count: usize,
    pub default_selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanMetrics {
    pub duration_ms: u64,
    pub peak_rss_mb: f64,
    pub heap_delta_kb: u64,
    pub directories_traversed: usize,
    pub files_evaluated: usize,
    pub concurrency_limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepScanResult {
    pub scan_id: String,
    pub mode: ScanMode,
    pub started_at: String,
    pub completed_at: String,
    pub environment_mode: EnvironmentMode,
    pub total_bytes: u64,
    pub total_files: usize,
    pub categories: Vec<CategoryScanSummary>,
    pub files: Vec<ScannedFileRecord>,
    pub truncated: bool,
    pub metrics: ScanMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupCategoryResult {
    pub category_id: JunkCategoryId,
    pub files_deleted: usize,
    pub bytes_freed: u64,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupReport {
    pub id: String,
    pub timestamp: String,
    pub trigger: ReportTrigger,
    pub action_label: String,
    pub categories: Vec<CleanupCategoryResult>,
    pub total_files_removed: usize,
    pub total_bytes_freed: u64,
    pub errors_count: usize,
    pub duration_ms: u64,
    pub peak_rss_mb: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shred_algorithm: Option<ShredAlgorithm>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredQueueItem {
    pub id: String,
    pub file_name: String,
    pub display_path: String,
    pub relative_path: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub source: ShredSource,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub item_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredPassRecord {
    pub pass_number: usize,
    pub pattern_label: String,
    pub bytes_written: u64,
    pub duration_ms: u64,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredFileResult {
    pub file_name: String,
    pub display_path: String,
    pub size_bytes: u64,
    pub algorithm: ShredAlgorithm,
    pub passes: Vec<ShredPassRecord>,
    pub obfuscated_name: String,
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredJobResult {
    pub job_id: String,
    pub completed_at: String,
    pub algorithm: ShredAlgorithm,
    pub total_files_shredded: usize,
    pub total_bytes_destroyed: u64,
    pub duration_ms: u64,
    pub peak_rss_mb: f64,
    pub results: Vec<ShredFileResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupSchedule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub cadence: ScheduleCadence,
    pub time_of_day: String,
    pub day_of_week: u32,
    pub day_of_month: u32,
    pub categories: Vec<JunkCategoryId>,
    pub min_file_age_days: u32,
    pub use_secure_shred: bool,
    pub shred_algorithm: ShredAlgorithm,
    pub last_run_at: Option<String>,
    pub next_run_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackgroundScanConfig {
    pub enabled: bool,
    pub interval_minutes: u32,
    pub alert_threshold_mb: u32,
    pub auto_clean_safe_categories: bool,
    pub low_priority_yield: bool,
    pub last_scan_at: Option<String>,
    pub last_reclaimable_bytes: u64,
    pub last_files_found: usize,
    pub last_duration_ms: u64,
    pub next_scan_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdaterConfig {
    pub current_version: String,
    pub github_owner: String,
    pub github_repo: String,
    pub auto_check_on_startup: bool,
    pub include_prereleases: bool,
    pub last_checked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAssetInfo {
    pub name: String,
    pub size_bytes: u64,
    pub download_url: String,
    pub content_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub status: UpdateCheckStatus,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_name: Option<String>,
    pub published_at: Option<String>,
    pub release_notes: Option<String>,
    pub download_url: Option<String>,
    pub asset: Option<UpdateAssetInfo>,
    pub checked_at: String,
    pub repository: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInstallStatus {
    pub phase: UpdateInstallPhase,
    pub version: Option<String>,
    pub asset_name: Option<String>,
    pub progress_percent: u8,
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub sha256: Option<String>,
    pub saved_file_name: Option<String>,
    pub download_url: Option<String>,
    pub auto_launched: bool,
    pub message: Option<String>,
    pub error: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSettings {
    pub concurrency_limit: usize,
    pub shred_chunk_size_kb: u16,
    pub min_file_age_days: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_tuned: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_tier: Option<EngineProfileTier>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPreferences {
    pub language: LanguagePreference,
    pub theme: ThemeMode,
    pub accent: AccentTheme,
    pub density: DensityMode,
    pub selected_categories: Vec<JunkCategoryId>,
    #[serde(default = "default_true")]
    pub auto_scan_leftovers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingState {
    pub completed: bool,
    pub completed_at: Option<String>,
    pub legal_accepted: bool,
    pub legal_accepted_at: Option<String>,
    pub legal_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupConfig {
    pub pre_clean_registry_backup: bool,
    pub auto_restore_point: bool,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            pre_clean_registry_backup: true,
            auto_restore_point: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStateStore {
    pub schema_version: u32,
    pub onboarding: OnboardingState,
    pub preferences: UserPreferences,
    pub engine: EngineSettings,
    pub background_scan: BackgroundScanConfig,
    pub updater: UpdaterConfig,
    #[serde(default)]
    pub backup_config: BackupConfig,
    pub schedules: Vec<CleanupSchedule>,
    pub reports: Vec<CleanupReport>,
    pub last_scan_snapshot: Option<DeepScanResult>,
}
