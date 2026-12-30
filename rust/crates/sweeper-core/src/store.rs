//! Persistent, update-safe atomic JSON configuration store (`config.json`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::error::{Result, SweeperError};
use crate::schedule::{compute_next_run, ScheduleTimeInput};
use crate::types::{
    AccentTheme, AppStateStore, BackgroundScanConfig, BackupConfig, CleanupReport, CleanupSchedule,
    DeepScanResult, DensityMode, EngineSettings, EnvironmentMode, JunkCategoryId,
    LanguagePreference, OnboardingState, ReportTrigger, ScheduleCadence, ShredAlgorithm, ThemeMode,
    UpdaterConfig, UserPreferences,
};
use crate::windows_system::{
    create_exclusive_temp_file, detect_auto_engine_profile, get_environment_mode,
    get_persistent_data_dir, has_reparse_ancestor_or_file, log_local_error,
    rename_atomic_windows_safe,
};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const LEGAL_VERSION: &str = "1.0";
pub const SCHEMA_VERSION: u32 = 3;
pub const OFFICIAL_GITHUB_OWNER: &str = "rradaa";
pub const OFFICIAL_GITHUB_REPO: &str = "SweeperWin";
pub const MAX_REPORTS: usize = 500;

pub const DEFAULT_SELECTED_CATEGORIES: &[JunkCategoryId] = &[
    JunkCategoryId::WindowsTemp,
    JunkCategoryId::UserTemp,
    JunkCategoryId::BrowserCache,
    JunkCategoryId::WindowsUpdate,
    JunkCategoryId::CrashDumps,
];

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialAppState {
    schema_version: Option<u32>,
    onboarding: Option<PartialOnboarding>,
    preferences: Option<PartialPreferences>,
    engine: Option<PartialEngine>,
    background_scan: Option<serde_json::Value>,
    updater: Option<PartialUpdater>,
    backup_config: Option<serde_json::Value>,
    schedules: Option<Vec<serde_json::Value>>,
    reports: Option<Vec<serde_json::Value>>,
    last_scan_snapshot: Option<serde_json::Value>,
}

/// Parses a `Vec<serde_json::Value>` tolerantly per-entry, retaining valid items
/// and logging skipped corrupt entries via `log_local_error` instead of discarding all items.
pub fn parse_tolerant_json_values<T: serde::de::DeserializeOwned>(
    values: Vec<serde_json::Value>,
    source_label: &str,
) -> (Vec<T>, usize) {
    let mut out = Vec::with_capacity(values.len());
    let mut skipped = 0usize;
    for val in values {
        match serde_json::from_value::<T>(val) {
            Ok(item) => out.push(item),
            Err(err) => {
                skipped += 1;
                log_local_error(source_label, &format!("Bozuk JSON kaydı atlandı: {err}"));
            }
        }
    }
    if skipped > 0 {
        log_local_error(
            source_label,
            &format!("Toplam {skipped} bozuk öğe atlandı; geçerli kayıtlar korundu."),
        );
    }
    (out, skipped)
}

/// Parses a raw JSON array string tolerantly per-entry, returning `None` only if the
/// top-level JSON is not a valid JSON array.
pub fn parse_tolerant_json_array<T: serde::de::DeserializeOwned>(
    raw: &str,
    source_label: &str,
) -> Option<Vec<T>> {
    let values = serde_json::from_str::<Vec<serde_json::Value>>(raw).ok()?;
    let (items, _) = parse_tolerant_json_values(values, source_label);
    Some(items)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialOnboarding {
    completed: Option<bool>,
    completed_at: Option<String>,
    legal_accepted: Option<bool>,
    legal_accepted_at: Option<String>,
    legal_version: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialPreferences {
    language: Option<LanguagePreference>,
    theme: Option<ThemeMode>,
    accent: Option<AccentTheme>,
    density: Option<DensityMode>,
    selected_categories: Option<Vec<JunkCategoryId>>,
    auto_scan_leftovers: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialEngine {
    min_file_age_days: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartialUpdater {
    current_version: Option<String>,
    github_owner: Option<String>,
    github_repo: Option<String>,
    auto_check_on_startup: Option<bool>,
    include_prereleases: Option<bool>,
    last_checked_at: Option<String>,
}

#[derive(Debug, Default)]
pub struct PreferencesPatch {
    pub language: Option<LanguagePreference>,
    pub theme: Option<ThemeMode>,
    pub accent: Option<AccentTheme>,
    pub density: Option<DensityMode>,
    pub selected_categories: Option<Vec<JunkCategoryId>>,
    pub auto_scan_leftovers: Option<bool>,
}

#[derive(Debug, Default)]
pub struct OnboardingPatch {
    pub completed: Option<bool>,
    pub completed_at: Option<Option<String>>,
    pub legal_accepted: Option<bool>,
    pub legal_accepted_at: Option<Option<String>>,
    pub legal_version: Option<String>,
}

#[derive(Debug, Default)]
pub struct EnginePatch {
    pub concurrency_limit: Option<usize>,
    pub shred_chunk_size_kb: Option<u16>,
    pub min_file_age_days: Option<u32>,
    pub auto_tuned: Option<bool>,
    pub profile_tier: Option<crate::types::EngineProfileTier>,
}

#[derive(Debug, Default)]
pub struct BackgroundScanPatch {
    pub enabled: Option<bool>,
    pub interval_minutes: Option<u32>,
    pub alert_threshold_mb: Option<u32>,
    pub auto_clean_safe_categories: Option<bool>,
    pub low_priority_yield: Option<bool>,
    pub last_scan_at: Option<Option<String>>,
    pub last_reclaimable_bytes: Option<u64>,
    pub last_files_found: Option<usize>,
    pub last_duration_ms: Option<u64>,
    pub next_scan_at: Option<Option<String>>,
}

#[derive(Debug, Default)]
pub struct UpdaterPatch {
    pub github_owner: Option<String>,
    pub github_repo: Option<String>,
    pub auto_check_on_startup: Option<bool>,
    pub include_prereleases: Option<bool>,
    pub last_checked_at: Option<Option<String>>,
}

pub fn get_config_file_path() -> PathBuf {
    get_persistent_data_dir().join("config.json")
}

pub fn get_display_config_path() -> &'static str {
    if cfg!(windows) {
        r"%APPDATA%\SweeperWin\config.json"
    } else if cfg!(target_os = "macos") {
        "~/Library/Application Support/SweeperWin/config.json"
    } else {
        "~/.config/SweeperWin/config.json"
    }
}

fn create_initial_state() -> AppStateStore {
    let now = Utc::now();
    let is_native = get_environment_mode() == EnvironmentMode::WindowsNative;
    let two_days_ago =
        (now - Duration::days(2)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let five_days_ago =
        (now - Duration::days(5)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let now_iso = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let default_schedules = vec![
        CleanupSchedule {
            id: "sched_weekly_temp".into(),
            name: "Haftalık Sistem ve Geçici Dosya Taraması".into(),
            enabled: true,
            cadence: ScheduleCadence::Weekly,
            time_of_day: "03:00".into(),
            day_of_week: 0,
            day_of_month: 1,
            categories: vec![
                JunkCategoryId::WindowsTemp,
                JunkCategoryId::UserTemp,
                JunkCategoryId::CrashDumps,
            ],
            min_file_age_days: 7,
            use_secure_shred: false,
            shred_algorithm: ShredAlgorithm::Zero1Pass,
            last_run_at: if is_native {
                None
            } else {
                Some(two_days_ago.clone())
            },
            next_run_at: compute_next_run(
                ScheduleTimeInput {
                    cadence: ScheduleCadence::Weekly,
                    time_of_day: "03:00",
                    day_of_week: 0,
                    day_of_month: 1,
                },
                now,
            ),
            created_at: if is_native {
                now_iso.clone()
            } else {
                five_days_ago.clone()
            },
        },
        CleanupSchedule {
            id: "sched_daily_browser".into(),
            name: "Günlük Tarayıcı Önbellek Temizliği".into(),
            enabled: false,
            cadence: ScheduleCadence::Daily,
            time_of_day: "22:30".into(),
            day_of_week: 1,
            day_of_month: 1,
            categories: vec![JunkCategoryId::BrowserCache],
            min_file_age_days: 3,
            use_secure_shred: true,
            shred_algorithm: ShredAlgorithm::Dod3Pass,
            last_run_at: None,
            next_run_at: compute_next_run(
                ScheduleTimeInput {
                    cadence: ScheduleCadence::Daily,
                    time_of_day: "22:30",
                    day_of_week: 1,
                    day_of_month: 1,
                },
                now,
            ),
            created_at: if is_native {
                now_iso
            } else {
                five_days_ago.clone()
            },
        },
    ];

    let seed_reports = if is_native {
        Vec::new()
    } else {
        vec![
            CleanupReport {
                id: "rep_initial_01".into(),
                timestamp: two_days_ago,
                trigger: ReportTrigger::Scheduled,
                action_label: "Haftalık Sistem ve Geçici Dosya Taraması".into(),
                categories: vec![
                    crate::types::CleanupCategoryResult {
                        category_id: JunkCategoryId::WindowsTemp,
                        files_deleted: 14,
                        bytes_freed: 18_420_000,
                        errors: 0,
                    },
                    crate::types::CleanupCategoryResult {
                        category_id: JunkCategoryId::UserTemp,
                        files_deleted: 23,
                        bytes_freed: 42_680_000,
                        errors: 0,
                    },
                    crate::types::CleanupCategoryResult {
                        category_id: JunkCategoryId::CrashDumps,
                        files_deleted: 3,
                        bytes_freed: 14_250_000,
                        errors: 0,
                    },
                ],
                total_files_removed: 40,
                total_bytes_freed: 75_350_000,
                errors_count: 0,
                duration_ms: 38,
                peak_rss_mb: 44.2,
                shred_algorithm: None,
            },
            CleanupReport {
                id: "rep_initial_02".into(),
                timestamp: five_days_ago,
                trigger: ReportTrigger::Manual,
                action_label: "Manuel Derin Temizlik".into(),
                categories: vec![
                    crate::types::CleanupCategoryResult {
                        category_id: JunkCategoryId::WindowsUpdate,
                        files_deleted: 6,
                        bytes_freed: 112_400_000,
                        errors: 0,
                    },
                    crate::types::CleanupCategoryResult {
                        category_id: JunkCategoryId::BrowserCache,
                        files_deleted: 58,
                        bytes_freed: 64_180_000,
                        errors: 0,
                    },
                ],
                total_files_removed: 64,
                total_bytes_freed: 176_580_000,
                errors_count: 0,
                duration_ms: 52,
                peak_rss_mb: 46.8,
                shred_algorithm: None,
            },
        ]
    };

    let auto_profile = detect_auto_engine_profile();

    AppStateStore {
        schema_version: SCHEMA_VERSION,
        onboarding: OnboardingState {
            completed: false,
            completed_at: None,
            legal_accepted: false,
            legal_accepted_at: None,
            legal_version: LEGAL_VERSION.into(),
        },
        preferences: UserPreferences {
            language: LanguagePreference::Auto,
            theme: ThemeMode::Siyah,
            accent: AccentTheme::Blue,
            density: DensityMode::Comfortable,
            selected_categories: DEFAULT_SELECTED_CATEGORIES.to_vec(),
            auto_scan_leftovers: true,
        },
        engine: EngineSettings {
            concurrency_limit: auto_profile.concurrency_limit,
            shred_chunk_size_kb: auto_profile.shred_chunk_size_kb,
            min_file_age_days: 0,
            auto_tuned: Some(true),
            profile_tier: Some(auto_profile.profile_tier),
        },
        background_scan: BackgroundScanConfig {
            enabled: true,
            interval_minutes: 30,
            alert_threshold_mb: 25,
            auto_clean_safe_categories: false,
            low_priority_yield: true,
            last_scan_at: None,
            last_reclaimable_bytes: 0,
            last_files_found: 0,
            last_duration_ms: 0,
            next_scan_at: Some(
                (now + Duration::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            ),
        },
        updater: UpdaterConfig {
            current_version: APP_VERSION.into(),
            github_owner: OFFICIAL_GITHUB_OWNER.into(),
            github_repo: OFFICIAL_GITHUB_REPO.into(),
            auto_check_on_startup: false,
            include_prereleases: false,
            last_checked_at: None,
        },
        backup_config: BackupConfig::default(),
        schedules: default_schedules,
        reports: seed_reports,
        last_scan_snapshot: None,
    }
}

fn parse_partial_app_state_tolerant(raw: &str) -> Option<PartialAppState> {
    if let Ok(parsed) = serde_json::from_str::<PartialAppState>(raw) {
        return Some(parsed);
    }
    let obj = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw).ok()?;
    log_local_error(
        "store",
        "config.json kısmi alan hatası tespit edildi; geçerli bölümler kurtarılıyor.",
    );

    fn parse_field<T: serde::de::DeserializeOwned>(
        obj: &serde_json::Map<String, serde_json::Value>,
        key: &str,
    ) -> Option<T> {
        let val = obj.get(key)?;
        if val.is_null() {
            return None;
        }
        match serde_json::from_value::<T>(val.clone()) {
            Ok(v) => Some(v),
            Err(err) => {
                log_local_error(
                    "store",
                    &format!("config.json '{key}' bölümü atlandı: {err}"),
                );
                None
            }
        }
    }

    Some(PartialAppState {
        schema_version: parse_field(&obj, "schemaVersion"),
        onboarding: parse_field(&obj, "onboarding"),
        preferences: parse_field(&obj, "preferences"),
        engine: parse_field(&obj, "engine"),
        background_scan: obj.get("backgroundScan").cloned(),
        updater: parse_field(&obj, "updater"),
        backup_config: obj.get("backupConfig").cloned(),
        schedules: parse_field(&obj, "schedules"),
        reports: parse_field(&obj, "reports"),
        last_scan_snapshot: obj.get("lastScanSnapshot").cloned(),
    })
}

fn hydrate_and_migrate(parsed: PartialAppState) -> (AppStateStore, bool) {
    let defaults = create_initial_state();
    let auto_profile = detect_auto_engine_profile();

    let parsed_owner = parsed
        .updater
        .as_ref()
        .and_then(|u| u.github_owner.as_deref());
    let parsed_repo = parsed
        .updater
        .as_ref()
        .and_then(|u| u.github_repo.as_deref());
    let repo_differs_from_official =
        parsed_owner != Some(OFFICIAL_GITHUB_OWNER) || parsed_repo != Some(OFFICIAL_GITHUB_REPO);

    let mut needs_save = parsed.schema_version != Some(SCHEMA_VERSION)
        || parsed
            .updater
            .as_ref()
            .and_then(|u| u.current_version.as_deref())
            != Some(APP_VERSION)
        || repo_differs_from_official;

    let onboarding = match parsed.onboarding {
        Some(o) => OnboardingState {
            completed: o.completed.unwrap_or(defaults.onboarding.completed),
            completed_at: o.completed_at,
            legal_accepted: o
                .legal_accepted
                .unwrap_or(defaults.onboarding.legal_accepted),
            legal_accepted_at: o.legal_accepted_at,
            legal_version: o.legal_version.unwrap_or_else(|| LEGAL_VERSION.into()),
        },
        None => defaults.onboarding,
    };

    let preferences = match parsed.preferences {
        Some(p) => UserPreferences {
            language: p.language.unwrap_or(defaults.preferences.language),
            theme: p.theme.unwrap_or(defaults.preferences.theme),
            accent: p.accent.unwrap_or(defaults.preferences.accent),
            density: p.density.unwrap_or(defaults.preferences.density),
            selected_categories: p
                .selected_categories
                .unwrap_or_else(|| DEFAULT_SELECTED_CATEGORIES.to_vec()),
            auto_scan_leftovers: p.auto_scan_leftovers.unwrap_or(true),
        },
        None => defaults.preferences,
    };

    let min_age = parsed
        .engine
        .and_then(|e| e.min_file_age_days)
        .filter(|v| v.is_finite())
        .map(|v| (v.floor() as i64).clamp(0, 365) as u32)
        .unwrap_or(0);

    let engine = EngineSettings {
        concurrency_limit: auto_profile.concurrency_limit,
        shred_chunk_size_kb: auto_profile.shred_chunk_size_kb,
        min_file_age_days: min_age,
        auto_tuned: Some(true),
        profile_tier: Some(auto_profile.profile_tier),
    };

    let updater = match parsed.updater {
        Some(u) => UpdaterConfig {
            current_version: APP_VERSION.into(),
            github_owner: OFFICIAL_GITHUB_OWNER.into(),
            github_repo: OFFICIAL_GITHUB_REPO.into(),
            auto_check_on_startup: u
                .auto_check_on_startup
                .unwrap_or(defaults.updater.auto_check_on_startup),
            include_prereleases: u
                .include_prereleases
                .unwrap_or(defaults.updater.include_prereleases),
            last_checked_at: u.last_checked_at,
        },
        None => defaults.updater,
    };

    let background_scan = match parsed.background_scan {
        Some(v) if !v.is_null() => match serde_json::from_value::<BackgroundScanConfig>(v) {
            Ok(bg) => bg,
            Err(err) => {
                log_local_error("store", &format!("backgroundScan okunamadı: {err}"));
                needs_save = true;
                defaults.background_scan
            }
        },
        _ => defaults.background_scan,
    };

    let backup_config = match parsed.backup_config {
        Some(v) if !v.is_null() => match serde_json::from_value::<BackupConfig>(v) {
            Ok(bc) => bc,
            Err(err) => {
                log_local_error("store", &format!("backupConfig okunamadı: {err}"));
                needs_save = true;
                defaults.backup_config
            }
        },
        _ => defaults.backup_config,
    };

    let schedules = match parsed.schedules {
        Some(vals) => {
            let (items, skipped) =
                parse_tolerant_json_values::<CleanupSchedule>(vals, "config.schedules");
            if skipped > 0 {
                needs_save = true;
            }
            items
        }
        None => defaults.schedules,
    };

    let reports = match parsed.reports {
        Some(vals) => {
            let (items, skipped) =
                parse_tolerant_json_values::<CleanupReport>(vals, "config.reports");
            if skipped > 0 {
                needs_save = true;
            }
            items.into_iter().take(MAX_REPORTS).collect()
        }
        None => defaults.reports.into_iter().take(MAX_REPORTS).collect(),
    };

    let last_scan_snapshot = match parsed.last_scan_snapshot {
        Some(v) if !v.is_null() => match serde_json::from_value::<DeepScanResult>(v) {
            Ok(snap) => Some(snap),
            Err(err) => {
                log_local_error("store", &format!("lastScanSnapshot atlandı: {err}"));
                needs_save = true;
                None
            }
        },
        _ => None,
    };

    let state = AppStateStore {
        schema_version: SCHEMA_VERSION,
        onboarding,
        preferences,
        engine,
        background_scan,
        updater,
        backup_config,
        schedules,
        reports,
        last_scan_snapshot,
    };

    (state, needs_save)
}

async fn write_bytes_atomic_safe(target: &Path, bytes: Vec<u8>) -> Result<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if has_reparse_ancestor_or_file(parent) {
                return Err(SweeperError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Hedef dizinde sembolik bağlantı veya reparse noktası tespit edildi.",
                )));
            }
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    if has_reparse_ancestor_or_file(target) {
        return Err(SweeperError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Hedef dosyada sembolik bağlantı veya reparse noktası tespit edildi.",
        )));
    }

    let target_owned = target.to_path_buf();
    let (temp_file, std_file) =
        tokio::task::spawn_blocking(move || create_exclusive_temp_file(&target_owned, "tmp"))
            .await
            .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;

    let write_result: Result<()> = async {
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::File::from_std(std_file);
        file.write_all(&bytes).await?;
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        rename_atomic_windows_safe(&temp_file, target).await?;
        Ok(())
    }
    .await;
    if let Err(err) = write_result {
        let _ = tokio::fs::remove_file(&temp_file).await;
        return Err(err);
    }
    Ok(())
}

/// Thread-safe, atomic JSON state store.
pub struct AppStore {
    config_file: PathBuf,
    inner: Mutex<Option<Arc<AppStateStore>>>,
}

impl AppStore {
    pub fn new(config_file: PathBuf) -> Self {
        Self {
            config_file,
            inner: Mutex::new(None),
        }
    }

    pub fn open_default() -> Self {
        Self::new(get_config_file_path())
    }

    pub fn config_file(&self) -> &std::path::Path {
        &self.config_file
    }

    async fn persist_locked(&self, state: &AppStateStore) -> Result<()> {
        let json = serde_json::to_vec_pretty(state)?;
        write_bytes_atomic_safe(&self.config_file, json).await
    }

    async fn load_or_init_locked<'a>(
        &self,
        guard: &'a mut Option<Arc<AppStateStore>>,
    ) -> Result<&'a mut Arc<AppStateStore>> {
        if guard.is_none() {
            let loaded = match tokio::fs::read(&self.config_file).await {
                Ok(bytes) => {
                    let parsed_opt = String::from_utf8(bytes)
                        .ok()
                        .and_then(|raw| parse_partial_app_state_tolerant(&raw));
                    if let Some(parsed) = parsed_opt {
                        let (migrated, needs_save) = hydrate_and_migrate(parsed);
                        if needs_save {
                            self.persist_locked(&migrated).await?;
                        }
                        migrated
                    } else {
                        let corrupt_path = self.config_file.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            crate::settings::backup_corrupt_file_sync(&corrupt_path);
                        })
                        .await;
                        let fresh = create_initial_state();
                        self.persist_locked(&fresh).await?;
                        fresh
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let fresh = create_initial_state();
                    self.persist_locked(&fresh).await?;
                    fresh
                }
                Err(err) => return Err(err.into()),
            };
            *guard = Some(Arc::new(loaded));
        }

        // Safe because we just populated `guard` above if it was None.
        match guard.as_mut() {
            Some(state) => Ok(state),
            None => unreachable!("state initialized immediately above"),
        }
    }

    pub async fn load_state(&self) -> Result<AppStateStore> {
        Ok(self.shared_state().await?.as_ref().clone())
    }

    /// Readers keep a consistent snapshot after releasing the store lock.
    /// Writers publish a replacement only after persistence succeeds.
    pub async fn shared_state(&self) -> Result<Arc<AppStateStore>> {
        let mut guard = self.inner.lock().await;
        Ok(self.load_or_init_locked(&mut guard).await?.clone())
    }

    pub async fn update_onboarding(&self, patch: OnboardingPatch) -> Result<OnboardingState> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        if let Some(v) = patch.completed {
            next.onboarding.completed = v;
        }
        if let Some(v) = patch.completed_at {
            next.onboarding.completed_at = v;
        }
        if let Some(v) = patch.legal_accepted {
            next.onboarding.legal_accepted = v;
        }
        if let Some(v) = patch.legal_accepted_at {
            next.onboarding.legal_accepted_at = v;
        }
        if let Some(v) = patch.legal_version {
            next.onboarding.legal_version = v;
        }
        let cloned = next.onboarding.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn update_preferences(&self, patch: PreferencesPatch) -> Result<UserPreferences> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        if let Some(v) = patch.language {
            next.preferences.language = v;
        }
        if let Some(v) = patch.theme {
            next.preferences.theme = v;
        }
        if let Some(v) = patch.accent {
            next.preferences.accent = v;
        }
        if let Some(v) = patch.density {
            next.preferences.density = v;
        }
        if let Some(v) = patch.selected_categories {
            next.preferences.selected_categories = v;
        }
        if let Some(v) = patch.auto_scan_leftovers {
            next.preferences.auto_scan_leftovers = v;
        }
        let cloned = next.preferences.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn update_engine(&self, patch: EnginePatch) -> Result<EngineSettings> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        if let Some(v) = patch.concurrency_limit {
            next.engine.concurrency_limit = v;
        }
        if let Some(v) = patch.shred_chunk_size_kb {
            next.engine.shred_chunk_size_kb = v;
        }
        if let Some(v) = patch.min_file_age_days {
            next.engine.min_file_age_days = v;
        }
        if let Some(v) = patch.auto_tuned {
            next.engine.auto_tuned = Some(v);
        }
        if let Some(v) = patch.profile_tier {
            next.engine.profile_tier = Some(v);
        }
        let cloned = next.engine.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn update_background_scan(
        &self,
        patch: BackgroundScanPatch,
    ) -> Result<BackgroundScanConfig> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        apply_background_patch(&mut next.background_scan, patch);
        let cloned = next.background_scan.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn save_scan_snapshot_and_background(
        &self,
        snapshot_val: Option<DeepScanResult>,
        patch: BackgroundScanPatch,
    ) -> Result<BackgroundScanConfig> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        next.last_scan_snapshot = snapshot_val;
        apply_background_patch(&mut next.background_scan, patch);
        let cloned = next.background_scan.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn update_updater(&self, patch: UpdaterPatch) -> Result<UpdaterConfig> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        let _ = patch.github_owner;
        let _ = patch.github_repo;
        next.updater.github_owner = OFFICIAL_GITHUB_OWNER.into();
        next.updater.github_repo = OFFICIAL_GITHUB_REPO.into();
        if let Some(v) = patch.auto_check_on_startup {
            next.updater.auto_check_on_startup = v;
        }
        if let Some(v) = patch.include_prereleases {
            next.updater.include_prereleases = v;
        }
        if let Some(v) = patch.last_checked_at {
            next.updater.last_checked_at = v;
        }
        next.updater.current_version = APP_VERSION.into();
        let cloned = next.updater.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn update_backup_config(
        &self,
        pre_clean_registry_backup: Option<bool>,
        auto_restore_point: Option<bool>,
    ) -> Result<BackupConfig> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        if let Some(v) = pre_clean_registry_backup {
            next.backup_config.pre_clean_registry_backup = v;
        }
        if let Some(v) = auto_restore_point {
            next.backup_config.auto_restore_point = v;
        }
        let cloned = next.backup_config.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn append_report(&self, report: CleanupReport) -> Result<Vec<CleanupReport>> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        next.reports.insert(0, report);
        next.reports.truncate(MAX_REPORTS);
        let cloned = next.reports.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn clear_reports(&self) -> Result<()> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        next.reports.clear();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);

        let sibling_hist = self
            .config_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("uninstall_history.json"));
        let default_hist = get_persistent_data_dir().join("uninstall_history.json");

        if let Some(hist_path) = sibling_hist {
            if tokio::fs::symlink_metadata(&hist_path).await.is_ok() || hist_path == default_hist {
                write_bytes_atomic_safe(&hist_path, b"[]".to_vec()).await?;
            }
        }
        Ok(())
    }

    pub async fn save_schedules(
        &self,
        schedules: Vec<CleanupSchedule>,
    ) -> Result<Vec<CleanupSchedule>> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        next.schedules = schedules;
        let cloned = next.schedules.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }

    pub async fn update_schedules<F, R>(&self, f: F) -> Result<(R, Vec<CleanupSchedule>)>
    where
        F: FnOnce(&mut Vec<CleanupSchedule>) -> R,
    {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        let result = f(&mut next.schedules);
        let cloned = next.schedules.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok((result, cloned))
    }

    pub async fn save_last_scan_snapshot(
        &self,
        snapshot_val: Option<DeepScanResult>,
    ) -> Result<Option<DeepScanResult>> {
        let mut guard = self.inner.lock().await;
        let state = self.load_or_init_locked(&mut guard).await?;
        let mut next = state.as_ref().clone();
        next.last_scan_snapshot = snapshot_val;
        let cloned = next.last_scan_snapshot.clone();
        self.persist_locked(&next).await?;
        *state = Arc::new(next);
        Ok(cloned)
    }
}

fn apply_background_patch(bg: &mut BackgroundScanConfig, patch: BackgroundScanPatch) {
    if let Some(v) = patch.enabled {
        bg.enabled = v;
    }
    if let Some(v) = patch.interval_minutes {
        bg.interval_minutes = v;
    }
    if let Some(v) = patch.alert_threshold_mb {
        bg.alert_threshold_mb = v;
    }
    if let Some(v) = patch.auto_clean_safe_categories {
        bg.auto_clean_safe_categories = v;
    }
    if let Some(v) = patch.low_priority_yield {
        bg.low_priority_yield = v;
    }
    if let Some(v) = patch.last_scan_at {
        bg.last_scan_at = v;
    }
    if let Some(v) = patch.last_reclaimable_bytes {
        bg.last_reclaimable_bytes = v;
    }
    if let Some(v) = patch.last_files_found {
        bg.last_files_found = v;
    }
    if let Some(v) = patch.last_duration_ms {
        bg.last_duration_ms = v;
    }
    if let Some(v) = patch.next_scan_at {
        bg.next_scan_at = v;
    }
    if bg.enabled {
        let needs_next = bg
            .next_scan_at
            .as_deref()
            .map(|s| chrono::DateTime::parse_from_rfc3339(s).is_err())
            .unwrap_or(true);
        if needs_next {
            let mins = bg.interval_minutes.max(5) as i64;
            bg.next_scan_at = Some(
                (Utc::now() + chrono::Duration::minutes(mins))
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_reads_reuse_state_and_preserve_prior_snapshots() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = AppStore::new(dir.path().join("config.json"));
        let first = store.shared_state().await.unwrap();
        assert!(Arc::ptr_eq(&first, &store.shared_state().await.unwrap()));
        let old = first.updater.include_prereleases;
        store
            .update_updater(UpdaterPatch {
                include_prereleases: Some(!old),
                ..Default::default()
            })
            .await
            .unwrap();
        let second = store.shared_state().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(first.updater.include_prereleases, old);
        assert_eq!(second.updater.include_prereleases, !old);
        assert_eq!(
            store
                .load_state()
                .await
                .unwrap()
                .updater
                .include_prereleases,
            !old
        );
    }

    #[tokio::test]
    async fn tolerant_loader_retains_valid_entries_and_clear_reports_clears_uninstall_history() {
        let dir = tempfile::TempDir::new().unwrap();
        let cfg = dir.path().join("config.json");
        let hist = dir.path().join("uninstall_history.json");

        let config_json = serde_json::json!({
            "schemaVersion": 3,
            "reports": [
                {
                    "id": "rep_valid",
                    "timestamp": "2026-12-25T10:00:00.000Z",
                    "trigger": "manual",
                    "actionLabel": "Geçerli Rapor",
                    "categories": [],
                    "totalFilesRemoved": 5,
                    "totalBytesFreed": 1024,
                    "errorsCount": 0,
                    "durationMs": 12,
                    "peakRssMb": 24.0
                },
                {
                    "id": "rep_corrupt",
                    "totalBytesFreed": "not-a-number"
                }
            ],
            "schedules": [
                { "id": "bad_sched", "cadence": "invalid_cadence" }
            ]
        });
        tokio::fs::write(&cfg, serde_json::to_vec_pretty(&config_json).unwrap())
            .await
            .unwrap();
        tokio::fs::write(&hist, br#"[{"id":"u1"}]"#).await.unwrap();

        let store = AppStore::new(cfg);
        let state = store.load_state().await.unwrap();
        assert_eq!(state.reports.len(), 1);
        assert_eq!(state.reports[0].id, "rep_valid");
        assert!(state.schedules.is_empty());

        store.clear_reports().await.unwrap();
        let cleared = store.load_state().await.unwrap();
        assert!(cleared.reports.is_empty());
        let hist_after = tokio::fs::read_to_string(&hist).await.unwrap();
        assert_eq!(hist_after.trim(), "[]");
    }

    #[test]
    fn parse_tolerant_json_array_skips_corrupt_entries_only() {
        let raw = r#"[{"id":"rep_1","timestamp":"2026-12-25T10:00:00.000Z","trigger":"manual","actionLabel":"OK","categories":[],"totalFilesRemoved":1,"totalBytesFreed":50,"errorsCount":0,"durationMs":5,"peakRssMb":10.0},{"bad":true}]"#;
        let parsed: Vec<CleanupReport> =
            parse_tolerant_json_array(raw, "test").expect("expected array");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "rep_1");
    }
}
