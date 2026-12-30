//! Direct in-process Tauri IPC dispatcher for `/api/*` requests.
//!
//! Replaces the embedded localhost HTTP server completely: zero TCP listeners,
//! zero open ports, and zero changes required to the existing HTML/CSS/React UI.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use sweeper_core::{has_active_critical_ops as core_has_active_critical_ops, CriticalOpGuard};

static ACTIVE_UNINSTALL_CANCELS: OnceLock<std::sync::Mutex<HashMap<String, Arc<AtomicBool>>>> =
    OnceLock::new();
type ToolScanSlot = (u64, Arc<AtomicBool>);
static TOOL_SCAN_GEN: AtomicU64 = AtomicU64::new(0);
static ACTIVE_TOOL_SCAN_CANCELS: OnceLock<std::sync::Mutex<Vec<ToolScanSlot>>> = OnceLock::new();
static ACTIVE_HUNTER_PICKER_CANCEL: OnceLock<std::sync::Mutex<Option<Arc<AtomicBool>>>> =
    OnceLock::new();

fn uninstall_cancel_slots() -> &'static std::sync::Mutex<HashMap<String, Arc<AtomicBool>>> {
    ACTIVE_UNINSTALL_CANCELS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn tool_scan_cancel_slots() -> &'static std::sync::Mutex<Vec<ToolScanSlot>> {
    ACTIVE_TOOL_SCAN_CANCELS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn hunter_picker_cancel_slot() -> &'static std::sync::Mutex<Option<Arc<AtomicBool>>> {
    ACTIVE_HUNTER_PICKER_CANCEL.get_or_init(|| std::sync::Mutex::new(None))
}

struct HunterPickerCancelGuard {
    flag: Arc<AtomicBool>,
}

impl HunterPickerCancelGuard {
    fn register(flag: Arc<AtomicBool>) -> Self {
        if let Ok(mut g) = hunter_picker_cancel_slot().lock() {
            if let Some(prev) = g.replace(Arc::clone(&flag)) {
                prev.store(true, Ordering::SeqCst);
            }
        }
        Self { flag }
    }
}

impl Drop for HunterPickerCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = hunter_picker_cancel_slot().lock() {
            if g.as_ref().is_some_and(|f| Arc::ptr_eq(f, &self.flag)) {
                *g = None;
            }
        }
    }
}

/// Immediately signals cancellation for any active native Hunter Mode window picker.
pub fn cancel_active_hunter_picker() {
    let flag_opt = hunter_picker_cancel_slot()
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(flag) = flag_opt {
        flag.store(true, Ordering::SeqCst);
    }
}

struct ToolScanCancelGuard {
    id: u64,
    flag: Arc<AtomicBool>,
}

impl ToolScanCancelGuard {
    fn register(flag: Arc<AtomicBool>) -> Self {
        let id = TOOL_SCAN_GEN.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut guard) = tool_scan_cancel_slots().lock() {
            guard.push((id, Arc::clone(&flag)));
        }
        Self { id, flag }
    }
}

impl Drop for ToolScanCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = tool_scan_cancel_slots().lock() {
            guard.retain(|(id, f)| !(*id == self.id && Arc::ptr_eq(f, &self.flag)));
        }
    }
}

fn cancel_active_tool_scans() -> usize {
    let cutoff = TOOL_SCAN_GEN.load(Ordering::SeqCst);
    let mut cancelled = 0usize;
    if let Ok(guard) = tool_scan_cancel_slots().lock() {
        for (id, flag) in guard.iter() {
            if *id <= cutoff {
                flag.store(true, Ordering::SeqCst);
                cancelled += 1;
            }
        }
    }
    cancelled
}

/// Signals cancellation for all active uninstalls, tool scans, and Hunter Mode pickers.
pub fn cancel_all_active_operations() {
    if let Ok(guard) = uninstall_cancel_slots().lock() {
        for flag in guard.values() {
            flag.store(true, Ordering::SeqCst);
        }
    }
    let _ = cancel_active_tool_scans();
    cancel_active_hunter_picker();
}

fn cancel_uninstall_by_id(operation_id: &str) -> bool {
    if let Ok(guard) = uninstall_cancel_slots().lock() {
        if let Some(flag) = guard.get(operation_id) {
            flag.store(true, Ordering::SeqCst);
            return true;
        }
    }
    false
}

struct UninstallCancelGuard {
    operation_id: String,
    flag: Arc<AtomicBool>,
}

impl UninstallCancelGuard {
    fn register(operation_id: String, flag: Arc<AtomicBool>) -> Result<Self, ()> {
        let mut guard = uninstall_cancel_slots().lock().map_err(|_| ())?;
        if guard.contains_key(&operation_id) {
            return Err(());
        }
        guard.insert(operation_id.clone(), Arc::clone(&flag));
        Ok(Self { operation_id, flag })
    }
}

impl Drop for UninstallCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = uninstall_cancel_slots().lock() {
            let matches = guard
                .get(&self.operation_id)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.flag));
            if matches {
                guard.remove(&self.operation_id);
            }
        }
    }
}

pub fn has_active_critical_ops() -> bool {
    core_has_active_critical_ops()
}

use chrono::Utc;
use rand::RngCore;
use serde::Serialize;
use serde_json::{json, Value};

use sweeper_core::background::BackgroundDaemon;
use sweeper_core::backup as sw_backup;
use sweeper_core::bridge::{exec_allowlisted_command, validate_bridge_path, CommandDescriptor};
use sweeper_core::icons as sw_icons;
use sweeper_core::leftovers as sw_leftovers;
use sweeper_core::programs as sw_programs;
use sweeper_core::reports as sw_reports;
use sweeper_core::sandbox::{
    add_sample_shred_file, get_shred_queue_directory, reset_sandbox_files,
};
use sweeper_core::scanner::{
    execute_cleanup, run_deep_scan, CleanupParams, DeepScanParams, UserApprovedFiles,
};
use sweeper_core::schedule::{
    clamp_u32, compute_next_run, parse_strict_hhmm, resolve_locale, ScheduleTimeInput,
};
use sweeper_core::security::{constant_time_token_match, is_valid_record_id};
use sweeper_core::settings as sw_settings;
use sweeper_core::shredder as sw_shredder;
use sweeper_core::shredder::{
    add_user_picked_shred_files_with_count, execute_shred_batch, list_shred_queue_files,
};
use sweeper_core::store::{
    AppStore, BackgroundScanPatch, EnginePatch, OnboardingPatch, PreferencesPatch, UpdaterPatch,
    APP_VERSION, LEGAL_VERSION, OFFICIAL_GITHUB_OWNER, OFFICIAL_GITHUB_REPO,
};
use sweeper_core::telemetry as sw_telemetry;
use sweeper_core::tools as sw_tools;
use sweeper_core::types::{
    AccentTheme, CleanupReport, CleanupSchedule, DensityMode, EnvironmentMode, JunkCategoryId,
    LanguagePreference, ReportTrigger, ScanMode, ScheduleCadence, ShredAlgorithm, ThemeMode,
};
use sweeper_core::updater::UpdaterService;
use sweeper_core::windows_system::{
    current_process_rss_mb, detect_auto_engine_profile, detect_os_locale, detect_windows_elevation,
    get_environment_mode, get_system_drive_root, is_path_reparse_or_offline,
    open_folder_in_explorer, pick_files_via_windows_dialog, resolve_system32_binary,
    terminate_process_graceful_or_force,
};

const MAX_REQUEST_PATHS: usize = 500;
const MAX_PATH_LENGTH: usize = 512;

#[derive(Clone)]
pub struct AppBackend {
    pub store: Arc<AppStore>,
    pub daemon: Arc<BackgroundDaemon>,
    pub updater: Arc<UpdaterService>,
    pub approved_files: Arc<UserApprovedFiles>,
    pub preview: Arc<tokio::sync::Mutex<Option<sweeper_core::dashboard::Preview>>>,
    pub desktop_token: String,
    pub app_handle: Arc<std::sync::OnceLock<tauri::AppHandle>>,
}

#[derive(Debug, Serialize)]
pub struct IpcResponse {
    pub status: u16,
    pub body: Value,
}

impl IpcResponse {
    fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }

    fn created(body: Value) -> Self {
        Self { status: 201, body }
    }

    fn err(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": message.into() }),
        }
    }

    fn err_with_code(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": message.into(), "code": code }),
        }
    }
}

fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}_{}", hex::encode(b))
}

fn parse_category_array(value: Option<&Value>) -> Vec<JunkCategoryId> {
    let Some(arr) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in arr {
        if let Ok(cat) = serde_json::from_value::<JunkCategoryId>(item.clone()) {
            if seen.insert(cat) {
                out.push(cat);
            }
        }
    }
    out
}

fn parse_bounded_paths(value: Option<&Value>) -> Vec<String> {
    let Some(arr) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if out.len() >= MAX_REQUEST_PATHS {
            break;
        }
        if let Some(s) = item.as_str() {
            if !s.trim().is_empty() && s.len() <= MAX_PATH_LENGTH && !s.contains('\0') {
                out.push(s.to_string());
            }
        }
    }
    out
}

fn to_value<T: Serialize>(val: T) -> IpcResponse {
    match serde_json::to_value(val) {
        Ok(v) => IpcResponse::ok(v),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

fn get_query_param<'a>(path: &'a str, key: &str) -> Option<&'a str> {
    let query = path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

pub async fn dispatch_api(
    backend: &AppBackend,
    method: &str,
    path: &str,
    body: Option<Value>,
    desktop_token_header: Option<&str>,
) -> IpcResponse {
    let method = method.to_uppercase();
    let clean_path = path.split('?').next().unwrap_or(path);
    let payload = body.unwrap_or(Value::Null);

    // Handle parameterized schedule routes: /api/schedules/{id} and /api/schedules/{id}/run
    if let Some(rest) = clean_path.strip_prefix("/api/schedules/") {
        if let Some(id) = rest.strip_suffix("/run") {
            if method == "POST" {
                return run_schedule(backend, id).await;
            }
        } else if !rest.contains('/') {
            match method.as_str() {
                "PATCH" => return update_schedule(backend, rest, &payload).await,
                "DELETE" => return delete_schedule(backend, rest).await,
                _ => {}
            }
        }
    }

    // Handle parameterized backup routes: /api/backups/{id} and /api/backups/{id}/preview
    if let Some(rest) = clean_path.strip_prefix("/api/backups/") {
        if let Some(id) = rest.strip_suffix("/preview") {
            if method == "GET" && !id.contains('/') {
                return backups_preview(id).await;
            }
        } else if !rest.contains('/') && method == "DELETE" {
            return backups_delete(backend, rest).await;
        }
    }

    match (method.as_str(), clean_path) {
        ("GET", "/api/bootstrap") => bootstrap(backend).await,
        ("POST", "/api/onboarding/complete") => onboarding_complete(backend, &payload).await,
        ("POST", "/api/onboarding/replay") => onboarding_replay(backend).await,
        ("POST", "/api/scan/start") => scan_start(backend, &payload).await,
        ("POST", "/api/clean/preview") => preview_clean(backend, &payload).await,
        ("POST", "/api/clean") => clean(backend, &payload).await,
        ("PUT", "/api/background/config") => background_config(backend, &payload).await,
        ("GET", "/api/shred/files") => {
            let files = list_shred_queue_files(&backend.approved_files).await;
            IpcResponse::ok(json!({ "files": files }))
        }
        ("POST", "/api/shred/seed") => shred_seed(backend, &payload).await,
        ("POST", "/api/shred/pick-files") => {
            shred_pick_files(backend, desktop_token_header, &payload).await
        }
        ("POST", "/api/shred/remove-picked") => shred_remove_picked(backend, &payload).await,
        ("POST", "/api/shred/open-folder") => {
            let queue_dir = get_shred_queue_directory();
            let opened = open_folder_in_explorer(&queue_dir).await;
            IpcResponse::ok(json!({
                "opened": opened,
                "path": queue_dir.to_string_lossy(),
            }))
        }
        ("POST", "/api/shred/execute") => shred_execute(backend, &payload).await,
        ("GET", "/api/schedules") => match backend.store.shared_state().await {
            Ok(state) => IpcResponse::ok(json!({ "schedules": state.schedules })),
            Err(e) => IpcResponse::err(500, e.to_string()),
        },
        ("POST", "/api/schedules") => create_schedule(backend, &payload).await,
        ("GET", "/api/reports") => match backend.store.shared_state().await {
            Ok(state) => IpcResponse::ok(json!({ "reports": state.reports })),
            Err(e) => IpcResponse::err(500, e.to_string()),
        },
        ("GET", "/api/reports/summary") => {
            let period = get_query_param(path, "period").unwrap_or("7d");
            let kind = get_query_param(path, "kind")
                .filter(|k| matches!(*k, "temizlik" | "parcalama" | "kaldirma"));
            let offset = get_query_param(path, "offset")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let limit = get_query_param(path, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .map(|l| l.clamp(1, 1000));
            reports_summary(backend, period, kind, offset, limit).await
        }
        ("DELETE", "/api/reports") => match backend.store.clear_reports().await {
            Ok(()) => IpcResponse::ok(json!({ "reports": [] })),
            Err(e) => IpcResponse::err(500, e.to_string()),
        },
        ("GET", "/api/telemetry") => telemetry_get(backend).await,
        ("POST", "/api/telemetry/boost-ram") => to_value(sw_telemetry::boost_ram().await),
        ("GET", "/api/programs") => {
            programs_get(get_query_param(path, "refresh") == Some("1")).await
        }
        ("POST", "/api/programs/uninstall") => programs_uninstall(&payload, "standard").await,
        ("POST", "/api/programs/force-uninstall") => programs_uninstall(&payload, "force").await,
        ("POST", "/api/programs/uninstall/cancel") => programs_uninstall_cancel(&payload).await,
        ("POST", "/api/programs/multi-uninstall") => programs_multi_uninstall(&payload).await,
        ("POST", "/api/programs/traced") => programs_traced_add(&payload).await,
        ("DELETE", "/api/programs/traced") => programs_traced_remove(&payload).await,
        ("POST", "/api/programs/extensions/remove") => programs_extension_remove(&payload).await,
        ("POST", "/api/programs/leftovers/status") => leftover_progress(&payload, false).await,
        ("POST", "/api/programs/leftovers/cancel") => leftover_progress(&payload, true).await,
        ("POST", "/api/programs/leftovers/page") => programs_leftovers_page(&payload).await,
        ("POST", "/api/programs/leftovers/scan") => programs_leftovers_scan(&payload).await,
        ("POST", "/api/programs/leftovers/clean") => programs_leftovers_clean(&payload).await,
        ("POST", "/api/programs/icons") => programs_icons(&payload).await,
        ("POST", "/api/programs/sizes") => programs_sizes(&payload).await,
        ("GET", "/api/programs/pending-scans") => programs_pending_scans_list().await,
        ("POST", "/api/programs/pending-scans") => programs_pending_scans_add(&payload).await,
        ("DELETE", "/api/programs/pending-scans") => programs_pending_scans_remove(&payload).await,
        ("GET", "/api/tools/overview") => {
            let threshold = get_query_param(path, "thresholdMb")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(500);
            let force_refresh = get_query_param(path, "refresh") == Some("1");
            to_value(cached_tools_overview(threshold, force_refresh).await)
        }
        ("POST", "/api/tools/diagnostics") => {
            let _op_guard = CriticalOpGuard::enter();
            let (dupes, (repaired, backup_file), traces) = tokio::join!(
                sw_tools::clean_duplicates(Vec::new()),
                sw_tools::repair_registry_issues(),
                sw_tools::clean_browser_traces(),
            );
            invalidate_tools_caches().await;
            IpcResponse::ok(json!({
                "duplicatesRemoved": dupes.0,
                "duplicatesFreed": dupes.1,
                "registryRepaired": repaired,
                "registryBackupFile": backup_file,
                "browserTracesRemoved": traces.0,
                "browserTracesFreed": traces.1,
            }))
        }
        ("POST", "/api/tools/scans/cancel") => {
            let cancelled = cancel_active_tool_scans();
            IpcResponse::ok(json!({ "cancelled": cancelled }))
        }
        ("POST", "/api/tools/duplicates/scan") => {
            let cancel = Arc::new(AtomicBool::new(false));
            let _guard = ToolScanCancelGuard::register(Arc::clone(&cancel));
            to_value(sw_tools::scan_duplicates_cancellable(cancel).await)
        }
        ("POST", "/api/tools/duplicates/clean") => {
            let _op_guard = CriticalOpGuard::enter();
            let paths = parse_bounded_paths(payload.get("paths"));
            let (removed, freed) = sw_tools::clean_duplicates(paths).await;
            invalidate_tools_caches().await;
            IpcResponse::ok(json!({ "removed": removed, "bytesFreed": freed }))
        }
        ("GET", "/api/tools/autorun") => {
            let force_refresh = get_query_param(path, "refresh") == Some("1");
            IpcResponse::ok(json!({ "items": cached_autorun_items(force_refresh).await }))
        }
        ("POST", "/api/tools/autorun/toggle") => tools_autorun_toggle(&payload).await,
        ("POST", "/api/tools/large-files") => {
            let min_mb = payload
                .get("minSizeMb")
                .and_then(Value::as_u64)
                .unwrap_or(500);
            let target_path = payload
                .get("targetPath")
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .filter(|s| !s.trim().is_empty());
            let cancel = Arc::new(AtomicBool::new(false));
            let _guard = ToolScanCancelGuard::register(Arc::clone(&cancel));
            to_value(sw_tools::scan_large_files_cancellable(min_mb, target_path, cancel).await)
        }
        ("POST", "/api/tools/registry/scan") => {
            let items = sw_tools::scan_registry_issues().await;
            let mut id_bytes = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut id_bytes);
            let scan_id = format!("treg_{}", hex::encode(id_bytes));
            let ui_items: Vec<Value> = items
                .into_iter()
                .map(|i| {
                    json!({
                        "id": i.id,
                        "keyPath": i.key_path,
                        "name": i.name,
                        "reason": i.reason,
                        "selectable": false,
                        "operation": "report_only"
                    })
                })
                .collect();
            IpcResponse::ok(json!({ "scanId": scan_id, "items": ui_items }))
        }
        ("POST", "/api/tools/registry/repair") => {
            let Some(scan_id) = payload
                .get("scanId")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return IpcResponse::err(400, "Geçerli bir tarama kimliği (scanId) gerekli.");
            };
            let Some(item_ids) = payload
                .get("itemIds")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
            else {
                return IpcResponse::err(
                    400,
                    "Onarım için açıkça seçilmiş itemIds listesi gerekli.",
                );
            };
            let _ = (scan_id, item_ids);
            IpcResponse::err(409, "Araçlar kayıt defteri bulguları eksik dosya nedeniyle tek başına silinemez (report_only).")
        }
        ("POST", "/api/tools/browser-traces/clean") => {
            let _op_guard = CriticalOpGuard::enter();
            let (removed, freed) = sw_tools::clean_browser_traces().await;
            invalidate_tools_caches().await;
            IpcResponse::ok(json!({ "removed": removed, "bytesFreed": freed }))
        }
        ("GET", "/api/tools/context-menu") => {
            let force_refresh = get_query_param(path, "refresh") == Some("1");
            IpcResponse::ok(json!({ "items": cached_context_menu_items(force_refresh).await }))
        }
        ("GET", "/api/backups") => backups_list(backend).await,
        ("POST", "/api/backups/create") => backups_create(backend, &payload).await,
        ("POST", "/api/backups/restore") => backups_restore(&payload).await,
        ("POST", "/api/backups/registry/restore") => backups_registry_restore(&payload).await,
        ("POST", "/api/backups/prune") => backups_prune(backend, &payload).await,
        ("PUT", "/api/backups/config") => backups_config(backend, &payload).await,
        ("GET", "/api/app-settings") => app_settings_get().await,
        ("PUT", "/api/app-settings") => app_settings_put(backend, &payload).await,
        ("POST", "/api/app-settings/reset") => app_settings_reset(backend).await,
        ("POST", "/api/app-settings/import") => app_settings_import(backend, &payload).await,
        ("GET", "/api/maintenance/stats") => maintenance_stats().await,
        ("GET", "/api/maintenance/log-tail") => maintenance_log_tail().await,
        ("POST", "/api/maintenance/clear-icon-cache") => maintenance_clear_icon_cache().await,
        ("POST", "/api/maintenance/clear-log") => maintenance_clear_log().await,
        ("POST", "/api/maintenance/open-logs-dir") => {
            let dir = sweeper_core::windows_system::get_persistent_data_dir();
            let opened = open_folder_in_explorer(&dir).await;
            IpcResponse::ok(json!({ "opened": opened, "path": dir.to_string_lossy() }))
        }
        ("POST", "/api/maintenance/open-backups-dir") => {
            let dir = sw_backup::get_backups_dir();
            let opened = open_folder_in_explorer(&dir).await;
            IpcResponse::ok(json!({ "opened": opened, "path": dir.to_string_lossy() }))
        }
        ("POST", "/api/updater/check") => updater_check(backend, &payload).await,
        ("GET", "/api/updater/status") => to_value(backend.updater.get_status().await),
        ("POST", "/api/updater/install") => updater_install(backend).await,
        ("PUT", "/api/settings") => update_settings(backend, &payload).await,
        ("POST", "/api/sandbox/reset") => sandbox_reset(backend).await,
        ("POST", "/api/system-bridge/delete-path") => bridge_delete_path(&payload).await,
        ("POST", "/api/system-bridge/open-location") => bridge_open_location(&payload).await,
        ("POST", "/api/system-bridge/open-registry") => bridge_open_registry(&payload).await,
        ("POST", "/api/system-bridge/tools/drives") => bridge_tools_drives().await,
        ("POST", "/api/system-bridge/hunter/targets") => bridge_hunter_targets().await,
        ("POST", "/api/system-bridge/hunter/pick-window") => {
            bridge_hunter_pick_window(backend).await
        }
        ("POST", "/api/system-bridge/hunter/cancel-pick") => {
            cancel_active_hunter_picker();
            IpcResponse::ok(json!({ "cancelled": true }))
        }
        ("POST", "/api/system-bridge/hunter/stop-process") => {
            bridge_hunter_stop_process(&payload).await
        }
        _ => IpcResponse::err(404, format!("Bilinmeyen istek yolu: {method} {clean_path}")),
    }
}

async fn bootstrap(backend: &AppBackend) -> IpcResponse {
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let is_elevated = detect_windows_elevation().await;
    let os_locale = tokio::task::spawn_blocking(detect_os_locale)
        .await
        .unwrap_or_else(|_| "en-US".to_string());
    let suggested_language = resolve_locale(LanguagePreference::Auto, &[os_locale.as_str()]);
    let auto_profile = detect_auto_engine_profile();
    let latest_bg = backend.daemon.shared_latest_scan().await;
    let update_status = backend.updater.get_status().await;
    let pending_scans = sw_leftovers::list_pending_scans().await;
    let app_settings = sw_settings::load_settings().await;

    IpcResponse::ok(json!({
        "system": {
            "appVersion": APP_VERSION,
            "legalVersion": LEGAL_VERSION,
            "officialRepo": format!("{OFFICIAL_GITHUB_OWNER}/{OFFICIAL_GITHUB_REPO}"),
            "configPath": sweeper_core::store::get_display_config_path(),
            "settingsPath": sw_settings::display_settings_path(),
            "shredQueuePath": get_shred_queue_directory().to_string_lossy(),
            "platform": if cfg!(windows) { "win32" } else { std::env::consts::OS },
            "arch": std::env::consts::ARCH,
            "osLocale": os_locale,
            "suggestedLanguage": suggested_language,
            "environmentMode": get_environment_mode(),
            "isElevated": is_elevated,
            "isDesktopApp": true,
            "processRssMb": current_process_rss_mb(),
            "cpuCount": auto_profile.cpu_count,
            "totalMemoryGb": auto_profile.total_memory_gb,
            "engineProfileTier": auto_profile.profile_tier,
        },
        "state": state.as_ref(),
        "appSettings": app_settings,
        "latestBackgroundScan": latest_bg.as_deref().or(state.last_scan_snapshot.as_ref()),
        "updateInstallStatus": update_status,
        "pendingScans": pending_scans,
    }))
}

async fn onboarding_complete(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let legal_accepted = payload
        .get("legalAccepted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !legal_accepted {
        return IpcResponse::err(
            400,
            "Devam etmek için yasal uyarı ve sorumluluk koşullarını kabul etmelisiniz.",
        );
    }

    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    match backend
        .store
        .update_onboarding(OnboardingPatch {
            completed: Some(true),
            completed_at: Some(Some(now.clone())),
            legal_accepted: Some(true),
            legal_accepted_at: Some(Some(now)),
            legal_version: Some(LEGAL_VERSION.into()),
        })
        .await
    {
        Ok(onboarding) => IpcResponse::ok(json!({ "onboarding": onboarding })),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn onboarding_replay(backend: &AppBackend) -> IpcResponse {
    match backend
        .store
        .update_onboarding(OnboardingPatch {
            completed: Some(false),
            ..Default::default()
        })
        .await
    {
        Ok(onboarding) => IpcResponse::ok(json!({ "onboarding": onboarding })),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn scan_start(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let auto_profile = detect_auto_engine_profile();
    let requested = parse_category_array(payload.get("categoryIds"));
    let min_age = payload
        .get("minFileAgeDays")
        .and_then(Value::as_f64)
        .map(|v| clamp_u32(Some(v), 0, 365, state.engine.min_file_age_days))
        .unwrap_or(state.engine.min_file_age_days);

    let full_scan = requested.is_empty();
    let result = run_deep_scan(DeepScanParams {
        mode: ScanMode::Manual,
        category_ids: if full_scan { None } else { Some(requested) },
        min_file_age_days: min_age,
        concurrency_limit: auto_profile.concurrency_limit,
        low_priority_yield: false,
        unbounded_collection: false,
    })
    .await;

    if full_scan {
        backend.daemon.set_latest_scan(Some(result.clone())).await;
        let _ = backend
            .store
            .save_scan_snapshot_and_background(
                Some(result.clone()),
                BackgroundScanPatch {
                    last_scan_at: Some(Some(result.completed_at.clone())),
                    last_reclaimable_bytes: Some(result.total_bytes),
                    last_files_found: Some(result.total_files),
                    last_duration_ms: Some(result.metrics.duration_ms),
                    ..Default::default()
                },
            )
            .await;
    }

    to_value(result)
}

async fn preview_clean(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let categories = parse_category_array(payload.get("categoryIds"));
    if categories.is_empty() {
        return IpcResponse::err(400, "En az bir kategori seçin.");
    }
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let Some(preview) = sweeper_core::dashboard::Preview::create(DeepScanParams {
        mode: ScanMode::Manual,
        category_ids: Some(categories),
        min_file_age_days: state.engine.min_file_age_days,
        concurrency_limit: detect_auto_engine_profile().concurrency_limit,
        low_priority_yield: false,
        unbounded_collection: true,
    })
    .await
    else {
        return IpcResponse::err(500, "Dosya listesi hazırlanamadı.");
    };
    let response = IpcResponse::ok(json!({"scanId": preview.scan_id, "files": preview.files}));
    *backend.preview.lock().await = Some(preview);
    response
}

async fn clean(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let category_ids = parse_category_array(payload.get("categoryIds"));
    let relative_paths = parse_bounded_paths(payload.get("relativePaths"));

    let permanent = payload.get("previewId").is_some();
    if !permanent && category_ids.is_empty() && relative_paths.is_empty() {
        return IpcResponse::err(400, "Temizlemek için en az bir kategori veya dosya seçin.");
    }
    let cleanup_lock = backend.daemon.cleanup_lock();
    let Ok(_cleanup_guard) = cleanup_lock.try_lock() else {
        return IpcResponse::err_with_code(
            409,
            "cleanup_busy",
            "Arka plan temizliği şu anda çalışıyor. Lütfen tamamlanmasını bekleyin.",
        );
    };
    let _op_guard = CriticalOpGuard::enter();

    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };

    if state.backup_config.pre_clean_registry_backup
        && get_environment_mode() == EnvironmentMode::WindowsNative
    {
        let _ = sw_backup::create_snapshot(
            Some("Temizlik Öncesi Otomatik Yedek".into()),
            "registry",
            false,
        )
        .await;
    }

    let cleaned = if permanent {
        let id = payload["previewId"].as_str().unwrap_or_default();
        let Ok(indexes) = serde_json::from_value::<Vec<usize>>(payload["indexes"].clone()) else {
            return IpcResponse::err(400, "Dosya seçimi geçersiz.");
        };
        let preview = {
            let mut slot = backend.preview.lock().await;
            if !slot.as_ref().is_some_and(|p| p.accepts(id, &indexes)) {
                return IpcResponse::err(
                    409,
                    "Önizleme geçersiz veya süresi doldu. Dosyaları yeniden inceleyin.",
                );
            }
            slot.take()
        };
        let Some(preview) = preview else {
            return IpcResponse::err(409, "Önizleme bulunamadı.");
        };
        let Some(outcome) = preview.delete(&indexes).await else {
            return IpcResponse::err(409, "Önizleme süresi doldu.");
        };
        outcome
    } else {
        execute_cleanup(
            CleanupParams {
                category_ids: if category_ids.is_empty() {
                    None
                } else {
                    Some(category_ids)
                },
                relative_paths: if relative_paths.is_empty() {
                    None
                } else {
                    Some(relative_paths)
                },
                min_file_age_days: state.engine.min_file_age_days,
            },
            &backend.approved_files,
        )
        .await
    };

    let report = CleanupReport {
        id: random_id("rep"),
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        trigger: ReportTrigger::Manual,
        action_label: if permanent {
            "Ana Panel • Kalıcı silme"
        } else {
            "Manuel Sistem Temizliği"
        }
        .into(),
        categories: cleaned.categories,
        total_files_removed: cleaned.total_files_removed,
        total_bytes_freed: cleaned.total_bytes_freed,
        errors_count: cleaned.errors_count,
        duration_ms: cleaned.duration_ms,
        peak_rss_mb: cleaned.peak_rss_mb,
        shred_algorithm: None,
    };

    let mut warnings: Vec<&'static str> = Vec::new();
    let reports = match backend.store.append_report(report.clone()).await {
        Ok(r) => Some(r),
        Err(_) => {
            warnings.push("report_save_failed");
            None
        }
    };

    let (scan_result, background_scan) = match backend
        .daemon
        .refresh_and_persist_scan_snapshot(ScanMode::Manual)
        .await
    {
        Ok((sr, bg)) => (Some(sr), Some(bg)),
        Err(_) => {
            warnings.push("scan_refresh_failed");
            (None, None)
        }
    };

    IpcResponse::ok(json!({
        "report": report,
        "reports": reports,
        "scanResult": scan_result,
        "backgroundScan": background_scan,
        "warnings": warnings,
    }))
}

async fn background_config(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let mut patch = BackgroundScanPatch::default();
    if let Some(v) = payload.get("enabled").and_then(Value::as_bool) {
        patch.enabled = Some(v);
    }
    if let Some(v) = payload
        .get("autoCleanSafeCategories")
        .and_then(Value::as_bool)
    {
        patch.auto_clean_safe_categories = Some(v);
    }
    if let Some(v) = payload.get("lowPriorityYield").and_then(Value::as_bool) {
        patch.low_priority_yield = Some(v);
    }
    if let Some(v) = payload.get("intervalMinutes").and_then(Value::as_f64) {
        let mins = clamp_u32(Some(v), 5, 1440, 30);
        patch.interval_minutes = Some(mins);
        patch.next_scan_at = Some(Some(
            (Utc::now() + chrono::Duration::minutes(mins as i64))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        ));
    }
    if let Some(v) = payload.get("alertThresholdMb").and_then(Value::as_f64) {
        patch.alert_threshold_mb = Some(clamp_u32(Some(v), 1, 10_000, 25));
    }

    match backend.store.update_background_scan(patch).await {
        Ok(updated) => to_value(updated),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn shred_seed(backend: &AppBackend, payload: &Value) -> IpcResponse {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        return IpcResponse::err(
            403,
            "Örnek parçalama dosyası oluşturma yalnızca sandbox modunda kullanılabilir.",
        );
    }
    let custom_name = payload
        .get("fileName")
        .and_then(Value::as_str)
        .map(str::trim);
    let size_kb = payload
        .get("sizeKb")
        .and_then(Value::as_f64)
        .unwrap_or(192.0);

    match add_sample_shred_file(custom_name, size_kb).await {
        Ok(added) => {
            let files = list_shred_queue_files(&backend.approved_files).await;
            IpcResponse::created(json!({ "added": added, "files": files }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn shred_pick_files(
    backend: &AppBackend,
    desktop_token_header: Option<&str>,
    payload: &Value,
) -> IpcResponse {
    if get_environment_mode() != EnvironmentMode::WindowsNative {
        return IpcResponse::err(
            400,
            "Native Windows file picker is only available on Windows.",
        );
    }

    let has_pre_picked = payload
        .get("paths")
        .and_then(Value::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);

    let chosen_paths = if has_pre_picked {
        let provided = desktop_token_header.unwrap_or("");
        if backend.desktop_token.is_empty()
            || !constant_time_token_match(provided, &backend.desktop_token)
        {
            return IpcResponse::err(403, "Unauthorized desktop file registration.");
        }
        parse_bounded_paths(payload.get("paths"))
    } else {
        pick_files_via_windows_dialog()
            .await
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    };

    let selected_count = chosen_paths.len();
    let (added_count, files) =
        add_user_picked_shred_files_with_count(&chosen_paths, &backend.approved_files).await;
    IpcResponse::ok(json!({
        "addedCount": added_count,
        "selectedCount": selected_count,
        "files": files,
    }))
}

async fn shred_remove_picked(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let target = payload
        .get("relativePath")
        .and_then(Value::as_str)
        .unwrap_or("");
    let outcome = sw_shredder::remove_shred_queue_item(target, &backend.approved_files);
    let files = list_shred_queue_files(&backend.approved_files).await;
    IpcResponse::ok(json!({
        "removed": outcome.removed,
        "reason": outcome.reason,
        "files": files,
    }))
}

async fn shred_execute(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let relative_paths = parse_bounded_paths(payload.get("relativePaths"));
    if relative_paths.is_empty() {
        return IpcResponse::err(400, "Parçalamak için en az bir dosya seçin.");
    }
    let cleanup_lock = backend.daemon.cleanup_lock();
    let Ok(_cleanup_guard) = cleanup_lock.try_lock() else {
        return IpcResponse::err_with_code(
            409,
            "cleanup_busy",
            "Arka plan temizliği şu anda çalışıyor. Lütfen tamamlanmasını bekleyin.",
        );
    };
    let _op_guard = CriticalOpGuard::enter();

    let algorithm = payload
        .get("algorithm")
        .cloned()
        .and_then(|v| serde_json::from_value::<ShredAlgorithm>(v).ok())
        .unwrap_or(ShredAlgorithm::Dod3Pass);

    let auto_profile = detect_auto_engine_profile();
    let job = execute_shred_batch(
        &relative_paths,
        algorithm,
        auto_profile.shred_chunk_size_kb,
        &backend.approved_files,
    )
    .await;

    let report = CleanupReport {
        id: random_id("rep"),
        timestamp: job.completed_at.clone(),
        trigger: ReportTrigger::Shred,
        action_label: "Güvenli Dosya Parçalama".into(),
        categories: Vec::new(),
        total_files_removed: job.total_files_shredded,
        total_bytes_freed: job.total_bytes_destroyed,
        errors_count: job.results.iter().filter(|r| !r.success).count(),
        duration_ms: job.duration_ms,
        peak_rss_mb: job.peak_rss_mb,
        shred_algorithm: Some(algorithm),
    };

    let reports = match backend.store.append_report(report.clone()).await {
        Ok(r) => r,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let remaining_files = list_shred_queue_files(&backend.approved_files).await;
    match backend
        .daemon
        .refresh_and_persist_scan_snapshot(ScanMode::Manual)
        .await
    {
        Ok((scan_result, background_scan)) => IpcResponse::ok(json!({
            "job": job,
            "report": report,
            "reports": reports,
            "remainingFiles": remaining_files,
            "scanResult": scan_result,
            "backgroundScan": background_scan,
        })),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn create_schedule(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if name.is_empty() || name.chars().count() > 80 {
        return IpcResponse::err(400, "Görev adı zorunludur (en fazla 80 karakter).");
    }

    let cadence = match payload.get("cadence") {
        Some(v) => match serde_json::from_value::<ScheduleCadence>(v.clone()) {
            Ok(c) => c,
            Err(_) => return IpcResponse::err(400, "Geçersiz zamanlama sıklığı."),
        },
        None => ScheduleCadence::Weekly,
    };

    let time_of_day = match payload.get("timeOfDay") {
        Some(v) => {
            let Some(raw) = v.as_str() else {
                return IpcResponse::err(400, "Geçersiz saat formatı (HH:MM bekleniyor).");
            };
            if parse_strict_hhmm(raw).is_none() {
                return IpcResponse::err(
                    400,
                    "Geçersiz saat formatı (HH:MM, 00:00–23:59 bekleniyor).",
                );
            }
            raw.to_string()
        }
        None => "03:00".to_string(),
    };

    let day_of_week = clamp_u32(payload.get("dayOfWeek").and_then(Value::as_f64), 0, 6, 0);
    let day_of_month = match payload.get("dayOfMonth") {
        Some(v) => {
            let Some(n) = v.as_i64().or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && f.fract() == 0.0)
                    .map(|f| f as i64)
            }) else {
                return IpcResponse::err(
                    400,
                    "Ayın günü 1 ile 31 arasında bir tam sayı olmalıdır.",
                );
            };
            if !(1..=31).contains(&n) {
                return IpcResponse::err(400, "Ayın günü 1 ile 31 arasında olmalıdır.");
            }
            n as u32
        }
        None => 1,
    };

    let categories = parse_category_array(payload.get("categories"));
    if categories.is_empty() {
        return IpcResponse::err(400, "En az bir temizlik kategorisi seçin.");
    }

    let min_file_age_days = clamp_u32(
        payload.get("minFileAgeDays").and_then(Value::as_f64),
        0,
        365,
        0,
    );
    let use_secure_shred = payload
        .get("useSecureShred")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let shred_algorithm = payload
        .get("shredAlgorithm")
        .cloned()
        .and_then(|v| serde_json::from_value::<ShredAlgorithm>(v).ok())
        .unwrap_or(ShredAlgorithm::Dod3Pass);

    let now = Utc::now();
    let created = CleanupSchedule {
        id: random_id("sched"),
        name: name.to_string(),
        enabled: true,
        cadence,
        next_run_at: compute_next_run(
            ScheduleTimeInput {
                cadence,
                time_of_day: &time_of_day,
                day_of_week,
                day_of_month,
            },
            now,
        ),
        time_of_day,
        day_of_week,
        day_of_month,
        categories,
        min_file_age_days,
        use_secure_shred,
        shred_algorithm,
        last_run_at: None,
        created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };

    let created_for_store = created.clone();
    match backend
        .store
        .update_schedules(move |schedules| {
            let new_cats: HashSet<JunkCategoryId> =
                created_for_store.categories.iter().copied().collect();
            let duplicate = schedules.iter().any(|existing| {
                let existing_cats: HashSet<JunkCategoryId> =
                    existing.categories.iter().copied().collect();
                existing.cadence == created_for_store.cadence
                    && existing.time_of_day == created_for_store.time_of_day
                    && existing.day_of_week == created_for_store.day_of_week
                    && existing.day_of_month == created_for_store.day_of_month
                    && existing_cats == new_cats
            });
            if duplicate {
                return false;
            }
            schedules.insert(0, created_for_store);
            true
        })
        .await
    {
        Ok((true, saved)) => {
            IpcResponse::created(json!({ "schedule": created, "schedules": saved }))
        }
        Ok((false, _)) => IpcResponse::err(
            409,
            "Aynı sıklık, saat, gün ve kategorilere sahip bir zamanlama zaten mevcut.",
        ),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn update_schedule(backend: &AppBackend, id: &str, payload: &Value) -> IpcResponse {
    if !is_valid_record_id(id) {
        return IpcResponse::err(400, "Geçersiz zamanlama kimliği.");
    }
    let enabled_opt = payload.get("enabled").and_then(Value::as_bool);
    let name_opt = payload
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(80).collect::<String>());
    let id_owned = id.to_string();

    match backend
        .store
        .update_schedules(move |schedules| {
            let item = schedules.iter_mut().find(|s| s.id == id_owned)?;
            let was_enabled = item.enabled;
            if let Some(enabled) = enabled_opt {
                item.enabled = enabled;
                if enabled && !was_enabled {
                    let now = Utc::now();
                    let needs_refresh = chrono::DateTime::parse_from_rfc3339(&item.next_run_at)
                        .map(|dt| dt.with_timezone(&Utc) <= now)
                        .unwrap_or(true);
                    if needs_refresh {
                        item.next_run_at = compute_next_run(
                            ScheduleTimeInput {
                                cadence: item.cadence,
                                time_of_day: &item.time_of_day,
                                day_of_week: item.day_of_week,
                                day_of_month: item.day_of_month,
                            },
                            now,
                        );
                    }
                }
            }
            if let Some(name) = name_opt {
                item.name = name;
            }
            Some(item.clone())
        })
        .await
    {
        Ok((Some(updated), saved)) => {
            IpcResponse::ok(json!({ "schedule": updated, "schedules": saved }))
        }
        Ok((None, _)) => IpcResponse::err(404, "Zamanlama bulunamadı."),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn delete_schedule(backend: &AppBackend, id: &str) -> IpcResponse {
    if !is_valid_record_id(id) {
        return IpcResponse::err(400, "Invalid schedule identifier.");
    }
    let id_owned = id.to_string();
    match backend
        .store
        .update_schedules(move |schedules| {
            schedules.retain(|s| s.id != id_owned);
        })
        .await
    {
        Ok((_, saved)) => IpcResponse::ok(json!({ "schedules": saved })),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn run_schedule(backend: &AppBackend, id: &str) -> IpcResponse {
    if !is_valid_record_id(id) {
        return IpcResponse::err(400, "Invalid schedule identifier.");
    }
    let (schedule, report) = match backend.daemon.execute_schedule_now(id).await {
        Ok(pair) => pair,
        Err(sweeper_core::SweeperError::NotFound(msg)) => return IpcResponse::err(404, msg),
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let scan_result = backend.daemon.shared_latest_scan().await;

    IpcResponse::ok(json!({
        "schedule": schedule,
        "report": report,
        "schedules": state.schedules,
        "reports": state.reports,
        "scanResult": scan_result.as_deref().or(state.last_scan_snapshot.as_ref()),
        "backgroundScan": state.background_scan,
    }))
}

async fn updater_check(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    // Repository is strictly locked to official rradaa/SweeperWin.
    let include_prereleases = payload
        .get("includePrereleases")
        .and_then(Value::as_bool)
        .unwrap_or(state.updater.include_prereleases);

    let _ = backend
        .store
        .update_updater(UpdaterPatch {
            github_owner: Some(OFFICIAL_GITHUB_OWNER.into()),
            github_repo: Some(OFFICIAL_GITHUB_REPO.into()),
            include_prereleases: Some(include_prereleases),
            ..Default::default()
        })
        .await;

    let result = backend
        .updater
        .check_github_updates(
            Some(OFFICIAL_GITHUB_OWNER),
            Some(OFFICIAL_GITHUB_REPO),
            include_prereleases,
            Some(APP_VERSION),
        )
        .await;
    to_value(result)
}

async fn updater_install(backend: &AppBackend) -> IpcResponse {
    let _op_guard = CriticalOpGuard::enter();
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    to_value(
        backend
            .updater
            .download_and_install_update(
                Some(OFFICIAL_GITHUB_OWNER),
                Some(OFFICIAL_GITHUB_REPO),
                state.updater.include_prereleases,
            )
            .await,
    )
}

async fn update_settings(backend: &AppBackend, payload: &Value) -> IpcResponse {
    if let Some(p) = payload.get("preferences").and_then(Value::as_object) {
        let mut patch = PreferencesPatch::default();
        if let Some(v) = p.get("language") {
            patch.language = serde_json::from_value::<LanguagePreference>(v.clone()).ok();
        }
        if let Some(v) = p.get("theme") {
            patch.theme = serde_json::from_value::<ThemeMode>(v.clone()).ok();
        }
        if let Some(v) = p.get("accent") {
            patch.accent = serde_json::from_value::<AccentTheme>(v.clone()).ok();
        }
        if let Some(v) = p.get("density") {
            patch.density = serde_json::from_value::<DensityMode>(v.clone()).ok();
        }
        if p.get("selectedCategories")
            .and_then(Value::as_array)
            .is_some()
        {
            patch.selected_categories = Some(parse_category_array(p.get("selectedCategories")));
        }
        if let Some(v) = p.get("autoScanLeftovers").and_then(Value::as_bool) {
            patch.auto_scan_leftovers = Some(v);
        }
        if let Err(e) = backend.store.update_preferences(patch).await {
            return IpcResponse::err(500, e.to_string());
        }
    }

    if let Some(e) = payload.get("engine").and_then(Value::as_object) {
        let auto_profile = detect_auto_engine_profile();
        let patch = EnginePatch {
            concurrency_limit: Some(auto_profile.concurrency_limit),
            shred_chunk_size_kb: Some(auto_profile.shred_chunk_size_kb),
            auto_tuned: Some(true),
            profile_tier: Some(auto_profile.profile_tier),
            min_file_age_days: e
                .get("minFileAgeDays")
                .and_then(Value::as_f64)
                .map(|v| clamp_u32(Some(v), 0, 365, 0)),
        };
        if let Err(err) = backend.store.update_engine(patch).await {
            return IpcResponse::err(500, err.to_string());
        }
    }

    if let Some(u) = payload.get("updater").and_then(Value::as_object) {
        let mut patch = UpdaterPatch {
            github_owner: Some(OFFICIAL_GITHUB_OWNER.into()),
            github_repo: Some(OFFICIAL_GITHUB_REPO.into()),
            ..Default::default()
        };
        if let Some(v) = u.get("autoCheckOnStartup").and_then(Value::as_bool) {
            patch.auto_check_on_startup = Some(v);
        }
        if let Some(v) = u.get("includePrereleases").and_then(Value::as_bool) {
            patch.include_prereleases = Some(v);
        }
        if let Err(err) = backend.store.update_updater(patch).await {
            return IpcResponse::err(500, err.to_string());
        }
    }

    match backend.store.shared_state().await {
        Ok(state) => IpcResponse::ok(json!({ "state": state.as_ref() })),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn sandbox_reset(backend: &AppBackend) -> IpcResponse {
    if get_environment_mode() == EnvironmentMode::WindowsNative {
        return IpcResponse::err(
            403,
            "Sandbox sıfırlama yalnızca sandbox modunda kullanılabilir.",
        );
    }
    match reset_sandbox_files().await {
        Ok((files_created, total_bytes)) => {
            match backend
                .daemon
                .refresh_and_persist_scan_snapshot(ScanMode::Manual)
                .await
            {
                Ok((scan_result, background_scan)) => IpcResponse::ok(json!({
                    "filesCreated": files_created,
                    "totalBytes": total_bytes,
                    "scanResult": scan_result,
                    "backgroundScan": background_scan,
                })),
                Err(_) => IpcResponse::ok(json!({
                    "filesCreated": files_created,
                    "totalBytes": total_bytes,
                })),
            }
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

type TimedCacheSlot<T> = std::sync::OnceLock<tokio::sync::RwLock<Option<(std::time::Instant, T)>>>;
type KeyedTimedCacheSlot<T> =
    std::sync::OnceLock<tokio::sync::RwLock<Option<(std::time::Instant, u64, T)>>>;

static STARTUP_COUNT_CACHE: TimedCacheSlot<usize> = std::sync::OnceLock::new();
static PROGRAMS_CACHE: TimedCacheSlot<sw_programs::ProgramsSnapshot> = std::sync::OnceLock::new();
static TOOLS_OVERVIEW_CACHE: KeyedTimedCacheSlot<sw_tools::ToolsOverview> =
    std::sync::OnceLock::new();
static AUTORUN_CACHE: TimedCacheSlot<Vec<sw_tools::AutorunItem>> = std::sync::OnceLock::new();
static CONTEXT_MENU_CACHE: TimedCacheSlot<Vec<sw_tools::ContextMenuItem>> =
    std::sync::OnceLock::new();

fn startup_cache() -> &'static tokio::sync::RwLock<Option<(std::time::Instant, usize)>> {
    STARTUP_COUNT_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

fn programs_cache(
) -> &'static tokio::sync::RwLock<Option<(std::time::Instant, sw_programs::ProgramsSnapshot)>> {
    PROGRAMS_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

fn tools_overview_cache(
) -> &'static tokio::sync::RwLock<Option<(std::time::Instant, u64, sw_tools::ToolsOverview)>> {
    TOOLS_OVERVIEW_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

fn autorun_cache(
) -> &'static tokio::sync::RwLock<Option<(std::time::Instant, Vec<sw_tools::AutorunItem>)>> {
    AUTORUN_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

fn context_menu_cache(
) -> &'static tokio::sync::RwLock<Option<(std::time::Instant, Vec<sw_tools::ContextMenuItem>)>> {
    CONTEXT_MENU_CACHE.get_or_init(|| tokio::sync::RwLock::new(None))
}

async fn invalidate_programs_cache() {
    *programs_cache().write().await = None;
}

async fn invalidate_tools_caches() {
    *tools_overview_cache().write().await = None;
    *autorun_cache().write().await = None;
    *context_menu_cache().write().await = None;
    *startup_cache().write().await = None;
}

async fn cached_autorun_items(force_refresh: bool) -> Vec<sw_tools::AutorunItem> {
    if !force_refresh {
        if let Some((ts, ref items)) = *autorun_cache().read().await {
            if ts.elapsed() < std::time::Duration::from_secs(45) {
                return items.clone();
            }
        }
    }
    let items = sw_tools::list_autorun_items().await;
    *startup_cache().write().await = Some((std::time::Instant::now(), items.len()));
    *autorun_cache().write().await = Some((std::time::Instant::now(), items.clone()));
    items
}

async fn cached_context_menu_items(force_refresh: bool) -> Vec<sw_tools::ContextMenuItem> {
    if !force_refresh {
        if let Some((ts, ref items)) = *context_menu_cache().read().await {
            if ts.elapsed() < std::time::Duration::from_secs(60) {
                return items.clone();
            }
        }
    }
    let items = sw_tools::list_context_menu_items().await;
    *context_menu_cache().write().await = Some((std::time::Instant::now(), items.clone()));
    items
}

async fn cached_tools_overview(threshold_mb: u64, force_refresh: bool) -> sw_tools::ToolsOverview {
    if !force_refresh {
        if let Some((ts, cached_thr, ref ov)) = *tools_overview_cache().read().await {
            if cached_thr == threshold_mb && ts.elapsed() < std::time::Duration::from_secs(45) {
                return ov.clone();
            }
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let _guard = ToolScanCancelGuard::register(Arc::clone(&cancel));
    let ov = sw_tools::get_tools_overview_cancellable(threshold_mb, Arc::clone(&cancel)).await;
    if !cancel.load(Ordering::SeqCst) {
        *tools_overview_cache().write().await =
            Some((std::time::Instant::now(), threshold_mb, ov.clone()));
        *startup_cache().write().await = Some((std::time::Instant::now(), ov.startup_count));
    }
    ov
}

static LAST_STARTUP_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static STARTUP_REFRESH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

async fn cached_startup_count_async() -> usize {
    if let Some((ts, count)) = *startup_cache().read().await {
        LAST_STARTUP_COUNT.store(count, Ordering::Relaxed);
        if ts.elapsed() < std::time::Duration::from_secs(60) {
            return count;
        }
    }
    if let Some((ts, ref items)) = *autorun_cache().read().await {
        let count = items.len();
        LAST_STARTUP_COUNT.store(count, Ordering::Relaxed);
        if ts.elapsed() < std::time::Duration::from_secs(45) {
            *startup_cache().write().await = Some((std::time::Instant::now(), count));
            return count;
        }
    }
    if STARTUP_REFRESH_IN_FLIGHT
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        tokio::spawn(async {
            let count = cached_autorun_items(false).await.len();
            LAST_STARTUP_COUNT.store(count, Ordering::Relaxed);
            STARTUP_REFRESH_IN_FLIGHT.store(false, Ordering::SeqCst);
        });
    }
    LAST_STARTUP_COUNT.load(Ordering::Relaxed)
}

fn scope_scan_junk_bytes_to_drive(
    scan: &sweeper_core::types::DeepScanResult,
    system_drive_prefix: &str,
) -> u64 {
    let prefix_norm = system_drive_prefix
        .trim_end_matches(['\\', '/'])
        .to_ascii_uppercase();
    if prefix_norm.len() < 2 || !prefix_norm.ends_with(':') {
        return scan.total_bytes;
    }
    let drive_root = format!("{prefix_norm}\\");
    if !scan.truncated && !scan.files.is_empty() {
        let mut sum = 0u64;
        let mut any_drive_path = false;
        for f in &scan.files {
            let up = f
                .display_path
                .trim()
                .trim_start_matches(r"\\?\")
                .to_ascii_uppercase();
            if up.len() >= 2 && up.as_bytes()[1] == b':' {
                any_drive_path = true;
                if up.starts_with(&drive_root) {
                    sum = sum.saturating_add(f.size_bytes);
                }
            }
        }
        if any_drive_path {
            return sum;
        }
    }
    if !scan.categories.is_empty() {
        let mut sum = 0u64;
        let mut any_drive_path = false;
        for cat in &scan.categories {
            let up = cat
                .windows_path
                .trim()
                .trim_start_matches(r"\\?\")
                .to_ascii_uppercase();
            if up.len() >= 2 && up.as_bytes()[1] == b':' {
                any_drive_path = true;
                if up.starts_with(&drive_root) {
                    sum = sum.saturating_add(cat.total_bytes);
                }
            }
        }
        if any_drive_path {
            return sum;
        }
    }
    scan.total_bytes
}

async fn telemetry_get(backend: &AppBackend) -> IpcResponse {
    let latest = backend.daemon.shared_latest_scan().await;
    let fallback = if latest.is_none() {
        backend.store.shared_state().await.ok()
    } else {
        None
    };
    let sys_root = get_system_drive_root();
    let sys_drive_str = sys_root.to_string_lossy();
    let drive_letter = if sys_drive_str.len() >= 2 && sys_drive_str.as_bytes()[1] == b':' {
        sys_drive_str[..2].to_uppercase()
    } else {
        "C:".to_string()
    };
    let junk_bytes = latest
        .as_deref()
        .or_else(|| fallback.as_ref()?.last_scan_snapshot.as_ref())
        .map(|s| scope_scan_junk_bytes_to_drive(s, &drive_letter))
        .unwrap_or(0);
    let startup_count = cached_startup_count_async().await;
    to_value(sw_telemetry::collect_system_telemetry(junk_bytes, startup_count).await)
}

async fn reports_summary(
    backend: &AppBackend,
    period: &str,
    kind: Option<&str>,
    offset: usize,
    limit: Option<usize>,
) -> IpcResponse {
    let state = match backend.store.shared_state().await {
        Ok(s) => s,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    let history = sw_programs::list_uninstall_history().await;
    to_value(sw_reports::build_reports_summary_filtered(
        &state.reports,
        &history,
        period,
        kind,
        offset,
        limit.or(Some(200)),
    ))
}

async fn programs_get(force_refresh: bool) -> IpcResponse {
    if !force_refresh {
        if let Some((ts, ref snap)) = *programs_cache().read().await {
            if ts.elapsed() < std::time::Duration::from_secs(45) {
                return to_value(snap);
            }
        }
    }
    let (desktop, uwp, watched, extensions) = tokio::join!(
        sw_programs::list_desktop_programs(),
        sw_programs::list_uwp_apps(),
        sw_programs::list_traced_programs(),
        sw_programs::list_browser_extensions(),
    );
    let total_desktop_bytes: u64 = desktop.iter().map(|p| p.size_bytes).sum();
    let broken_count = desktop.iter().filter(|p| p.is_broken).count();
    let snap = sw_programs::ProgramsSnapshot {
        desktop,
        uwp,
        watched,
        extensions,
        total_desktop_bytes,
        broken_count,
    };
    *programs_cache().write().await = Some((std::time::Instant::now(), snap.clone()));
    to_value(snap)
}

fn parse_operation_id(payload: &Value) -> Result<String, IpcResponse> {
    match payload.get("operationId") {
        None | Some(Value::Null) => Ok(random_id("uninst")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.len() > 128 {
                Err(IpcResponse::err(
                    400,
                    "Geçerli bir işlem kimliği (operationId) gerekli.",
                ))
            } else {
                Ok(trimmed.to_string())
            }
        }
        Some(_) => Err(IpcResponse::err(
            400,
            "Geçerli bir işlem kimliği (operationId) gerekli.",
        )),
    }
}

async fn programs_uninstall(payload: &Value, mode: &str) -> IpcResponse {
    let operation_id = match parse_operation_id(payload) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Ok(program) = serde_json::from_value::<sw_programs::InstalledProgram>(
        payload.get("program").cloned().unwrap_or(Value::Null),
    ) else {
        return IpcResponse::err(400, "Geçersiz program bilgisi.");
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let Ok(_cancel_guard) = UninstallCancelGuard::register(operation_id, Arc::clone(&cancel_flag))
    else {
        return IpcResponse::err_with_code(409, "operation_busy", "Bu işlem kimliği zaten aktif.");
    };
    let _op_guard = CriticalOpGuard::enter();
    let close_running = payload
        .get("closeRunning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let app_settings = sw_settings::load_settings().await;
    let rp_outcome = if app_settings.pre_uninstall_restore_point {
        Some(sw_backup::create_system_restore_point_detailed(&program.name).await)
    } else {
        None
    };
    let outcome = sw_programs::uninstall_program_cancellable_opts(
        &program,
        mode,
        close_running,
        app_settings.check_running_processes,
        Some(cancel_flag),
    )
    .await;
    invalidate_programs_cache().await;
    let mut val = match serde_json::to_value(outcome) {
        Ok(v) => v,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    if let (Some(obj), Some(rp)) = (val.as_object_mut(), rp_outcome.as_ref()) {
        obj.insert("restorePointCreated".into(), json!(rp.created));
        obj.insert("restorePointMessage".into(), json!(rp.message));
    }
    IpcResponse::ok(val)
}

async fn programs_uninstall_cancel(payload: &Value) -> IpcResponse {
    let Some(operation_id) = payload
        .get("operationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
    else {
        return IpcResponse::err(400, "Geçerli bir işlem kimliği (operationId) gerekli.");
    };
    let cancelled = cancel_uninstall_by_id(operation_id);
    IpcResponse::ok(json!({ "ok": true, "cancelled": cancelled }))
}

async fn programs_multi_uninstall(payload: &Value) -> IpcResponse {
    let operation_id = match parse_operation_id(payload) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(arr) = payload.get("programs").and_then(Value::as_array) else {
        return IpcResponse::err(400, "Program listesi eksik.");
    };
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let Ok(_cancel_guard) = UninstallCancelGuard::register(operation_id, Arc::clone(&cancel_flag))
    else {
        return IpcResponse::err_with_code(409, "operation_busy", "Bu işlem kimliği zaten aktif.");
    };
    let _op_guard = CriticalOpGuard::enter();
    let close_running = payload
        .get("closeRunning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let app_settings = sw_settings::load_settings().await;
    let rp_outcome = if app_settings.pre_uninstall_restore_point && !arr.is_empty() {
        Some(sw_backup::create_system_restore_point_detailed("SweeperWin Toplu Kaldırma").await)
    } else {
        None
    };
    let mut outcomes = Vec::with_capacity(arr.len());
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    for (idx, item) in arr.iter().enumerate() {
        if cancel_flag.load(Ordering::SeqCst) {
            break;
        }
        if let Ok(program) = serde_json::from_value::<sw_programs::InstalledProgram>(item.clone()) {
            #[cfg(windows)]
            if idx > 0 {
                let is_msi_item = program.windows_installer
                    || program
                        .uninstall_string
                        .to_ascii_lowercase()
                        .contains("msiexec")
                    || program
                        .uninstall_string
                        .to_ascii_lowercase()
                        .contains(".msi");
                if is_msi_item {
                    sw_programs::wait_for_msiexec_idle_cancellable(
                        std::time::Duration::from_secs(30),
                        Some(Arc::clone(&cancel_flag)),
                    )
                    .await;
                }
            }
            #[cfg(not(windows))]
            let _ = idx;

            let mode = if program.is_broken {
                "force"
            } else {
                "standard"
            };
            let out = sw_programs::uninstall_program_cancellable_opts(
                &program,
                mode,
                close_running,
                app_settings.check_running_processes,
                Some(Arc::clone(&cancel_flag)),
            )
            .await;
            if out.success {
                succeeded_count += 1;
            } else {
                failed_count += 1;
            }
            outcomes.push(out);
        }
    }
    invalidate_programs_cache().await;
    let mut resp = json!({
        "outcomes": outcomes,
        "succeededCount": succeeded_count,
        "failedCount": failed_count,
    });
    if let (Some(obj), Some(rp)) = (resp.as_object_mut(), rp_outcome.as_ref()) {
        obj.insert("restorePointCreated".into(), json!(rp.created));
        obj.insert("restorePointMessage".into(), json!(rp.message));
    }
    IpcResponse::ok(resp)
}

async fn programs_traced_add(payload: &Value) -> IpcResponse {
    let Ok(program) = serde_json::from_value::<sw_programs::InstalledProgram>(
        payload.get("program").cloned().unwrap_or(Value::Null),
    ) else {
        return IpcResponse::err(400, "Geçersiz program bilgisi.");
    };
    let _op_guard = CriticalOpGuard::enter();
    match sw_programs::save_traced_program(program).await {
        Ok(list) => {
            invalidate_programs_cache().await;
            IpcResponse::ok(json!({ "watched": list }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn programs_traced_remove(payload: &Value) -> IpcResponse {
    let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
    match sw_programs::remove_traced_program(id).await {
        Ok(list) => {
            invalidate_programs_cache().await;
            IpcResponse::ok(json!({ "watched": list }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn programs_extension_remove(payload: &Value) -> IpcResponse {
    let path = payload.get("path").and_then(Value::as_str).unwrap_or("");
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Extension");
    let browser = payload
        .get("browser")
        .and_then(Value::as_str)
        .unwrap_or("Browser");
    let close_browser = payload
        .get("closeBrowser")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let managed_by_policy = payload
        .get("managedByPolicy")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match sw_programs::remove_browser_extension(
        path,
        name,
        browser,
        close_browser,
        managed_by_policy,
    )
    .await
    {
        Ok(outcome) => {
            invalidate_programs_cache().await;
            to_value(outcome)
        }
        Err(e) => IpcResponse::err(400, e.to_string()),
    }
}

async fn load_active_programs_for_leftovers() -> Vec<sw_programs::InstalledProgram> {
    let cached = programs_cache().read().await;
    if let Some((ts, ref snap)) = *cached {
        if ts.elapsed() < std::time::Duration::from_secs(45) {
            let mut all =
                Vec::with_capacity(snap.desktop.len() + snap.uwp.len() + snap.watched.len());
            all.extend(snap.desktop.iter().cloned());
            all.extend(snap.uwp.iter().cloned());
            for w in &snap.watched {
                all.push(sw_programs::InstalledProgram {
                    id: w.id.clone(),
                    name: w.name.clone(),
                    install_location: w.install_location.clone(),
                    kind: "watched".into(),
                    ..Default::default()
                });
            }
            return all;
        }
    }
    drop(cached);
    let mut all = sw_programs::list_desktop_programs().await;
    all.extend(sw_programs::list_uwp_apps().await);
    for w in sw_programs::list_traced_programs().await {
        all.push(sw_programs::InstalledProgram {
            id: w.id,
            name: w.name,
            install_location: w.install_location,
            kind: "watched".into(),
            ..Default::default()
        });
    }
    all
}

const LEFTOVER_PREVIEW_TTL_SECS: u64 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftoverSelectError {
    Expired,
    InvalidSelection,
    NonSelectable,
    UnsupportedFileMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftoverPageError {
    Expired,
    InvalidCursor,
}

struct LeftoverScanIndex {
    registry_indices: Vec<usize>,
    first_page_indices: Vec<usize>,
}

fn index_leftover_items(
    items: &[sw_leftovers::LeftoverItem],
    page_size: usize,
) -> LeftoverScanIndex {
    let mut registry_indices = Vec::new();
    let mut first_page_indices = Vec::with_capacity(items.len().min(page_size.saturating_add(64)));
    for (idx, item) in items.iter().enumerate() {
        if item.category == sw_leftovers::LeftoverCategory::Registry {
            if registry_indices.len() < page_size {
                first_page_indices.push(idx);
            }
            registry_indices.push(idx);
        } else {
            first_page_indices.push(idx);
        }
    }
    LeftoverScanIndex {
        registry_indices,
        first_page_indices,
    }
}

struct FirstPageItemRefs<'a> {
    items: Vec<&'a sw_leftovers::LeftoverItem>,
    #[cfg(test)]
    serialized_count: Option<&'a AtomicUsize>,
}

impl serde::Serialize for FirstPageItemRefs<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.items.len()))?;
        for item in &self.items {
            #[cfg(test)]
            if let Some(counter) = self.serialized_count {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            seq.serialize_element(item)?;
        }
        seq.end()
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct LeftoverScanResponseRef<'a> {
    issues: &'a [String],
    coverage: &'a [sw_leftovers::ProviderResult],
    registry_coverage: &'a [sw_leftovers::registry::RegistryCoverage],
    registry_total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    registry_next_cursor: Option<&'a str>,
    program_name: &'a str,
    level: sw_leftovers::LeftoverScanLevel,
    items: FirstPageItemRefs<'a>,
    total_bytes: u64,
    duration_ms: u64,
    protected_publishers: &'a [String],
    scan_id: &'a str,
    expires_in_sec: u64,
    file_capabilities: sw_leftovers::LeftoverFileCapabilities,
}

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

fn prepare_leftover_scan_response(
    scan_id: String,
    request: sw_leftovers::LeftoverScanRequest,
    report: sw_leftovers::LeftoverScanReport,
    page_size: usize,
    #[cfg(test)] serialized_counter: Option<&AtomicUsize>,
) -> Result<(Value, LeftoverPreview), String> {
    let sw_leftovers::LeftoverScanReport {
        issues,
        coverage,
        registry_coverage,
        program_name,
        level,
        items,
        total_bytes,
        duration_ms,
        protected_publishers,
        registry_plan,
        ..
    } = report;

    let index = index_leftover_items(&items, page_size);
    let registry_total = index.registry_indices.len();
    let next_cursor = (registry_total > page_size).then(|| page_size.to_string());
    let mut first_page_refs = Vec::with_capacity(index.first_page_indices.len());
    for idx in index.first_page_indices {
        if let Some(item) = items.get(idx) {
            first_page_refs.push(item);
        }
    }

    let response = LeftoverScanResponseRef {
        issues: &issues,
        coverage: &coverage,
        registry_coverage: &registry_coverage,
        registry_total,
        registry_next_cursor: next_cursor.as_deref(),
        program_name: &program_name,
        level,
        items: FirstPageItemRefs {
            items: first_page_refs,
            #[cfg(test)]
            serialized_count: serialized_counter,
        },
        total_bytes,
        duration_ms,
        protected_publishers: &protected_publishers,
        scan_id: &scan_id,
        expires_in_sec: LEFTOVER_PREVIEW_TTL_SECS,
        file_capabilities: sw_leftovers::leftover_file_capabilities(),
    };

    let value = serde_json::to_value(&response)
        .map_err(|e| format!("Kalıntı tarama yanıtı serileştirilemedi: {e}"))?;

    let preview = LeftoverPreview {
        scan_id,
        created: std::time::Instant::now(),
        request,
        items,
        registry_indices: index.registry_indices,
        registry_plan,
    };

    Ok((value, preview))
}

fn parse_leftover_page_cursor(val: Option<&Value>) -> Result<usize, &'static str> {
    match val {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<usize>().map_err(|_| "Geçersiz sayfa imleci.")
        }
        _ => Err("Geçersiz sayfa imleci."),
    }
}

struct LeftoverPreview {
    scan_id: String,
    created: std::time::Instant,
    request: sw_leftovers::LeftoverScanRequest,
    items: Vec<sw_leftovers::LeftoverItem>,
    registry_indices: Vec<usize>,
    registry_plan: Option<sw_leftovers::registry::RegistryPlan>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeftoverSelection {
    scan_id: String,
    item_ids: Vec<String>,
    delete_mode: sw_leftovers::LeftoverDeleteMode,
}

impl LeftoverPreview {
    fn page_registry(
        &self,
        cursor: usize,
        page_size: usize,
    ) -> Result<(Vec<sw_leftovers::LeftoverItem>, Option<String>, usize), LeftoverPageError> {
        if self.created.elapsed() >= std::time::Duration::from_secs(LEFTOVER_PREVIEW_TTL_SECS) {
            return Err(LeftoverPageError::Expired);
        }
        let total = self.registry_indices.len();
        if cursor > total {
            return Err(LeftoverPageError::InvalidCursor);
        }
        let end = cursor.saturating_add(page_size).min(total);
        let slice = self
            .registry_indices
            .get(cursor..end)
            .ok_or(LeftoverPageError::InvalidCursor)?;
        let mut page = Vec::with_capacity(slice.len());
        for &idx in slice {
            if let Some(item) = self.items.get(idx) {
                page.push(item.clone());
            }
        }
        let next_cursor = (end < total).then(|| end.to_string());
        Ok((page, next_cursor, total))
    }

    fn select(
        &self,
        selection: LeftoverSelection,
    ) -> Result<sw_leftovers::LeftoverCleanRequest, LeftoverSelectError> {
        if self.created.elapsed() >= std::time::Duration::from_secs(LEFTOVER_PREVIEW_TTL_SECS) {
            return Err(LeftoverSelectError::Expired);
        }
        if selection.scan_id != self.scan_id
            || selection.item_ids.is_empty()
            || selection.item_ids.len() > self.items.len()
        {
            return Err(LeftoverSelectError::InvalidSelection);
        }
        let ids: HashSet<_> = selection.item_ids.iter().collect();
        if ids.len() != selection.item_ids.len() {
            return Err(LeftoverSelectError::InvalidSelection);
        }
        let items: Vec<_> = self
            .items
            .iter()
            .filter(|i| ids.contains(&i.id))
            .cloned()
            .collect();
        if items.len() != ids.len() {
            return Err(LeftoverSelectError::InvalidSelection);
        }
        // SPEC §2.9: reject the entire batch upfront if ANY selected item is non-selectable.
        if items.iter().any(|i| !i.decision.selectable) {
            return Err(LeftoverSelectError::NonSelectable);
        }
        // Reject overlapping ancestor/descendant OR un-planned registry selections upfront.
        let selected_reg: Vec<_> = items
            .iter()
            .filter(|i| i.category == sw_leftovers::LeftoverCategory::Registry)
            .collect();
        if !selected_reg.is_empty() {
            let Some(plan) = &self.registry_plan else {
                return Err(LeftoverSelectError::InvalidSelection);
            };
            let mut reg_entries = Vec::with_capacity(selected_reg.len());
            for it in selected_reg {
                let Some(entry) = plan.entries.get(&it.id) else {
                    return Err(LeftoverSelectError::InvalidSelection);
                };
                reg_entries.push(entry);
            }
            for i in 0..reg_entries.len() {
                for j in (i + 1)..reg_entries.len() {
                    if sw_leftovers::registry::plan::selections_overlap(
                        reg_entries[i],
                        reg_entries[j],
                    ) {
                        return Err(LeftoverSelectError::InvalidSelection);
                    }
                }
            }
        }
        if items
            .iter()
            .any(|i| sw_leftovers::is_file_leftover_category(i.category))
            && !sw_leftovers::is_file_delete_mode_supported(selection.delete_mode)
        {
            return Err(LeftoverSelectError::UnsupportedFileMode);
        }
        Ok(sw_leftovers::LeftoverCleanRequest {
            program_name: self.request.program_name.clone(),
            program_id: self.request.program_id.clone(),
            kind: self.request.kind.clone(),
            browser: self.request.browser.clone(),
            items,
            delete_mode: selection.delete_mode,
            schedule_locked_on_reboot: false,
            registry_plan: self.registry_plan.clone(),
        })
    }
}

struct LeftoverJobGuard {
    id: String,
}

impl Drop for LeftoverJobGuard {
    fn drop(&mut self) {
        let id = self.id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let removed = {
                    let mut jobs = LEFTOVER_JOBS.lock().await;
                    let pos = jobs.iter().position(|(key, _)| key == &id);
                    pos.map(|idx| jobs.remove(idx).1)
                };
                if let Some(job) = removed {
                    let (phase, visited) = job.progress();
                    let snap = job.registry_tracker().snapshot();
                    let mut recent = RECENT_JOB_STATES.lock().await;
                    recent.retain(|(_, ts, _)| ts.elapsed().as_secs() < 30);
                    recent.insert(
                        0,
                        (
                            id,
                            std::time::Instant::now(),
                            json!({
                                "phase": phase,
                                "visited": visited,
                                "cancelled": job.cancelled(),
                                "finished": true,
                                "registryProgress": snap,
                            }),
                        ),
                    );
                    recent.truncate(32);
                }
            });
        }
    }
}

type LeftoverJob = sw_leftovers::jobs::Job;
static LEFTOVER_PREVIEWS: tokio::sync::Mutex<Vec<LeftoverPreview>> =
    tokio::sync::Mutex::const_new(Vec::new());
static LEFTOVER_JOBS: tokio::sync::Mutex<Vec<(String, LeftoverJob)>> =
    tokio::sync::Mutex::const_new(Vec::new());
static RECENT_JOB_STATES: tokio::sync::Mutex<Vec<(String, std::time::Instant, Value)>> =
    tokio::sync::Mutex::const_new(Vec::new());

async fn register_leftover_job(id: &str) -> Option<LeftoverJob> {
    let mut jobs = LEFTOVER_JOBS.lock().await;
    if id.is_empty() || id.len() > 96 || jobs.len() >= 8 || jobs.iter().any(|(key, _)| key == id) {
        return None;
    }
    let job = LeftoverJob::default();
    job.phase("Envanter okunuyor");
    jobs.push((id.to_owned(), job.clone()));
    Some(job)
}

async fn leftover_progress(payload: &Value, cancel: bool) -> IpcResponse {
    let id = payload["jobId"].as_str().unwrap_or_default();
    if id.is_empty() {
        return IpcResponse::err(400, "jobId gerekli.");
    }
    {
        let jobs = LEFTOVER_JOBS.lock().await;
        if let Some((_, job)) = jobs.iter().find(|(key, _)| key == id) {
            if cancel {
                job.cancel();
            }
            let (phase, visited) = job.progress();
            let registry_progress = job.registry_tracker().snapshot();
            return IpcResponse::ok(json!({
                "phase": phase,
                "visited": visited,
                "cancelled": job.cancelled(),
                "registryProgress": registry_progress,
            }));
        }
    }
    let mut recent = RECENT_JOB_STATES.lock().await;
    recent.retain(|(_, ts, _)| ts.elapsed().as_secs() < 30);
    if let Some((_, _, body)) = recent.iter().find(|(key, _, _)| key == id) {
        return IpcResponse::ok(body.clone());
    }
    IpcResponse::err(404, "Bilinmeyen iş kimliği (jobId).")
}

const REGISTRY_PAGE_SIZE: usize = 200;

async fn programs_leftovers_page(payload: &Value) -> IpcResponse {
    let Some(scan_id) = payload
        .get("scanId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return IpcResponse::err(400, "scanId gerekli.");
    };
    let cursor = match parse_leftover_page_cursor(payload.get("cursor")) {
        Ok(c) => c,
        Err(msg) => return IpcResponse::err(400, msg),
    };
    let page_result = {
        let mut previews = LEFTOVER_PREVIEWS.lock().await;
        let Some(index) = previews.iter().position(|p| p.scan_id == scan_id) else {
            return IpcResponse::err_with_code(
                409,
                "scan_not_found",
                "Tarama kaydı bulunamadı veya daha önce kullanıldı. Yeniden tarayın.",
            );
        };
        let res = previews[index].page_registry(cursor, REGISTRY_PAGE_SIZE);
        if matches!(res, Err(LeftoverPageError::Expired)) {
            previews.remove(index);
        }
        res
    };
    match page_result {
        Ok((page, next_cursor, total)) => IpcResponse::ok(json!({
            "items": page,
            "registryNextCursor": next_cursor,
            "registryTotal": total,
        })),
        Err(LeftoverPageError::Expired) => {
            IpcResponse::err_with_code(409, "scan_expired", "Tarama süresi doldu. Yeniden tarayın.")
        }
        Err(LeftoverPageError::InvalidCursor) => IpcResponse::err(400, "Geçersiz sayfa imleci."),
    }
}

async fn programs_leftovers_scan(payload: &Value) -> IpcResponse {
    let Ok(req) = serde_json::from_value::<sw_leftovers::LeftoverScanRequest>(payload.clone())
    else {
        return IpcResponse::err(400, "Geçersiz kalıntı tarama isteği.");
    };
    if !req.trace_files.is_empty() || !req.trace_registry_keys.is_empty() {
        return IpcResponse::err(
            400,
            "İzleme kayıtları yalnızca yerel tarayıcıdan alınabilir.",
        );
    }
    let job_id = payload["jobId"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| random_id("scan"));
    let Some(job) = register_leftover_job(&job_id).await else {
        return IpcResponse::err(409, "Tarama zaten çalışıyor veya iş sınırına ulaşıldı.");
    };
    let _job_guard = LeftoverJobGuard { id: job_id.clone() };
    let active_programs = load_active_programs_for_leftovers().await;
    let report = sw_leftovers::scan_with_job(req.clone(), &active_programs, job.clone()).await;
    LEFTOVER_JOBS.lock().await.retain(|(key, _)| key != &job_id);
    if job.cancelled() {
        return IpcResponse {
            status: 409,
            body: json!({
                "error": "Tarama iptal edildi.",
                "code": "scan_cancelled",
            }),
        };
    }
    let mut id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut id);
    let scan_id = hex::encode(id);

    let prepared = tokio::task::spawn_blocking(move || {
        prepare_leftover_scan_response(
            scan_id,
            req,
            report,
            REGISTRY_PAGE_SIZE,
            #[cfg(test)]
            None,
        )
    })
    .await;

    let (result, preview) = match prepared {
        Ok(Ok(pair)) => pair,
        Ok(Err(msg)) => return IpcResponse::err(500, msg),
        Err(e) => return IpcResponse::err(500, format!("Kalıntı yanıtı hazırlanamadı: {e}")),
    };

    let mut previews = LEFTOVER_PREVIEWS.lock().await;
    previews.retain(|p| p.created.elapsed().as_secs() < LEFTOVER_PREVIEW_TTL_SECS);
    previews.insert(0, preview);
    previews.truncate(16);
    drop(previews);
    IpcResponse::ok(result)
}

async fn programs_leftovers_clean(payload: &Value) -> IpcResponse {
    let Ok(selection) = serde_json::from_value::<LeftoverSelection>(payload.clone()) else {
        return IpcResponse::err(400, "Geçersiz kalıntı temizleme isteği.");
    };
    let job_id = selection.scan_id.clone();
    let (req, scan) = {
        let mut previews = LEFTOVER_PREVIEWS.lock().await;
        let Some(index) = previews.iter().position(|p| p.scan_id == job_id) else {
            return IpcResponse {
                status: 409,
                body: json!({
                    "error": "Tarama kaydı bulunamadı veya daha önce kullanıldı. Yeniden tarayın.",
                    "code": "scan_not_found",
                }),
            };
        };
        let req = match previews[index].select(selection) {
            Ok(req) => req,
            Err(LeftoverSelectError::Expired) => {
                previews.remove(index);
                return IpcResponse {
                    status: 409,
                    body: json!({
                        "error": "Tarama süresi doldu. Yeniden tarayın.",
                        "code": "scan_expired",
                    }),
                };
            }
            Err(LeftoverSelectError::NonSelectable) => {
                return IpcResponse {
                    status: 409,
                    body: json!({
                        "error": "Seçimde yalnızca raporlanan (silinemez) öğeler var.",
                        "code": "non_selectable",
                    }),
                };
            }
            Err(LeftoverSelectError::InvalidSelection) => {
                return IpcResponse {
                    status: 409,
                    body: json!({
                        "error": "Seçilen kalıntı öğeleri geçersiz. Yeniden tarayın.",
                        "code": "invalid_selection",
                    }),
                };
            }
            Err(LeftoverSelectError::UnsupportedFileMode) => {
                return IpcResponse {
                    status: 409,
                    body: json!({
                        "error": "Geri Dönüşüm Kutusu'na taşıma desteklenmiyor.",
                        "code": "unsupported_file_mode",
                        "fileCapabilities": sw_leftovers::leftover_file_capabilities(),
                    }),
                };
            }
        };
        (req, previews.remove(index))
    };
    let settings = sw_settings::load_settings().await;
    if sw_settings::is_program_excluded(
        &req.program_name,
        &scan.request.install_location,
        &settings,
    ) {
        return IpcResponse::err(409, "Uygulama hariç tutulanlar listesinde.");
    }
    let Some(job) = register_leftover_job(&job_id).await else {
        return IpcResponse::err(409, "İş sınırına ulaşıldı. Yeniden tarayın.");
    };
    let _job_guard = LeftoverJobGuard { id: job_id.clone() };
    let _op_guard = CriticalOpGuard::enter();
    let res = sw_leftovers::clean_with_job(req, job).await;
    LEFTOVER_JOBS.lock().await.retain(|(key, _)| key != &job_id);
    invalidate_programs_cache().await;
    invalidate_tools_caches().await;
    to_value(res)
}

async fn programs_icons(payload: &Value) -> IpcResponse {
    let items: Vec<sw_icons::IconLookupItem> = payload
        .get("programs")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let bounded: Vec<sw_icons::IconLookupItem> = items
        .into_iter()
        .take(sw_icons::MAX_ICON_BATCH_SIZE)
        .collect();
    let icons =
        tokio::task::spawn_blocking(move || sw_icons::extract_program_icons_batch(&bounded))
            .await
            .unwrap_or_default();
    IpcResponse::ok(json!({ "icons": icons }))
}

async fn programs_sizes(payload: &Value) -> IpcResponse {
    let items: Vec<sw_programs::ProgramSizeRequest> = payload
        .get("programs")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let sizes =
        tokio::task::spawn_blocking(move || sw_programs::compute_program_sizes_batch(&items))
            .await
            .unwrap_or_default();
    IpcResponse::ok(json!({ "sizes": sizes }))
}

async fn programs_pending_scans_list() -> IpcResponse {
    IpcResponse::ok(json!({ "items": sw_leftovers::list_pending_scans().await }))
}

async fn programs_pending_scans_add(payload: &Value) -> IpcResponse {
    let mut normalized = payload.clone();
    if let Some(obj) = normalized.as_object_mut() {
        obj.remove("snapshot");
        obj.entry("id").or_insert_with(|| json!(""));
        for opt_str_field in [
            "browser",
            "profile",
            "publisher",
            "installLocation",
            "uninstallString",
            "registryPath",
            "programId",
            "reason",
            "createdAt",
        ] {
            if obj.get(opt_str_field).is_some_and(Value::is_null) {
                obj.insert(opt_str_field.to_string(), json!(""));
            }
        }
    }
    let Ok(entry) = serde_json::from_value::<sw_leftovers::PendingLeftoverScan>(normalized) else {
        return IpcResponse::err(400, "Geçersiz bekleyen tarama verisi.");
    };
    match sw_leftovers::add_pending_scan(entry).await {
        Ok(items) => IpcResponse::ok(json!({ "items": items })),
        Err(e) => IpcResponse::err(400, e.to_string()),
    }
}

async fn programs_pending_scans_remove(payload: &Value) -> IpcResponse {
    let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
    match sw_leftovers::remove_pending_scan(id).await {
        Ok(items) => IpcResponse::ok(json!({ "items": items })),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn tools_autorun_toggle(payload: &Value) -> IpcResponse {
    let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let enabled = payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match sw_tools::toggle_autorun_item(id, name, enabled).await {
        Ok(ok) => {
            invalidate_tools_caches().await;
            let items = cached_autorun_items(true).await;
            IpcResponse::ok(json!({ "ok": ok, "items": items }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn backups_list(backend: &AppBackend) -> IpcResponse {
    let cfg = backend
        .store
        .shared_state()
        .await
        .map(|s| s.backup_config.clone())
        .unwrap_or_default();
    to_value(sw_backup::list_backups(cfg).await)
}

async fn backups_create(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(String::from);
    let kind = payload
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("registry");
    let cfg = backend
        .store
        .shared_state()
        .await
        .map(|s| s.backup_config.clone())
        .unwrap_or_default();
    match sw_backup::create_snapshot(name, kind, cfg.auto_restore_point).await {
        Ok(snapshot) => {
            let overview = sw_backup::list_backups(cfg).await;
            IpcResponse::created(json!({ "snapshot": snapshot, "overview": overview }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn backups_restore(payload: &Value) -> IpcResponse {
    let _op_guard = CriticalOpGuard::enter();
    let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
    match sw_backup::restore_snapshot(id).await {
        Ok(snapshot) => IpcResponse::ok(json!({ "restored": snapshot })),
        Err(e) => IpcResponse::err(400, e.to_string()),
    }
}

async fn backups_registry_restore(payload: &Value) -> IpcResponse {
    let _op_guard = CriticalOpGuard::enter();
    let Some(backup_id) = payload
        .get("backupId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
    else {
        return IpcResponse::err(400, "backupId gerekli.");
    };
    let job_id = payload
        .get("jobId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| random_id("rst"));
    let Some(job) = register_leftover_job(&job_id).await else {
        return IpcResponse::err(
            409,
            "Geri yükleme zaten çalışıyor veya iş sınırına ulaşıldı.",
        );
    };
    let _job_guard = LeftoverJobGuard { id: job_id.clone() };
    job.phase("Kayıt defteri geri yükleniyor");
    let tracker = job.registry_tracker();
    let cancel = job.cancel_flag();
    let tracker_ret = tracker.clone();
    let _writer_guard = sw_leftovers::registry::REGISTRY_WRITE_LOCK.lock().await;
    // Re-read fresh active inventory INSIDE the single-writer lock to block restoring over reinstalled apps.
    let fresh_inv = sw_programs::desktop_inventory(true).await;
    let inventory_complete = fresh_inv.is_some();
    let active_snaps: Vec<sw_leftovers::registry::plan::ActiveProgramSnapshot> = fresh_inv
        .unwrap_or_default()
        .into_iter()
        .map(|p| sw_leftovers::registry::plan::ActiveProgramSnapshot {
            id: p.id,
            name: p.name,
            install_location: p.install_location,
            display_icon: p.display_icon,
            uninstall_string: p.uninstall_string,
            registry_path: p.registry_path,
            registry_view: p.registry_view,
        })
        .collect();
    let results = tokio::task::spawn_blocking(move || {
        let backend = sw_leftovers::registry::windows::WindowsRegistryBackend::new();
        let storage = sw_leftovers::registry::recovery::DiskBackupStorage::default_backups_dir();
        sw_leftovers::registry::recovery::restore_registry_backup_checked(
            &backend,
            &storage,
            &backup_id,
            &active_snaps,
            inventory_complete,
            &tracker_ret,
            &cancel,
        )
    })
    .await
    .unwrap_or_default();
    IpcResponse::ok(json!({
        "registryResults": results,
        "registryProgress": tracker.snapshot(),
    }))
}

async fn backups_config(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let pre = payload
        .get("preCleanRegistryBackup")
        .and_then(Value::as_bool);
    let auto_rp = payload.get("autoRestorePoint").and_then(Value::as_bool);
    match backend.store.update_backup_config(pre, auto_rp).await {
        Ok(cfg) => to_value(cfg),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn backups_prune(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let keep_count = payload
        .get("keepCount")
        .and_then(Value::as_u64)
        .unwrap_or(5) as usize;
    let cfg = backend
        .store
        .shared_state()
        .await
        .map(|s| s.backup_config.clone())
        .unwrap_or_default();
    match sw_backup::prune_old_backups(keep_count, cfg).await {
        Ok(overview) => to_value(overview),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn backups_delete(backend: &AppBackend, id: &str) -> IpcResponse {
    match sw_backup::delete_snapshot(id).await {
        Ok(()) => {
            let cfg = backend
                .store
                .shared_state()
                .await
                .map(|s| s.backup_config.clone())
                .unwrap_or_default();
            let overview = sw_backup::list_backups(cfg).await;
            IpcResponse::ok(json!({ "deleted": true, "id": id, "overview": overview }))
        }
        Err(sweeper_core::SweeperError::NotFound(msg)) => IpcResponse::err(404, msg),
        Err(sweeper_core::SweeperError::InvalidInput(msg)) => IpcResponse::err(400, msg),
        Err(sweeper_core::SweeperError::SecurityViolation(msg)) => IpcResponse::err(403, msg),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn backups_preview(id: &str) -> IpcResponse {
    const MAX_PREVIEW_KEYS: usize = 250;
    match sw_backup::preview_snapshot_keys(id).await {
        Ok(all_keys) => {
            let total_keys = all_keys.len();
            let truncated = total_keys > MAX_PREVIEW_KEYS;
            let keys: Vec<String> = all_keys.into_iter().take(MAX_PREVIEW_KEYS).collect();
            IpcResponse::ok(json!({
                "id": id,
                "keys": keys,
                "totalKeys": total_keys,
                "truncated": truncated,
            }))
        }
        Err(sweeper_core::SweeperError::NotFound(msg)) => IpcResponse::err(404, msg),
        Err(sweeper_core::SweeperError::InvalidInput(msg)) => IpcResponse::err(400, msg),
        Err(sweeper_core::SweeperError::SecurityViolation(msg)) => IpcResponse::err(403, msg),
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn app_settings_get() -> IpcResponse {
    let settings = sw_settings::load_settings().await;
    IpcResponse::ok(json!({
        "settings": settings,
        "settingsPath": sw_settings::display_settings_path(),
    }))
}

async fn app_settings_put(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let Some(obj) = payload.as_object() else {
        return IpcResponse::err(400, "Geçersiz ayar gövdesi (JSON nesnesi bekleniyor).");
    };
    let current = sw_settings::load_settings().await;
    let mut probe_val = match serde_json::to_value(&current) {
        Ok(v) => v,
        Err(e) => return IpcResponse::err(500, e.to_string()),
    };
    if let Some(cur_map) = probe_val.as_object_mut() {
        for (k, v) in obj {
            cur_map.insert(k.clone(), v.clone());
        }
    }
    if let Err(err) = serde_json::from_value::<sw_settings::AppSettings>(probe_val) {
        return IpcResponse::err(400, format!("Geçersiz ayar değeri: {err}"));
    }

    let obj_owned = obj.clone();
    let parse_error = Arc::new(std::sync::Mutex::new(None::<String>));
    let parse_error_inner = Arc::clone(&parse_error);
    match sw_settings::update_settings(move |cur| {
        if let Ok(mut cur_val) = serde_json::to_value(&*cur) {
            if let Some(cur_map) = cur_val.as_object_mut() {
                for (k, v) in &obj_owned {
                    cur_map.insert(k.clone(), v.clone());
                }
            }
            match serde_json::from_value::<sw_settings::AppSettings>(cur_val) {
                Ok(merged) => *cur = merged,
                Err(err) => {
                    if let Ok(mut g) = parse_error_inner.lock() {
                        *g = Some(err.to_string());
                    }
                }
            }
        }
    })
    .await
    {
        Ok(saved) => {
            if let Ok(g) = parse_error.lock() {
                if let Some(ref err_msg) = *g {
                    return IpcResponse::err(400, format!("Geçersiz ayar değeri: {err_msg}"));
                }
            }
            let _ = backend
                .store
                .update_preferences(PreferencesPatch {
                    auto_scan_leftovers: Some(saved.auto_scan_leftovers),
                    ..Default::default()
                })
                .await;
            IpcResponse::ok(json!({
                "settings": saved,
                "settingsPath": sw_settings::display_settings_path(),
            }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn app_settings_reset(backend: &AppBackend) -> IpcResponse {
    match sw_settings::reset_settings().await {
        Ok(saved) => {
            let _ = backend
                .store
                .update_preferences(PreferencesPatch {
                    auto_scan_leftovers: Some(saved.auto_scan_leftovers),
                    ..Default::default()
                })
                .await;
            let next_scan = (Utc::now() + chrono::Duration::minutes(30))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let _ = backend
                .store
                .update_background_scan(BackgroundScanPatch {
                    enabled: Some(true),
                    interval_minutes: Some(30),
                    alert_threshold_mb: Some(25),
                    auto_clean_safe_categories: Some(false),
                    low_priority_yield: Some(true),
                    next_scan_at: Some(Some(next_scan)),
                    ..Default::default()
                })
                .await;
            let _ = backend
                .store
                .update_updater(UpdaterPatch {
                    auto_check_on_startup: Some(false),
                    ..Default::default()
                })
                .await;
            let updated_state = backend.store.shared_state().await.ok();
            IpcResponse::ok(json!({
                "settings": saved,
                "settingsPath": sw_settings::display_settings_path(),
                "state": updated_state.as_deref(),
            }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn app_settings_import(backend: &AppBackend, payload: &Value) -> IpcResponse {
    let raw = payload
        .get("settings")
        .cloned()
        .unwrap_or_else(|| payload.clone());
    let Ok(parsed) = serde_json::from_value::<sw_settings::AppSettings>(raw) else {
        return IpcResponse::err(400, "Geçersiz ayar JSON dosyası.");
    };
    match sw_settings::save_settings(parsed).await {
        Ok(saved) => {
            let _ = backend
                .store
                .update_preferences(PreferencesPatch {
                    auto_scan_leftovers: Some(saved.auto_scan_leftovers),
                    ..Default::default()
                })
                .await;
            IpcResponse::ok(json!({
                "settings": saved,
                "settingsPath": sw_settings::display_settings_path(),
            }))
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

fn collect_maintenance_stats_sync() -> Value {
    let data_dir = sweeper_core::windows_system::get_persistent_data_dir();
    let icon_dir = sw_icons::icon_cache_dir();
    let log_path = data_dir.join("sweeper.log");
    let log_old_path = data_dir.join("sweeper.log.old");
    let backups_dir = sw_backup::get_backups_dir();

    let mut icon_bytes = 0u64;
    let mut icon_files = 0usize;
    if let Ok(entries) = std::fs::read_dir(&icon_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = std::fs::symlink_metadata(entry.path()) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    icon_bytes = icon_bytes.saturating_add(meta.len());
                    icon_files += 1;
                }
            }
        }
    }
    let log_bytes = std::fs::symlink_metadata(&log_path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);
    let log_old_bytes = std::fs::symlink_metadata(&log_old_path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);

    json!({
        "iconCacheBytes": icon_bytes,
        "iconCacheFiles": icon_files,
        "logBytes": log_bytes,
        "logOldBytes": log_old_bytes,
        "totalLogBytes": log_bytes.saturating_add(log_old_bytes),
        "logPath": log_path.to_string_lossy(),
        "backupsDir": backups_dir.to_string_lossy(),
        "dataDir": data_dir.to_string_lossy(),
    })
}

async fn maintenance_stats() -> IpcResponse {
    let val = tokio::task::spawn_blocking(collect_maintenance_stats_sync)
        .await
        .unwrap_or_else(|_| json!({}));
    IpcResponse::ok(val)
}

fn read_log_tail_sync() -> Value {
    use std::io::{Read, Seek, SeekFrom};

    const MAX_TAIL_BYTES: u64 = 64 * 1024;
    const MAX_TAIL_LINES: usize = 200;

    let data_dir = sweeper_core::windows_system::get_persistent_data_dir();
    let log_path = data_dir.join("sweeper.log");
    let log_path_str = log_path.to_string_lossy().into_owned();

    let Ok(meta) = std::fs::symlink_metadata(&log_path) else {
        return json!({
            "lines": [],
            "text": "",
            "truncated": false,
            "sizeBytes": 0,
            "logPath": log_path_str,
        });
    };
    if meta.file_type().is_symlink() || is_path_reparse_or_offline(&log_path) || !meta.is_file() {
        return json!({
            "lines": [],
            "text": "",
            "truncated": false,
            "sizeBytes": 0,
            "logPath": log_path_str,
        });
    }

    let size_bytes = meta.len();
    let Ok(mut file) = std::fs::File::open(&log_path) else {
        return json!({
            "lines": [],
            "text": "",
            "truncated": false,
            "sizeBytes": size_bytes,
            "logPath": log_path_str,
        });
    };

    let seeked = size_bytes > MAX_TAIL_BYTES;
    if seeked {
        let _ = file.seek(SeekFrom::Start(size_bytes - MAX_TAIL_BYTES));
    }
    let mut buf = Vec::with_capacity(size_bytes.min(MAX_TAIL_BYTES) as usize);
    let _ = file.take(MAX_TAIL_BYTES).read_to_end(&mut buf);

    let decoded = String::from_utf8_lossy(&buf);
    let slice = if seeked {
        decoded
            .split_once('\n')
            .map(|(_, rest)| rest)
            .unwrap_or(&decoded)
    } else {
        &decoded
    };

    let mut lines: Vec<String> = slice
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .collect();
    let mut truncated = seeked;
    if lines.len() > MAX_TAIL_LINES {
        let start = lines.len() - MAX_TAIL_LINES;
        lines = lines.split_off(start);
        truncated = true;
    }
    let text = lines.join("\n");

    json!({
        "lines": lines,
        "text": text,
        "truncated": truncated,
        "sizeBytes": size_bytes,
        "logPath": log_path_str,
    })
}

async fn maintenance_log_tail() -> IpcResponse {
    let val = tokio::task::spawn_blocking(read_log_tail_sync)
        .await
        .unwrap_or_else(|_| json!({ "lines": [], "text": "", "truncated": false, "sizeBytes": 0 }));
    IpcResponse::ok(val)
}

async fn maintenance_clear_icon_cache() -> IpcResponse {
    let val = tokio::task::spawn_blocking(|| {
        let icon_dir = sw_icons::icon_cache_dir();
        let mut removed = 0usize;
        if let Ok(entries) = std::fs::read_dir(&icon_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = std::fs::symlink_metadata(&p) {
                    if !meta.file_type().is_symlink()
                        && meta.is_file()
                        && std::fs::remove_file(&p).is_ok()
                    {
                        removed += 1;
                    }
                }
            }
        }
        let mut stats = collect_maintenance_stats_sync();
        if let Some(m) = stats.as_object_mut() {
            m.insert("removed".into(), json!(removed));
        }
        stats
    })
    .await
    .unwrap_or_else(|_| json!({}));
    IpcResponse::ok(val)
}

async fn maintenance_clear_log() -> IpcResponse {
    let val = tokio::task::spawn_blocking(|| {
        let _ = sweeper_core::windows_system::clear_local_logs();
        collect_maintenance_stats_sync()
    })
    .await
    .unwrap_or_else(|_| json!({}));
    IpcResponse::ok(val)
}

async fn bridge_delete_path(payload: &Value) -> IpcResponse {
    if !cfg!(windows) {
        return IpcResponse::err(
            400,
            "Yerel dosya sistemi köprüsü yalnızca Windows'ta kullanılabilir.",
        );
    }
    let _op_guard = CriticalOpGuard::enter();
    let raw = payload
        .get("longPath")
        .and_then(Value::as_str)
        .unwrap_or("");
    let target = match validate_bridge_path(raw) {
        Ok(p) => p,
        Err(e) => return IpcResponse::err(400, e.to_string()),
    };
    let path = Path::new(target);
    if sweeper_core::windows_system::is_unc_or_network_path(path) {
        return IpcResponse::err(403, "Ağ veya UNC yolları silinemez.");
    }
    let result = match tokio::fs::symlink_metadata(path).await {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
        Ok(_) => {
            match sweeper_core::security::validate_and_canonicalize_destructive_path(
                path,
                sweeper_core::security::DestructivePathCheck {
                    target_name: "",
                    target_id: "",
                    expect_dir: None,
                    allow_prefetch_file: false,
                    allow_extension_id: None,
                },
            )
            .await
            {
                Ok((clean_real, _meta)) => {
                    // Delete the verified canonical path (never the raw user path).
                    sweeper_core::windows_system::move_to_recycle_bin(&clean_real)
                        .await
                        .map(|()| true)
                }
                Err(e) => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    e.to_string(),
                )),
            }
        }
    };
    match result {
        Ok(recycled) => IpcResponse::ok(json!({ "deletedPath": target, "recycled": recycled })),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            IpcResponse::err(403, e.to_string())
        }
        Err(e) => IpcResponse::err(500, e.to_string()),
    }
}

async fn bridge_open_location(payload: &Value) -> IpcResponse {
    if !cfg!(windows) {
        return IpcResponse::err(400, "Konum açma yalnızca Windows üzerinde kullanılabilir.");
    }
    let raw = payload
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
        || raw.contains("..")
    {
        return IpcResponse::err(400, "Geçersiz dosya yolu.");
    }
    let clean = raw.trim_start_matches(r"\\?\");
    let target = Path::new(clean);
    if !target.is_absolute() {
        return IpcResponse::err(400, "Yalnızca mutlak dosya yollarına izin verilir.");
    }
    let explorer_exe = resolve_system32_binary("explorer.exe");
    let mut cmd = tokio::process::Command::new(explorer_exe);
    if target.is_file() {
        cmd.arg(format!("/select,{clean}"));
    } else if target.is_dir() {
        cmd.arg(clean);
    } else if let Some(parent) = target.parent() {
        if parent.exists() {
            cmd.arg(parent);
        } else {
            return IpcResponse::ok(json!({ "opened": false, "path": clean }));
        }
    } else {
        return IpcResponse::ok(json!({ "opened": false, "path": clean }));
    }
    let opened = cmd.spawn().is_ok();
    IpcResponse::ok(json!({ "opened": opened, "path": clean }))
}

async fn bridge_open_registry(payload: &Value) -> IpcResponse {
    if !cfg!(windows) {
        return IpcResponse::err(
            400,
            "Kayıt defteri açma yalnızca Windows üzerinde kullanılabilir.",
        );
    }
    let raw = payload
        .get("keyPath")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let has_bad_wildcard = raw.split('\\').any(|seg| seg.contains('*') && seg != "*");
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
        || raw.contains("..")
        || has_bad_wildcard
        || raw.contains('?')
        || raw.contains('"')
        || raw.contains('\'')
        || raw.contains(';')
        || raw.contains('|')
        || raw.contains('&')
    {
        return IpcResponse::err(400, "Geçersiz kayıt defteri anahtar yolu.");
    }
    let normalized = raw
        .replace("HKLM\\", "HKEY_LOCAL_MACHINE\\")
        .replace("HKCU\\", "HKEY_CURRENT_USER\\")
        .replace("HKCR\\", "HKEY_CLASSES_ROOT\\")
        .replace("HKU\\", "HKEY_USERS\\")
        .replace("HKCC\\", "HKEY_CURRENT_CONFIG\\");
    let normalized = normalized
        .strip_prefix("Microsoft.PowerShell.Core\\Registry::")
        .unwrap_or(&normalized);
    let allowed_hives = [
        "HKEY_CURRENT_USER\\",
        "HKEY_LOCAL_MACHINE\\",
        "HKEY_CLASSES_ROOT\\",
        "HKEY_USERS\\",
        "HKEY_CURRENT_CONFIG\\",
    ];
    if !allowed_hives.iter().any(|h| normalized.starts_with(h)) {
        return IpcResponse::err(
            400,
            "Kayıt defteri anahtarı geçerli bir Windows kök kovanı ile başlamalıdır.",
        );
    }
    let last_key = format!("Computer\\{normalized}");

    let _ = exec_allowlisted_command(CommandDescriptor {
        executable: "reg.exe".into(),
        args: vec![
            "add".into(),
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit".into(),
            "/v".into(),
            "LastKey".into(),
            "/t".into(),
            "REG_SZ".into(),
            "/d".into(),
            last_key,
            "/f".into(),
        ],
        requires_elevation: false,
        description: "Set Regedit LastKey".into(),
    })
    .await;

    let regedit_exe = resolve_system32_binary("regedit.exe");
    let opened = tokio::process::Command::new(regedit_exe).spawn().is_ok();
    IpcResponse::ok(json!({ "opened": opened, "keyPath": normalized }))
}

#[cfg(windows)]
mod win_hunter {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    use serde_json::{json, Value};

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const DWMWA_CLOAKED: u32 = 14;
    const GA_ROOT: u32 = 2;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Point {
        pub x: i32,
        pub y: i32,
    }

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: *mut c_void,
        f_erase: i32,
        rc_paint: Rect,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct Msg {
        hwnd: *mut c_void,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: *mut c_void,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_proc: *mut c_void,
            flags: u32,
            buf: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lp_enum_func: extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn EnumChildWindows(
            hwnd_parent: *mut c_void,
            lp_enum_func: extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn GetWindowTextW(hwnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(hwnd: *mut c_void, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
        fn WindowFromPoint(point: Point) -> *mut c_void;
        fn GetAncestor(hwnd: *mut c_void, ga_flags: u32) -> *mut c_void;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn GetAsyncKeyState(v_key: i32) -> i16;
        fn MonitorFromPoint(pt: Point, dw_flags: u32) -> *mut c_void;
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
        fn UnregisterClassW(lp_class_name: *const u16, h_instance: *mut c_void) -> i32;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            hwnd_parent: *mut c_void,
            h_menu: *mut c_void,
            h_instance: *mut c_void,
            lp_param: *mut c_void,
        ) -> *mut c_void;
        fn DestroyWindow(hwnd: *mut c_void) -> i32;
        fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
        fn SetWindowPos(
            hwnd: *mut c_void,
            hwnd_insert_after: *mut c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        fn SetLayeredWindowAttributes(
            hwnd: *mut c_void,
            cr_key: u32,
            b_alpha: u8,
            dw_flags: u32,
        ) -> i32;
        fn InvalidateRect(hwnd: *mut c_void, lp_rect: *const Rect, b_erase: i32) -> i32;
        fn PeekMessageW(
            lp_msg: *mut Msg,
            hwnd: *mut c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn BeginPaint(hwnd: *mut c_void, lp_paint: *mut PaintStruct) -> *mut c_void;
        fn EndPaint(hwnd: *mut c_void, lp_paint: *const PaintStruct) -> i32;
        fn GetClientRect(hwnd: *mut c_void, lp_rect: *mut Rect) -> i32;
        fn FillRect(hdc: *mut c_void, lprc: *const Rect, hbr: *mut c_void) -> i32;
        fn LoadCursorW(h_instance: *mut c_void, lp_cursor_name: *const u16) -> *mut c_void;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> *mut c_void;
        fn CreatePen(i_style: i32, c_width: i32, color: u32) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, h: *mut c_void) -> *mut c_void;
        fn DeleteObject(ho: *mut c_void) -> i32;
        fn GetStockObject(i: i32) -> *mut c_void;
        fn Ellipse(hdc: *mut c_void, left: i32, top: i32, right: i32, bottom: i32) -> i32;
        fn MoveToEx(hdc: *mut c_void, x: i32, y: i32, lppt: *mut Point) -> i32;
        fn LineTo(hdc: *mut c_void, x: i32, y: i32) -> i32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmGetWindowAttribute(
            hwnd: *mut c_void,
            dw_attribute: u32,
            pv_attribute: *mut c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegEnumValueW(
            hkey: isize,
            dw_index: u32,
            lp_value_name: *mut u16,
            lpcch_value_name: *mut u32,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn enumerate_drives_native() -> Vec<Value> {
        const DRIVE_REMOVABLE: u32 = 2;
        const DRIVE_FIXED: u32 = 3;

        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Vec::new();
        }
        let sys_root = sweeper_core::windows_system::get_system_drive_root();
        let sys_drive_upper = sys_root
            .to_string_lossy()
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or('C');

        let mut drives = Vec::new();
        for bit in 0..26u8 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let ch = (b'A' + bit) as char;
            let root = format!("{ch}:\\");
            let root_w = to_wide(&root);
            let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
            if drive_type != DRIVE_REMOVABLE && drive_type != DRIVE_FIXED {
                continue;
            }

            let mut avail_bytes: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut total_free: u64 = 0;
            let space_ok = unsafe {
                GetDiskFreeSpaceExW(
                    root_w.as_ptr(),
                    &mut avail_bytes,
                    &mut total_bytes,
                    &mut total_free,
                )
            };
            if space_ok == 0 || total_bytes == 0 {
                continue;
            }

            let mut vol_buf = [0u16; 260];
            let mut fs_buf = [0u16; 64];
            let vol_ok = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    vol_buf.as_mut_ptr(),
                    vol_buf.len() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    fs_buf.as_mut_ptr(),
                    fs_buf.len() as u32,
                )
            };

            let raw_label = if vol_ok != 0 {
                let len = vol_buf.iter().position(|&c| c == 0).unwrap_or(0);
                String::from_utf16_lossy(&vol_buf[..len]).trim().to_string()
            } else {
                String::new()
            };
            let label = if raw_label.is_empty() {
                if drive_type == DRIVE_REMOVABLE {
                    "Çıkarılabilir Disk".to_string()
                } else {
                    "Yerel Disk".to_string()
                }
            } else {
                raw_label
            };
            let raw_fs = if vol_ok != 0 {
                let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(0);
                String::from_utf16_lossy(&fs_buf[..len]).trim().to_string()
            } else {
                String::new()
            };
            let file_system = if raw_fs.is_empty() {
                "NTFS".to_string()
            } else {
                raw_fs
            };

            let letter = ch.to_string();
            let drive_letter = format!("{ch}:");
            drives.push(json!({
                "driveLetter": drive_letter,
                "letter": letter,
                "rootPath": root,
                "label": label,
                "fileSystem": file_system,
                "driveType": drive_type,
                "totalBytes": total_bytes,
                "freeBytes": avail_bytes.min(total_bytes),
                "isSystemDrive": ch.eq_ignore_ascii_case(&sys_drive_upper),
            }));
        }
        drives
    }

    pub fn query_process_image_name(pid: u32) -> Option<String> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 520];
        let mut sz = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz) };
        unsafe {
            let _ = CloseHandle(h);
        }
        if ok != 0 && sz > 0 {
            Some(String::from_utf16_lossy(&buf[..sz as usize]))
        } else {
            None
        }
    }

    pub fn is_process_still_alive(pid: u32) -> bool {
        const STILL_ACTIVE: u32 = 259;
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(h, &mut code) };
        unsafe {
            let _ = CloseHandle(h);
        }
        ok != 0 && code == STILL_ACTIVE
    }

    type GetPackageFullNameFn = unsafe extern "system" fn(*mut c_void, *mut u32, *mut u16) -> i32;

    fn resolve_get_package_full_name() -> Option<GetPackageFullNameFn> {
        static CACHED: OnceLock<Option<usize>> = OnceLock::new();
        let addr = *CACHED.get_or_init(|| {
            let k32 = to_wide("kernel32.dll");
            let hmod = unsafe { GetModuleHandleW(k32.as_ptr()) };
            if hmod.is_null() {
                return None;
            }
            let proc_ptr =
                unsafe { GetProcAddress(hmod, c"GetPackageFullName".as_ptr().cast::<u8>()) };
            if proc_ptr.is_null() {
                None
            } else {
                Some(proc_ptr as usize)
            }
        });
        addr.map(|raw| unsafe { std::mem::transmute::<usize, GetPackageFullNameFn>(raw) })
    }

    pub fn get_process_package_full_name(pid: u32) -> Option<String> {
        const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
        let func = resolve_get_package_full_name()?;
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut len: u32 = 0;
        let rc = unsafe { func(h, &mut len, std::ptr::null_mut()) };
        let result = if rc == ERROR_INSUFFICIENT_BUFFER && len > 0 && len < 1024 {
            let mut buf = vec![0u16; len as usize];
            let rc2 = unsafe { func(h, &mut len, buf.as_mut_ptr()) };
            if rc2 == 0 {
                let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(s)
                }
            } else {
                None
            }
        } else {
            None
        };
        unsafe {
            let _ = CloseHandle(h);
        }
        result
    }

    fn get_file_company_name(path: &Path) -> Option<String> {
        let path_w = to_wide(&path.to_string_lossy());
        let mut dummy: u32 = 0;
        let sz = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut dummy) };
        if sz == 0 || sz > 2 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; sz as usize];
        if unsafe { GetFileVersionInfoW(path_w.as_ptr(), 0, sz, buf.as_mut_ptr().cast()) } == 0 {
            return None;
        }

        let mut sub_blocks: Vec<String> = Vec::with_capacity(5);
        let trans_q = to_wide(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut c_void = std::ptr::null_mut();
        let mut trans_len: u32 = 0;
        if unsafe {
            VerQueryValueW(
                buf.as_ptr().cast(),
                trans_q.as_ptr(),
                &mut trans_ptr,
                &mut trans_len,
            )
        } != 0
            && !trans_ptr.is_null()
            && trans_len >= 4
        {
            let pairs = unsafe {
                std::slice::from_raw_parts(trans_ptr.cast::<[u16; 2]>(), (trans_len as usize) / 4)
            };
            for &[lang, cp] in pairs.iter().take(3) {
                sub_blocks.push(format!(r"\StringFileInfo\{lang:04X}{cp:04X}\CompanyName"));
            }
        }
        for fallback in ["040904B0", "040904E4", "041F04B0"] {
            let cand = format!(r"\StringFileInfo\{fallback}\CompanyName");
            if !sub_blocks.contains(&cand) {
                sub_blocks.push(cand);
            }
        }

        for sub in sub_blocks {
            let sub_w = to_wide(&sub);
            let mut val_ptr: *mut c_void = std::ptr::null_mut();
            let mut val_len: u32 = 0;
            if unsafe {
                VerQueryValueW(
                    buf.as_ptr().cast(),
                    sub_w.as_ptr(),
                    &mut val_ptr,
                    &mut val_len,
                )
            } != 0
                && !val_ptr.is_null()
                && val_len > 0
            {
                let u16s =
                    unsafe { std::slice::from_raw_parts(val_ptr.cast::<u16>(), val_len as usize) };
                let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
                let company = String::from_utf16_lossy(&u16s[..end]).trim().to_string();
                if !company.is_empty() {
                    return Some(company);
                }
            }
        }
        None
    }

    fn get_window_text_string(hwnd: *mut c_void) -> String {
        let mut buf = [0u16; 256];
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len <= 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])
        }
    }

    fn get_class_name_string(hwnd: *mut c_void) -> String {
        let mut buf = [0u16; 128];
        let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len <= 0 {
            String::new()
        } else {
            String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])
        }
    }

    fn is_window_cloaked(hwnd: *mut c_void) -> bool {
        let mut cloaked: u32 = 0;
        let hr = unsafe {
            DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED,
                (&mut cloaked as *mut u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        hr == 0 && cloaked != 0
    }

    fn resolve_uwp_child_pid(hwnd: *mut c_void, host_pid: u32) -> u32 {
        struct ChildCtx {
            host_pid: u32,
            found_pid: u32,
        }
        extern "system" fn child_cb(child: *mut c_void, l_param: isize) -> i32 {
            let ctx = unsafe { &mut *(l_param as *mut ChildCtx) };
            let mut cpid: u32 = 0;
            unsafe {
                let _ = GetWindowThreadProcessId(child, &mut cpid);
            }
            if cpid != 0 && cpid != ctx.host_pid {
                ctx.found_pid = cpid;
                return 0;
            }
            1
        }
        let mut ctx = ChildCtx {
            host_pid,
            found_pid: host_pid,
        };
        unsafe {
            let _ = EnumChildWindows(hwnd, child_cb, (&mut ctx as *mut ChildCtx) as isize);
        }
        ctx.found_pid
    }

    fn is_restricted_exe_or_scheme(target: &str, args: &str) -> bool {
        const RESTRICTED_SCHEMES: &[&str] = &[
            "http://",
            "https://",
            "steam://",
            "com.epicgames.launcher://",
            "uplay://",
            "origin://",
            "origin2://",
            "ea://",
            "battlenet://",
            "goggalaxy://",
            "ms-settings:",
            "shell:",
        ];
        const RESTRICTED_ARG_TOKENS: &[&str] = &[
            "--app-id=",
            "--profile-directory=",
            "steam://",
            "com.epicgames.launcher://",
            "uplay://",
            "origin://",
            "origin2://",
            "ea://",
            "battlenet://",
            "goggalaxy://",
            "--launch-product=",
            "http://",
            "https://",
            "ms-settings:",
            "shell:",
        ];
        const RESTRICTED_EXES: &[&str] = &[
            "chrome.exe",
            "msedge.exe",
            "firefox.exe",
            "brave.exe",
            "opera.exe",
            "vivaldi.exe",
            "waterfox.exe",
            "arc.exe",
            "explorer.exe",
            "imageres.dll",
            "shell32.dll",
            "url.dll",
            "msedge_proxy.exe",
            "chrome_proxy.exe",
            "brave_proxy.exe",
            "opera_proxy.exe",
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "msiexec.exe",
            "rundll32.exe",
            "steam.exe",
            "epicgameslauncher.exe",
            "ubisoftconnect.exe",
            "upc.exe",
            "uplay.exe",
            "eadesktop.exe",
            "origin.exe",
            "battle.net.exe",
            "battle.net launcher.exe",
            "riotclientservices.exe",
            "riotclientux.exe",
            "galaxyclient.exe",
        ];

        let args_low = args.to_ascii_lowercase();
        if !args_low.is_empty() && RESTRICTED_ARG_TOKENS.iter().any(|t| args_low.contains(t)) {
            return true;
        }
        let t_low = target.trim().to_ascii_lowercase();
        if !t_low.is_empty() {
            if RESTRICTED_SCHEMES.iter().any(|s| t_low.starts_with(s)) {
                return true;
            }
            let fname = Path::new(target.trim())
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if fname.ends_with("_proxy.exe") || RESTRICTED_EXES.contains(&fname.as_str()) {
                return true;
            }
        }
        false
    }

    fn is_browser_host_exe(exe_file: &str) -> bool {
        matches!(
            exe_file,
            "chrome.exe"
                | "msedge.exe"
                | "firefox.exe"
                | "brave.exe"
                | "opera.exe"
                | "vivaldi.exe"
                | "waterfox.exe"
                | "arc.exe"
        )
    }

    fn is_locked_process_stem(stem_lower: &str) -> bool {
        matches!(
            stem_lower,
            "csrss"
                | "lsass"
                | "wininit"
                | "smss"
                | "services"
                | "winlogon"
                | "dwm"
                | "explorer"
                | "system"
                | "registry"
                | "svchost"
                | "fontdrvhost"
                | "sihost"
                | "sweeperwin"
                | "sweeper-desktop"
        )
    }

    fn is_under_system32(exe_lower: &str) -> bool {
        let sys32_low = sweeper_core::windows_system::resolve_system32_binary("cmd.exe")
            .parent()
            .map(|p| format!("{}\\", p.to_string_lossy().to_ascii_lowercase()))
            .unwrap_or_else(|| r"c:\windows\system32\".to_string());
        exe_lower.starts_with(&sys32_low) || exe_lower.starts_with(r"c:\windows\system32\")
    }

    fn read_run_autorun_map() -> HashMap<String, (String, String)> {
        const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
        const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
        const KEY_READ: u32 = 0x20019;
        const REG_SZ: u32 = 1;
        const REG_EXPAND_SZ: u32 = 2;

        let mut map = HashMap::new();
        for (hkey, hlabel, sub) in [
            (
                HKEY_CURRENT_USER,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            ),
        ] {
            let sub_w = to_wide(sub);
            let mut key_handle: isize = 0;
            if unsafe { RegOpenKeyExW(hkey, sub_w.as_ptr(), 0, KEY_READ, &mut key_handle) } != 0 {
                continue;
            }
            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 260];
                let mut name_len = name_buf.len() as u32;
                let mut val_type: u32 = 0;
                let mut data_buf = [0u8; 2048];
                let mut data_len = data_buf.len() as u32;
                let rc = unsafe {
                    RegEnumValueW(
                        key_handle,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        &mut val_type,
                        data_buf.as_mut_ptr(),
                        &mut data_len,
                    )
                };
                if rc != 0 {
                    break;
                }
                idx += 1;
                if (val_type == REG_SZ || val_type == REG_EXPAND_SZ) && data_len >= 2 {
                    let val_name = String::from_utf16_lossy(&name_buf[..name_len as usize])
                        .trim()
                        .to_string();
                    let u16s: Vec<u16> = data_buf[..(data_len as usize)]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
                    let val_str = String::from_utf16_lossy(&u16s[..end])
                        .trim()
                        .to_ascii_lowercase();
                    if !val_name.is_empty() && !val_str.is_empty() {
                        map.insert(val_name, (val_str, hlabel.to_string()));
                    }
                }
            }
            unsafe {
                let _ = RegCloseKey(key_handle);
            }
        }
        map
    }

    fn running_process_stems() -> HashSet<String> {
        let mut set = HashSet::new();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap as isize == INVALID_HANDLE_VALUE {
            return set;
        }
        let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                let len = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let exe = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                let stem = Path::new(&exe)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !stem.is_empty() {
                    set.insert(stem);
                }
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
        set
    }

    fn known_desktop_dirs() -> Vec<PathBuf> {
        const FOLDERID_DESKTOP: Guid = Guid {
            data1: 0xB4BF_CC3A,
            data2: 0xDB2C,
            data3: 0x424C,
            data4: [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41],
        };
        const FOLDERID_PUBLIC_DESKTOP: Guid = Guid {
            data1: 0xC4AA_340D,
            data2: 0xF20F,
            data3: 0x4863,
            data4: [0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25],
        };
        let mut dirs = Vec::new();
        for rfid in [&FOLDERID_DESKTOP, &FOLDERID_PUBLIC_DESKTOP] {
            let mut ptr: *mut u16 = std::ptr::null_mut();
            let hr = unsafe { SHGetKnownFolderPath(rfid, 0, std::ptr::null_mut(), &mut ptr) };
            if hr >= 0 && !ptr.is_null() {
                let mut len = 0usize;
                unsafe {
                    while *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(ptr, len);
                    let p = PathBuf::from(String::from_utf16_lossy(slice));
                    CoTaskMemFree(ptr.cast());
                    if p.is_dir() && !dirs.contains(&p) {
                        dirs.push(p);
                    }
                }
            }
        }
        dirs
    }

    fn parse_lnk_arguments(path: &Path) -> String {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return String::new();
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            return String::new();
        }
        let Ok(data) = std::fs::read(path) else {
            return String::new();
        };
        let read_u16 = |off: usize| -> Option<u16> {
            let s = data.get(off..off + 2)?;
            Some(u16::from_le_bytes([s[0], s[1]]))
        };
        let read_u32 = |off: usize| -> Option<u32> {
            let s = data.get(off..off + 4)?;
            Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        };
        if data.len() < 76 || read_u32(0) != Some(0x0000_004C) {
            return String::new();
        }
        let Some(flags) = read_u32(0x14) else {
            return String::new();
        };
        let mut pos = 76usize;
        if (flags & 0x01) != 0 {
            let Some(id_len) = read_u16(pos) else {
                return String::new();
            };
            pos = match pos
                .checked_add(2)
                .and_then(|p| p.checked_add(id_len as usize))
            {
                Some(n) if n <= data.len() => n,
                _ => return String::new(),
            };
        }
        if (flags & 0x02) != 0 {
            let Some(info_size) = read_u32(pos) else {
                return String::new();
            };
            pos = pos.saturating_add(info_size as usize).min(data.len());
        }
        let is_unicode = (flags & 0x80) != 0;
        let char_size = if is_unicode { 2usize } else { 1usize };
        for flag in [0x04u32, 0x08, 0x10, 0x20] {
            if (flags & flag) == 0 {
                continue;
            }
            let Some(count) = read_u16(pos) else {
                return String::new();
            };
            let start = pos + 2;
            let byte_len = (count as usize).saturating_mul(char_size);
            let Some(end) = start.checked_add(byte_len) else {
                return String::new();
            };
            if end > data.len() {
                return String::new();
            }
            if flag == 0x20 {
                let slice = &data[start..end];
                if is_unicode {
                    let units: Vec<u16> = slice
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    return String::from_utf16_lossy(&units).trim().to_string();
                } else {
                    return String::from_utf8_lossy(slice).trim().to_string();
                }
            }
            pos = end;
        }
        String::new()
    }

    fn resolve_squirrel_update_exe(target: &str, args: &str) -> String {
        if !target.to_ascii_lowercase().ends_with(r"\update.exe") {
            return target.to_string();
        }
        let args_low = args.to_ascii_lowercase();
        let Some(idx) = args_low.find("--processstart") else {
            return target.to_string();
        };
        let after = args[idx + "--processstart".len()..].trim_start();
        let exe_name = if let Some(rest) = after.strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else {
            after.split_whitespace().next().unwrap_or("")
        };
        if exe_name.is_empty() {
            return target.to_string();
        }
        let Some(base_dir) = Path::new(target).parent() else {
            return target.to_string();
        };
        let Ok(entries) = std::fs::read_dir(base_dir) else {
            return target.to_string();
        };
        let mut app_dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().starts_with("app-"))
            })
            .collect();
        app_dirs.sort();
        if let Some(latest) = app_dirs.pop() {
            let cand = latest.join(exe_name);
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
        target.to_string()
    }

    pub fn collect_hunter_targets_native() -> Vec<Value> {
        struct WinEntry {
            hwnd: usize,
            pid: u32,
            title: String,
        }
        struct EnumCtx {
            self_pid: u32,
            wins: Vec<WinEntry>,
        }
        extern "system" fn enum_cb(hwnd: *mut c_void, l_param: isize) -> i32 {
            if unsafe { IsWindowVisible(hwnd) } == 0 {
                return 1;
            }
            if is_window_cloaked(hwnd) {
                return 1;
            }
            let title = get_window_text_string(hwnd);
            if title.trim().is_empty() {
                return 1;
            }
            let mut wpid: u32 = 0;
            unsafe {
                let _ = GetWindowThreadProcessId(hwnd, &mut wpid);
            }
            let ctx = unsafe { &mut *(l_param as *mut EnumCtx) };
            if wpid == 0 || wpid == ctx.self_pid {
                return 1;
            }
            ctx.wins.push(WinEntry {
                hwnd: hwnd as usize,
                pid: wpid,
                title,
            });
            1
        }

        let mut ctx = EnumCtx {
            self_pid: std::process::id(),
            wins: Vec::new(),
        };
        unsafe {
            let _ = EnumWindows(enum_cb, (&mut ctx as *mut EnumCtx) as isize);
        }

        let run_values = read_run_autorun_map();
        let running_stems = running_process_stems();
        let mut seen_keys = HashSet::new();
        let mut targets = Vec::new();

        for w in ctx.wins {
            let hwnd = w.hwnd as *mut c_void;
            let initial_exe = query_process_image_name(w.pid).unwrap_or_default();
            let initial_stem = Path::new(&initial_exe)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            let mut is_uwp = initial_stem == "applicationframehost";
            let effective_pid = if is_uwp {
                resolve_uwp_child_pid(hwnd, w.pid)
            } else {
                w.pid
            };

            let pkg_full = get_process_package_full_name(effective_pid);
            if pkg_full.is_some() {
                is_uwp = true;
            }

            let exe = query_process_image_name(effective_pid).unwrap_or(initial_exe);
            let exe_path = Path::new(&exe);
            let exe_file = exe_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let pname = exe_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("process")
                .to_string();
            let pname_low = pname.to_ascii_lowercase();
            if matches!(pname_low.as_str(), "sweeperwin" | "sweeper-desktop") {
                continue;
            }

            let (pub_name, sz) = if !exe.is_empty() && exe_path.is_file() {
                (
                    get_file_company_name(exe_path).unwrap_or_else(|| "Unknown Publisher".into()),
                    std::fs::metadata(exe_path).map(|m| m.len()).unwrap_or(0),
                )
            } else {
                ("Unknown Publisher".into(), 0)
            };

            let is_browser_host = is_browser_host_exe(&exe_file);
            let is_locked = exe.is_empty()
                || is_browser_host
                || is_locked_process_stem(&pname_low)
                || is_under_system32(&exe.to_ascii_lowercase());

            let mut auto_key: Option<(String, String)> = None;
            if !exe.is_empty() {
                let exe_low = exe.to_ascii_lowercase();
                for (val_name, (cmd_low, reg_key)) in &run_values {
                    if cmd_low.contains(&exe_low) {
                        auto_key = Some((val_name.clone(), reg_key.clone()));
                        break;
                    }
                }
            }

            let key = if let Some(ref pkg) = pkg_full {
                format!("uwp_{pkg}")
            } else {
                format!("win_{effective_pid}_{}", w.hwnd)
            };
            if !seen_keys.insert(key.clone()) {
                continue;
            }

            let install_loc = if !exe.is_empty() && !is_browser_host {
                exe_path
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let display_name = if w.title.trim().is_empty() {
                pname.clone()
            } else {
                w.title.clone()
            };
            let process_name = if exe_file.is_empty() {
                format!("{pname}.exe")
            } else {
                exe_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&exe_file)
                    .to_string()
            };

            targets.push(json!({
                "id": key,
                "kind": if is_uwp { "uwp_window" } else { "classic_window" },
                "title": w.title,
                "displayName": display_name,
                "publisher": pub_name,
                "processName": process_name,
                "pid": effective_pid,
                "executablePath": exe,
                "installLocation": install_loc,
                "shortcutPath": Value::Null,
                "isRunning": true,
                "isAutoStartEnabled": auto_key.is_some(),
                "autoStartRegistryKey": auto_key.as_ref().map(|(_, rk)| rk.clone()),
                "autoStartValueName": auto_key.as_ref().map(|(vn, _)| vn.clone()),
                "estimatedSizeBytes": sz,
                "risk": if is_locked { "locked" } else { "safe" },
                "isUwpApp": is_uwp,
                "isBrowserHost": is_browser_host,
                "packageFullName": pkg_full,
                "matchedDesktopAppId": Value::Null,
                "matchedWindowsAppId": Value::Null,
                "bounds": Value::Null,
            }));
        }

        // Enumerate Desktop & Public Desktop `.lnk` / `.url` shortcuts
        let mut shortcut_count = 0usize;
        for desk_dir in known_desktop_dirs() {
            let Ok(entries) = std::fs::read_dir(&desk_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if shortcut_count >= 200 {
                    break;
                }
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext != "lnk" && ext != "url" {
                    continue;
                }
                shortcut_count += 1;

                let base_name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Shortcut")
                    .to_string();
                let mut exe = String::new();
                let mut lnk_args = String::new();
                let mut url_target = String::new();
                let mut pub_name = "Desktop Shortcut".to_string();

                if ext == "lnk" {
                    let Some(raw_target) = sweeper_core::leftovers::parse_lnk_target_path(&p)
                    else {
                        continue;
                    };
                    lnk_args = parse_lnk_arguments(&p);
                    exe = resolve_squirrel_update_exe(&raw_target, &lnk_args);
                    if !exe.to_ascii_lowercase().ends_with(".exe") {
                        continue;
                    }
                } else {
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        for line in raw.lines() {
                            let trimmed = line.trim();
                            if let Some(rest) = trimmed.strip_prefix("URL=") {
                                if url_target.is_empty() {
                                    url_target = rest.trim().to_string();
                                }
                            } else if let Some(rest) = trimmed.strip_prefix("IconFile=") {
                                if exe.is_empty() {
                                    exe = rest.trim().to_string();
                                }
                            }
                        }
                    }
                    if exe.is_empty() {
                        exe = p.to_string_lossy().into_owned();
                    }
                    pub_name = "Web / URL Shortcut".to_string();
                }

                let exe_path = Path::new(&exe);
                let stem_low = exe_path
                    .file_stem()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();

                let mut sz = 0u64;
                if !exe.is_empty() && exe_path.is_file() {
                    if let Some(company) = get_file_company_name(exe_path) {
                        pub_name = company;
                    }
                    sz = std::fs::metadata(exe_path).map(|m| m.len()).unwrap_or(0);
                }

                let url_restricted = ext == "url"
                    && (is_restricted_exe_or_scheme(&url_target, "")
                        || is_restricted_exe_or_scheme(&exe, "")
                        || exe.to_ascii_lowercase().ends_with(r"\desktop")
                        || exe.to_ascii_lowercase().ends_with(".url"));
                let is_restricted = url_restricted || is_restricted_exe_or_scheme(&exe, &lnk_args);
                let is_locked = is_restricted
                    || is_locked_process_stem(&stem_low)
                    || is_under_system32(&exe.to_ascii_lowercase());

                let key = format!("lnk_{}", base_name.to_ascii_lowercase().replace(' ', "_"));
                if !seen_keys.insert(key.clone()) {
                    continue;
                }

                let install_loc = if is_restricted || ext == "url" {
                    String::new()
                } else if exe_path.is_dir() {
                    exe.clone()
                } else {
                    exe_path
                        .parent()
                        .map(|d| d.to_string_lossy().into_owned())
                        .unwrap_or_default()
                };

                targets.push(json!({
                    "id": key,
                    "kind": "shortcut",
                    "title": base_name,
                    "displayName": base_name,
                    "publisher": pub_name,
                    "processName": exe_path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                    "pid": 0,
                    "executablePath": exe,
                    "installLocation": install_loc,
                    "shortcutPath": p.to_string_lossy().into_owned(),
                    "isRunning": ext == "lnk" && !stem_low.is_empty() && running_stems.contains(&stem_low),
                    "isAutoStartEnabled": false,
                    "autoStartRegistryKey": Value::Null,
                    "autoStartValueName": Value::Null,
                    "estimatedSizeBytes": sz,
                    "risk": if is_locked { "locked" } else { "safe" },
                    "isUwpApp": false,
                    "isBrowserHost": false,
                    "packageFullName": Value::Null,
                    "matchedDesktopAppId": Value::Null,
                    "matchedWindowsAppId": Value::Null,
                    "bounds": Value::Null,
                }));
            }
        }

        targets
    }

    fn get_scaled_reticle_size(pt: Point) -> i32 {
        type GetDpiForMonitorFn =
            unsafe extern "system" fn(*mut c_void, i32, *mut u32, *mut u32) -> i32;
        static GET_DPI_FN: OnceLock<Option<usize>> = OnceLock::new();
        let func_addr = *GET_DPI_FN.get_or_init(|| {
            let shcore_w = to_wide("shcore.dll");
            let mut hmod = unsafe { GetModuleHandleW(shcore_w.as_ptr()) };
            if hmod.is_null() {
                hmod = unsafe { LoadLibraryW(shcore_w.as_ptr()) };
            }
            if hmod.is_null() {
                return None;
            }
            let proc_ptr =
                unsafe { GetProcAddress(hmod, c"GetDpiForMonitor".as_ptr().cast::<u8>()) };
            if proc_ptr.is_null() {
                None
            } else {
                Some(proc_ptr as usize)
            }
        });

        const MONITOR_DEFAULTTONEAREST: u32 = 2;
        if let Some(addr) = func_addr {
            let get_dpi: GetDpiForMonitorFn = unsafe { std::mem::transmute(addr) };
            let hmon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
            if !hmon.is_null() {
                let mut dx = 96u32;
                let mut dy = 96u32;
                if unsafe { get_dpi(hmon, 0, &mut dx, &mut dy) } == 0 && dx > 0 {
                    return ((64.0 * dx as f64 / 96.0).round() as i32).clamp(48, 192);
                }
            }
        }
        64
    }

    unsafe extern "system" fn reticle_wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        const WM_PAINT: u32 = 0x000F;
        const WM_ERASEBKGND: u32 = 0x0014;
        const PS_SOLID: i32 = 0;
        const NULL_BRUSH: i32 = 5;
        const COLOR_KEY_MAGENTA: u32 = 0x00FF_00FF;

        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let mut ps: PaintStruct = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !hdc.is_null() {
                    let mut rc = Rect {
                        left: 0,
                        top: 0,
                        right: 64,
                        bottom: 64,
                    };
                    let _ = GetClientRect(hwnd, &mut rc);
                    let bg_brush = CreateSolidBrush(COLOR_KEY_MAGENTA);
                    if !bg_brush.is_null() {
                        let _ = FillRect(hdc, &rc, bg_brush);
                        let _ = DeleteObject(bg_brush);
                    }

                    let w = (rc.right - rc.left).max(16);
                    let h = (rc.bottom - rc.top).max(16);
                    let cx = w / 2;
                    let cy = h / 2;
                    let pad = (w as f64 * 0.18).round() as i32;

                    let pen_outer = CreatePen(PS_SOLID, 3, 0x00E9_A50E); // RGB(14,165,233)
                    let old_pen = if !pen_outer.is_null() {
                        SelectObject(hdc, pen_outer)
                    } else {
                        std::ptr::null_mut()
                    };
                    let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
                    let _ = Ellipse(hdc, pad, pad, w - pad, h - pad);

                    let pen_inner = CreatePen(PS_SOLID, 2, 0x0044_44EF); // RGB(239,68,68)
                    if !pen_inner.is_null() {
                        let _ = SelectObject(hdc, pen_inner);
                        let _ = MoveToEx(hdc, cx, 2, std::ptr::null_mut());
                        let _ = LineTo(hdc, cx, (h as f64 * 0.34).round() as i32);
                        let _ = MoveToEx(
                            hdc,
                            cx,
                            (h as f64 * 0.66).round() as i32,
                            std::ptr::null_mut(),
                        );
                        let _ = LineTo(hdc, cx, h - 2);
                        let _ = MoveToEx(hdc, 2, cy, std::ptr::null_mut());
                        let _ = LineTo(hdc, (w as f64 * 0.34).round() as i32, cy);
                        let _ = MoveToEx(
                            hdc,
                            (w as f64 * 0.66).round() as i32,
                            cy,
                            std::ptr::null_mut(),
                        );
                        let _ = LineTo(hdc, w - 2, cy);
                    }

                    let dot_r = ((w as f64 * 0.05).round() as i32).max(2);
                    let dot_brush = CreateSolidBrush(0x0044_44EF);
                    if !dot_brush.is_null() {
                        let _ = SelectObject(hdc, dot_brush);
                        let _ = Ellipse(hdc, cx - dot_r, cy - dot_r, cx + dot_r, cy + dot_r);
                    }

                    let _ = SelectObject(hdc, old_brush);
                    if !old_pen.is_null() {
                        let _ = SelectObject(hdc, old_pen);
                    }
                    if !dot_brush.is_null() {
                        let _ = DeleteObject(dot_brush);
                    }
                    if !pen_inner.is_null() {
                        let _ = DeleteObject(pen_inner);
                    }
                    if !pen_outer.is_null() {
                        let _ = DeleteObject(pen_outer);
                    }
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    pub fn pick_window_native(cancel: &AtomicBool) -> Value {
        const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
        const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
        const WS_EX_TOPMOST: u32 = 0x0000_0008;
        const WS_EX_LAYERED: u32 = 0x0008_0000;
        const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
        const WS_POPUP: u32 = 0x8000_0000;
        const LWA_COLORKEY: u32 = 0x0000_0001;
        const LWA_ALPHA: u32 = 0x0000_0002;
        const SW_SHOWNOACTIVATE: i32 = 4;
        const SWP_NOACTIVATE: u32 = 0x0010;
        const SWP_SHOWWINDOW: u32 = 0x0040;
        const PM_REMOVE: u32 = 0x0001;
        const VK_LBUTTON: i32 = 0x01;
        const VK_RBUTTON: i32 = 0x02;
        const VK_ESCAPE: i32 = 0x1B;
        const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
        const IDC_CROSS: *const u16 = 32515usize as *const u16;

        let mut init_pt = Point { x: 0, y: 0 };
        unsafe {
            let _ = GetCursorPos(&mut init_pt);
        }
        let mut cur_size = get_scaled_reticle_size(init_pt);
        let half = cur_size / 2;

        let class_name = to_wide("SweeperWinHunterReticle");
        let h_inst = unsafe { GetModuleHandleW(std::ptr::null()) };
        let wc = WndClassExW {
            cb_size: std::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            lpfn_wnd_proc: reticle_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: std::ptr::null_mut(),
            h_cursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_CROSS) },
            hbr_background: std::ptr::null_mut(),
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: std::ptr::null_mut(),
        };
        let reg_atom = unsafe { RegisterClassExW(&wc) };
        let class_registered_by_us =
            reg_atom != 0 || unsafe { GetLastError() } != ERROR_CLASS_ALREADY_EXISTS;

        let title_w = to_wide("");
        let reticle_hwnd = unsafe {
            CreateWindowExW(
                WS_EX_LAYERED
                    | WS_EX_TRANSPARENT
                    | WS_EX_TOPMOST
                    | WS_EX_TOOLWINDOW
                    | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP,
                init_pt.x - half,
                init_pt.y - half,
                cur_size,
                cur_size,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                h_inst,
                std::ptr::null_mut(),
            )
        };
        if !reticle_hwnd.is_null() {
            unsafe {
                let _ = SetLayeredWindowAttributes(
                    reticle_hwnd,
                    0x00FF_00FF,
                    235,
                    LWA_COLORKEY | LWA_ALPHA,
                );
                let _ = ShowWindow(reticle_hwnd, SW_SHOWNOACTIVATE);
            }
        }

        struct ReticleCleanup {
            hwnd: *mut c_void,
            class_name: Vec<u16>,
            h_inst: *mut c_void,
            unregister: bool,
        }
        impl Drop for ReticleCleanup {
            fn drop(&mut self) {
                unsafe {
                    if !self.hwnd.is_null() {
                        let _ = DestroyWindow(self.hwnd);
                    }
                    if self.unregister {
                        let _ = UnregisterClassW(self.class_name.as_ptr(), self.h_inst);
                    }
                }
            }
        }
        let _cleanup = ReticleCleanup {
            hwnd: reticle_hwnd,
            class_name,
            h_inst,
            unregister: class_registered_by_us,
        };

        // Wait for initial left button release before arming click detection
        while !cancel.load(Ordering::SeqCst)
            && (unsafe { GetAsyncKeyState(VK_LBUTTON) } as u16 & 0x8000) != 0
        {
            std::thread::sleep(std::time::Duration::from_millis(16));
        }
        std::thread::sleep(std::time::Duration::from_millis(140));

        let self_pid = std::process::id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);

        while std::time::Instant::now() < deadline && !cancel.load(Ordering::SeqCst) {
            let mut msg: Msg = unsafe { std::mem::zeroed() };
            while unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
                unsafe {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
            }

            let mut pt = Point { x: 0, y: 0 };
            if unsafe { GetCursorPos(&mut pt) } != 0 && !reticle_hwnd.is_null() {
                let sz = get_scaled_reticle_size(pt);
                let hs = sz / 2;
                let hwnd_topmost = (-1isize) as *mut c_void;
                unsafe {
                    let _ = SetWindowPos(
                        reticle_hwnd,
                        hwnd_topmost,
                        pt.x - hs,
                        pt.y - hs,
                        sz,
                        sz,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                }
                if sz != cur_size {
                    cur_size = sz;
                    unsafe {
                        let _ = InvalidateRect(reticle_hwnd, std::ptr::null(), 1);
                    }
                }
            }

            if (unsafe { GetAsyncKeyState(VK_ESCAPE) } as u16 & 0x8000) != 0
                || (unsafe { GetAsyncKeyState(VK_RBUTTON) } as u16 & 0x8000) != 0
            {
                return json!({ "cancelled": true, "target": Value::Null });
            }

            if (unsafe { GetAsyncKeyState(VK_LBUTTON) } as u16 & 0x8000) != 0 {
                let mut click_pt = Point { x: 0, y: 0 };
                unsafe {
                    let _ = GetCursorPos(&mut click_pt);
                }
                if !reticle_hwnd.is_null() {
                    unsafe {
                        let _ = ShowWindow(reticle_hwnd, 0);
                    }
                }

                let hwnd_raw = unsafe { WindowFromPoint(click_pt) };
                if !hwnd_raw.is_null() {
                    let cls_raw = get_class_name_string(hwnd_raw);
                    let mut hwnd = unsafe { GetAncestor(hwnd_raw, GA_ROOT) };
                    if hwnd.is_null() {
                        hwnd = hwnd_raw;
                    }
                    let cls_root = get_class_name_string(hwnd);
                    let mut wpid: u32 = 0;
                    let _ = unsafe { GetWindowThreadProcessId(hwnd, &mut wpid) };

                    if wpid != 0 && wpid != self_pid {
                        let initial_exe = query_process_image_name(wpid).unwrap_or_default();
                        let initial_stem = Path::new(&initial_exe)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();

                        if !matches!(initial_stem.as_str(), "sweeperwin" | "sweeper-desktop") {
                            let is_explorer_desktop = initial_stem == "explorer"
                                && (matches!(cls_root.as_str(), "Progman" | "WorkerW")
                                    || matches!(
                                        cls_raw.as_str(),
                                        "SysListView32"
                                            | "SHELLDLL_DefView"
                                            | "Progman"
                                            | "WorkerW"
                                    ));
                            if is_explorer_desktop {
                                return json!({
                                    "cancelled": false,
                                    "target": Value::Null,
                                    "desktopShellDetected": "explorer",
                                });
                            }

                            let mut is_uwp = initial_stem == "applicationframehost";
                            let effective_pid = if is_uwp {
                                resolve_uwp_child_pid(hwnd, wpid)
                            } else {
                                wpid
                            };
                            let pkg_full = get_process_package_full_name(effective_pid);
                            if pkg_full.is_some() {
                                is_uwp = true;
                            }

                            let exe =
                                query_process_image_name(effective_pid).unwrap_or(initial_exe);
                            let exe_path = Path::new(&exe);
                            let exe_file = exe_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let pname = exe_path
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("process")
                                .to_string();
                            let pname_low = pname.to_ascii_lowercase();

                            let mut title = get_window_text_string(hwnd);
                            if title.trim().is_empty() {
                                title = pname.clone();
                            }

                            let (pub_name, sz) = if !exe.is_empty() && exe_path.is_file() {
                                (
                                    get_file_company_name(exe_path)
                                        .unwrap_or_else(|| "Unknown Publisher".into()),
                                    std::fs::metadata(exe_path).map(|m| m.len()).unwrap_or(0),
                                )
                            } else {
                                ("Unknown Publisher".into(), 0)
                            };

                            let is_browser_host = is_browser_host_exe(&exe_file);
                            let is_shared_host =
                                is_browser_host || is_restricted_exe_or_scheme(&exe, "");
                            let is_locked = exe.is_empty()
                                || is_shared_host
                                || is_locked_process_stem(&pname_low)
                                || is_under_system32(&exe.to_ascii_lowercase());

                            let target_id = if let Some(ref pkg) = pkg_full {
                                format!("uwp_{pkg}")
                            } else {
                                format!("pick_{effective_pid}")
                            };
                            let process_name = if exe_file.is_empty() {
                                format!("{pname}.exe")
                            } else {
                                exe_path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or(&exe_file)
                                    .to_string()
                            };
                            let install_loc = if !exe.is_empty() && !is_shared_host {
                                exe_path
                                    .parent()
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                            } else {
                                String::new()
                            };

                            return json!({
                                "cancelled": false,
                                "target": {
                                    "id": target_id,
                                    "kind": if is_uwp { "uwp_window" } else { "classic_window" },
                                    "title": title,
                                    "displayName": title,
                                    "publisher": pub_name,
                                    "processName": process_name,
                                    "pid": effective_pid,
                                    "executablePath": exe,
                                    "installLocation": install_loc,
                                    "shortcutPath": Value::Null,
                                    "isRunning": true,
                                    "isAutoStartEnabled": false,
                                    "autoStartRegistryKey": Value::Null,
                                    "autoStartValueName": Value::Null,
                                    "estimatedSizeBytes": sz,
                                    "risk": if is_locked { "locked" } else { "safe" },
                                    "isUwpApp": is_uwp,
                                    "isBrowserHost": is_browser_host,
                                    "packageFullName": pkg_full,
                                    "matchedDesktopAppId": Value::Null,
                                    "matchedWindowsAppId": Value::Null,
                                    "bounds": Value::Null,
                                }
                            });
                        }
                    }
                }
                if !reticle_hwnd.is_null() {
                    unsafe {
                        let _ = ShowWindow(reticle_hwnd, SW_SHOWNOACTIVATE);
                    }
                }
            }

            std::thread::sleep(std::time::Duration::from_millis(16));
        }

        json!({ "cancelled": true, "target": Value::Null })
    }
}

async fn bridge_tools_drives() -> IpcResponse {
    #[cfg(windows)]
    {
        let drives = tokio::task::spawn_blocking(win_hunter::enumerate_drives_native)
            .await
            .unwrap_or_default();
        IpcResponse::ok(Value::Array(drives))
    }
    #[cfg(not(windows))]
    {
        IpcResponse::ok(json!([]))
    }
}

async fn bridge_hunter_targets() -> IpcResponse {
    #[cfg(windows)]
    {
        let targets = tokio::task::spawn_blocking(win_hunter::collect_hunter_targets_native)
            .await
            .unwrap_or_default();
        IpcResponse::ok(Value::Array(targets))
    }
    #[cfg(not(windows))]
    {
        IpcResponse::ok(json!([]))
    }
}

async fn bridge_hunter_pick_window(backend: &AppBackend) -> IpcResponse {
    #[cfg(windows)]
    {
        cancel_active_hunter_picker();
        if let Some(app) = backend.app_handle.get() {
            if let Some(win) = tauri::Manager::get_webview_window(app, "main") {
                let _ = win.minimize();
            }
        }
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let _guard = HunterPickerCancelGuard::register(Arc::clone(&cancel_flag));
        let cancel_for_thread = Arc::clone(&cancel_flag);
        let result =
            tokio::task::spawn_blocking(move || win_hunter::pick_window_native(&cancel_for_thread))
                .await
                .unwrap_or_else(|_| json!({ "cancelled": true, "target": Value::Null }));

        if let Some(app) = backend.app_handle.get() {
            if let Some(win) = tauri::Manager::get_webview_window(app, "main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }
        IpcResponse::ok(result)
    }
    #[cfg(not(windows))]
    {
        let _ = backend;
        IpcResponse::ok(json!({ "cancelled": true, "target": null }))
    }
}

/// Returns `true` if `exe_or_name` matches a critical Windows system process
/// that must never be terminated via Hunter Mode.
pub fn is_critical_system_process_name(exe_or_name: &str) -> bool {
    let base = exe_or_name
        .trim()
        .replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or(exe_or_name)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "csrss.exe"
            | "lsass.exe"
            | "winlogon.exe"
            | "wininit.exe"
            | "smss.exe"
            | "services.exe"
            | "dwm.exe"
            | "explorer.exe"
            | "svchost.exe"
            | "fontdrvhost.exe"
            | "sihost.exe"
            | "system"
            | "registry"
            | "memory compression"
    )
}

async fn bridge_hunter_stop_process(payload: &Value) -> IpcResponse {
    #[cfg(not(windows))]
    {
        let _ = payload;
        IpcResponse::err(400, "Süreç sonlandırma yalnızca Windows'ta kullanılabilir.")
    }
    #[cfg(windows)]
    {
        let pid = payload.get("pid").and_then(Value::as_u64).unwrap_or(0);
        if pid <= 4 || pid == std::process::id() as u64 {
            return IpcResponse::err(
                403,
                "Kritik veya geçerli SweeperWin süreci sonlandırılamaz.",
            );
        }
        let pid32 = pid as u32;
        if let Some(image_path) = win_hunter::query_process_image_name(pid32) {
            if is_critical_system_process_name(&image_path) {
                return IpcResponse::err(403, "Kritik Windows sistem süreci sonlandırılamaz.");
            }
        } else {
            return IpcResponse::err(
                403,
                "Hedef sürecin kimliği doğrulanamadı; güvenlik nedeniyle sonlandırılmadı.",
            );
        }

        let still_alive = tokio::task::spawn_blocking(move || {
            terminate_process_graceful_or_force(pid32);
            std::thread::sleep(std::time::Duration::from_millis(80));
            win_hunter::is_process_still_alive(pid32)
        })
        .await
        .unwrap_or(true);

        if still_alive {
            IpcResponse::err(500, "İşlem sonlandırılamadı.")
        } else {
            IpcResponse::ok(json!({ "stopped": true, "pid": pid }))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{dispatch_api, is_critical_system_process_name, AppBackend};

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};

    use chrono::{DateTime, Utc};
    use serde_json::{json, Value};
    use sweeper_core::background::BackgroundDaemon;
    use sweeper_core::programs::{
        append_uninstall_history, list_uninstall_history, UninstallHistoryEntry,
    };
    use sweeper_core::sandbox::{get_shred_queue_directory, sandbox_root};
    use sweeper_core::scanner::UserApprovedFiles;
    use sweeper_core::store::AppStore;
    use sweeper_core::types::{CleanupReport, ReportTrigger};
    use sweeper_core::updater::UpdaterService;

    static ENV_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    fn env_lock() -> &'static tokio::sync::Mutex<()> {
        ENV_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    struct EnvVarSnapshot {
        prev_data_dir: Option<String>,
        prev_native_windows: Option<String>,
    }

    impl Drop for EnvVarSnapshot {
        fn drop(&mut self) {
            match &self.prev_data_dir {
                Some(v) => std::env::set_var("SWEEPER_DATA_DIR", v),
                None => std::env::remove_var("SWEEPER_DATA_DIR"),
            }
            match &self.prev_native_windows {
                Some(v) => std::env::set_var("SWEEPER_NATIVE_WINDOWS", v),
                None => std::env::remove_var("SWEEPER_NATIVE_WINDOWS"),
            }
        }
    }

    struct TempDirCleanup(PathBuf);

    impl Drop for TempDirCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct TestEnv {
        _env: EnvVarSnapshot,
        _dir_cleanup: TempDirCleanup,
        _lock: tokio::sync::MutexGuard<'static, ()>,
        data_dir: PathBuf,
    }

    impl TestEnv {
        async fn enter(native_windows: Option<&str>) -> Self {
            let lock = env_lock().lock().await;
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let data_dir = std::env::temp_dir().join(format!(
                "sweeper_ipc_test_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = std::fs::remove_dir_all(&data_dir);
            std::fs::create_dir_all(&data_dir).unwrap();

            let env_snapshot = EnvVarSnapshot {
                prev_data_dir: std::env::var("SWEEPER_DATA_DIR").ok(),
                prev_native_windows: std::env::var("SWEEPER_NATIVE_WINDOWS").ok(),
            };

            std::env::set_var("SWEEPER_DATA_DIR", &data_dir);
            match native_windows {
                Some(val) => std::env::set_var("SWEEPER_NATIVE_WINDOWS", val),
                None => std::env::remove_var("SWEEPER_NATIVE_WINDOWS"),
            }

            Self {
                _env: env_snapshot,
                _dir_cleanup: TempDirCleanup(data_dir.clone()),
                _lock: lock,
                data_dir,
            }
        }

        fn set_native_windows(&self, native_windows: Option<&str>) {
            match native_windows {
                Some(val) => std::env::set_var("SWEEPER_NATIVE_WINDOWS", val),
                None => std::env::remove_var("SWEEPER_NATIVE_WINDOWS"),
            }
        }
    }

    fn build_test_backend() -> AppBackend {
        let store = Arc::new(AppStore::open_default());
        let approved_files = Arc::new(UserApprovedFiles::new());
        let daemon = Arc::new(BackgroundDaemon::new(
            Arc::clone(&store),
            Arc::clone(&approved_files),
        ));
        let updater = Arc::new(UpdaterService::new(Arc::clone(&store)));
        AppBackend {
            store,
            daemon,
            updater,
            approved_files,
            preview: Default::default(),
            desktop_token: "test-desktop-token".to_string(),
            app_handle: Arc::new(OnceLock::new()),
        }
    }

    #[test]
    fn p1_30_critical_system_processes_rejected() {
        for proc_name in [
            "csrss.exe",
            r"C:\Windows\System32\lsass.exe",
            "WINLOGON.EXE",
            "wininit.exe",
            "smss.exe",
            "services.exe",
            "dwm.exe",
            "explorer.exe",
            "svchost.exe",
            "fontdrvhost.exe",
            "sihost.exe",
            "System",
        ] {
            assert!(
                is_critical_system_process_name(proc_name),
                "expected critical process to be blocked: {proc_name}"
            );
        }
        assert!(!is_critical_system_process_name("notepad.exe"));
        assert!(!is_critical_system_process_name(r"C:\Apps\MyTool\tool.exe"));
    }

    #[tokio::test]
    async fn leftover_jobs_have_independent_progress_and_cancellation() {
        let first = super::register_leftover_job("test-first").await.unwrap();
        let second = super::register_leftover_job("test-second").await.unwrap();
        assert!(super::register_leftover_job("test-first").await.is_none());
        assert!(first.step());
        let status = super::leftover_progress(&json!({"jobId":"test-first"}), true).await;
        assert_eq!(status.body["visited"], 1);
        assert!(first.cancelled() && !second.cancelled());
        super::LEFTOVER_JOBS
            .lock()
            .await
            .retain(|(id, _)| !matches!(id.as_str(), "test-first" | "test-second"));
    }

    #[tokio::test]
    async fn leftover_selection_uses_one_recent_preview() {
        let _env = TestEnv::enter(Some("false")).await;
        let target = sandbox_root().join("preview-test").join("sample.tmp");
        let items: Vec<super::sw_leftovers::LeftoverItem> = serde_json::from_value(json!([
            {
                "id": "one", "category": "filesystem", "kind": "file",
                "path": target, "sizeBytes": 1, "score": 50, "confidence": "review",
                "selectedByDefault": false, "selectable": true, "reason": "test", "matchDetail": ""
            },
            {
                "id": "readonly", "category": "filesystem", "kind": "file",
                "path": target, "sizeBytes": 1, "score": 50, "confidence": "review",
                "selectedByDefault": false, "selectable": false, "reason": "test", "matchDetail": ""
            },
            {
                "id": "sys-one", "category": "task", "kind": "scheduled_task",
                "path": "SweeperWinTestTask_NonExistent", "sizeBytes": 0, "score": 50, "confidence": "review",
                "selectedByDefault": false, "selectable": true, "reason": "test", "matchDetail": ""
            }
        ])).unwrap();
        let registry_indices =
            super::index_leftover_items(&items, super::REGISTRY_PAGE_SIZE).registry_indices;
        let mut preview = super::LeftoverPreview {
            scan_id: "scan-test".into(),
            created: std::time::Instant::now(),
            request: super::sw_leftovers::LeftoverScanRequest {
                program_name: "PreviewTest".into(),
                ..Default::default()
            },
            items,
            registry_indices,
            registry_plan: None,
        };
        let selection =
            json!({"scanId":"scan-test", "itemIds":["one"], "deleteMode":"recycle_bin"});
        for ids in [json!([]), json!(["missing"]), json!(["one", "one"])] {
            let mut invalid = selection.clone();
            invalid["itemIds"] = ids;
            assert_eq!(
                preview
                    .select(serde_json::from_value(invalid).unwrap())
                    .err(),
                Some(super::LeftoverSelectError::InvalidSelection)
            );
        }
        for ids in [json!(["readonly"]), json!(["one", "readonly"])] {
            let mut invalid = selection.clone();
            invalid["itemIds"] = ids;
            assert_eq!(
                preview
                    .select(serde_json::from_value(invalid).unwrap())
                    .err(),
                Some(super::LeftoverSelectError::NonSelectable)
            );
        }
        // Unsupported file mode fails closed without consuming the preview.
        assert_eq!(
            preview
                .select(serde_json::from_value(selection.clone()).unwrap())
                .err(),
            Some(super::LeftoverSelectError::UnsupportedFileMode)
        );
        // System-only selection bypasses file mode check.
        assert!(preview
            .select(
                serde_json::from_value(json!({
                    "scanId": "scan-test",
                    "itemIds": ["sys-one"],
                    "deleteMode": "recycle_bin"
                }))
                .unwrap()
            )
            .is_ok());
        // Unknown deleteMode / unknown extra fields are rejected as 400.
        let bad_mode = super::programs_leftovers_clean(&json!({
            "scanId": "scan-test",
            "itemIds": ["one"],
            "deleteMode": "shred_now"
        }))
        .await;
        assert_eq!(bad_mode.status, 400);
        let extra_field = super::programs_leftovers_clean(&json!({
            "scanId": "scan-test",
            "itemIds": ["one"],
            "deleteMode": "permanent",
            "fileCapabilities": {"supportedModes": ["recycle_bin"]}
        }))
        .await;
        assert_eq!(extra_field.status, 400);

        preview.created -= std::time::Duration::from_secs(super::LEFTOVER_PREVIEW_TTL_SECS + 1);
        assert_eq!(
            preview
                .select(serde_json::from_value(selection.clone()).unwrap())
                .err(),
            Some(super::LeftoverSelectError::Expired)
        );
        super::LEFTOVER_PREVIEWS
            .lock()
            .await
            .push(super::LeftoverPreview {
                scan_id: "scan-expired".into(),
                created: std::time::Instant::now()
                    - std::time::Duration::from_secs(super::LEFTOVER_PREVIEW_TTL_SECS + 1),
                request: preview.request.clone(),
                items: preview.items.clone(),
                registry_indices: preview.registry_indices.clone(),
                registry_plan: None,
            });
        let expired_res = super::programs_leftovers_clean(&json!({
            "scanId": "scan-expired",
            "itemIds": ["one"],
            "deleteMode": "recycle_bin"
        }))
        .await;
        assert_eq!(expired_res.status, 409);
        assert_eq!(expired_res.body["code"], json!("scan_expired"));
        assert!(!super::LEFTOVER_PREVIEWS
            .lock()
            .await
            .iter()
            .any(|p| p.scan_id == "scan-expired"));
        preview.created = std::time::Instant::now();
        super::LEFTOVER_PREVIEWS.lock().await.push(preview);

        // Unsupported file mode via IPC returns 409 + fileCapabilities and preserves preview.
        let unsupported = super::programs_leftovers_clean(&selection).await;
        assert_eq!(unsupported.status, 409);
        assert_eq!(unsupported.body["code"], json!("unsupported_file_mode"));
        assert!(unsupported.body.get("fileCapabilities").is_some());
        assert!(super::LEFTOVER_PREVIEWS
            .lock()
            .await
            .iter()
            .any(|p| p.scan_id == "scan-test"));

        // Corrected selection consumes the same preview exactly once.
        #[cfg(windows)]
        let valid_selection =
            json!({"scanId":"scan-test", "itemIds":["one"], "deleteMode":"permanent"});
        #[cfg(not(windows))]
        let valid_selection =
            json!({"scanId":"scan-test", "itemIds":["sys-one"], "deleteMode":"recycle_bin"});
        let result = super::programs_leftovers_clean(&valid_selection).await;
        assert_eq!(result.status, 200);
        #[cfg(windows)]
        {
            assert_eq!(result.body["verification"][0]["itemId"], json!("one"));
            assert_eq!(result.body["verification"][0]["path"], json!(target));
        }
        #[cfg(not(windows))]
        assert_eq!(result.body["verification"][0]["itemId"], json!("sys-one"));
        let repeated = super::programs_leftovers_clean(&valid_selection).await;
        assert_eq!(repeated.status, 409);
        assert_eq!(repeated.body["code"], json!("scan_not_found"));
    }

    #[tokio::test]
    async fn leftover_pagination_indexes_once_and_bounds_serialization() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cases = [0usize, 1, 199, 200, 201, 10_000];
        for reg_count in cases {
            let mut items = Vec::with_capacity(reg_count + 5);
            let mut non_reg_count = 0usize;
            for i in 0..reg_count {
                if i % 2500 == 0 {
                    items.push(super::sw_leftovers::LeftoverItem {
                        decision: Default::default(),
                        id: format!("fs-{non_reg_count}"),
                        category: super::sw_leftovers::LeftoverCategory::FileSystem,
                        kind: "file".into(),
                        path: format!(r"C:\Temp\f-{non_reg_count}.tmp"),
                        size_bytes: 1,
                        confidence: super::sw_leftovers::LeftoverConfidence::Review,
                        score: 50,
                        selected_by_default: false,
                        reason: "test".into(),
                        match_detail: String::new(),
                        risk_flags: Vec::new(),
                        registry: None,
                    });
                    non_reg_count += 1;
                }
                items.push(super::sw_leftovers::LeftoverItem {
                    decision: Default::default(),
                    id: format!("reg-{i}"),
                    category: super::sw_leftovers::LeftoverCategory::Registry,
                    kind: "registry_value".into(),
                    path: format!(r"HKCU:\SOFTWARE\Test::Val{i}"),
                    size_bytes: 0,
                    confidence: super::sw_leftovers::LeftoverConfidence::Review,
                    score: 50,
                    selected_by_default: false,
                    reason: "test".into(),
                    match_detail: String::new(),
                    risk_flags: Vec::new(),
                    registry: None,
                });
            }
            let report = super::sw_leftovers::LeftoverScanReport {
                issues: Vec::new(),
                coverage: Vec::new(),
                registry_coverage: Vec::new(),
                registry_total: reg_count,
                registry_next_cursor: None,
                program_name: "PageTest".into(),
                level: super::sw_leftovers::LeftoverScanLevel::Safe,
                items,
                total_bytes: non_reg_count as u64,
                duration_ms: 1,
                protected_publishers: Vec::new(),
                registry_plan: None,
            };
            let scan_id = format!("page-test-{reg_count}");
            let counter = AtomicUsize::new(0);
            let (first_val, preview) = super::prepare_leftover_scan_response(
                scan_id.clone(),
                super::sw_leftovers::LeftoverScanRequest {
                    program_name: "PageTest".into(),
                    ..Default::default()
                },
                report,
                super::REGISTRY_PAGE_SIZE,
                Some(&counter),
            )
            .unwrap();
            let expected_first = non_reg_count + reg_count.min(super::REGISTRY_PAGE_SIZE);
            assert_eq!(counter.load(Ordering::Relaxed), expected_first);
            assert_eq!(first_val["registryTotal"], json!(reg_count));
            assert!(first_val.get("fileCapabilities").is_some());

            let mut collected_reg_ids = Vec::new();
            for it in first_val["items"].as_array().unwrap() {
                if it["category"] == "registry" {
                    collected_reg_ids.push(it["id"].as_str().unwrap().to_string());
                }
            }
            let mut next_cursor = first_val["registryNextCursor"].as_str().map(str::to_string);
            super::LEFTOVER_PREVIEWS.lock().await.insert(0, preview);
            while let Some(cur) = next_cursor.take() {
                let page = super::programs_leftovers_page(&json!({
                    "scanId": scan_id,
                    "cursor": cur,
                }))
                .await;
                assert_eq!(page.status, 200);
                let arr = page.body["items"].as_array().unwrap();
                assert!(arr.len() <= super::REGISTRY_PAGE_SIZE);
                for it in arr {
                    collected_reg_ids.push(it["id"].as_str().unwrap().to_string());
                }
                next_cursor = page.body["registryNextCursor"].as_str().map(str::to_string);
            }
            let expected_ids: Vec<String> = (0..reg_count).map(|i| format!("reg-{i}")).collect();
            assert_eq!(collected_reg_ids, expected_ids);

            // Exact end cursor returns empty page with null next cursor.
            let at_end = super::programs_leftovers_page(&json!({
                "scanId": scan_id,
                "cursor": reg_count.to_string(),
            }))
            .await;
            assert_eq!(at_end.status, 200);
            assert_eq!(at_end.body["items"].as_array().unwrap().len(), 0);
            assert!(at_end.body["registryNextCursor"].is_null());

            // Bad/out-of-bounds cursors return 400.
            for bad in [
                json!("abc"),
                json!("-1"),
                json!(1),
                json!((reg_count + 1).to_string()),
            ] {
                let resp = super::programs_leftovers_page(&json!({
                    "scanId": scan_id,
                    "cursor": bad,
                }))
                .await;
                assert_eq!(resp.status, 400);
            }

            super::LEFTOVER_PREVIEWS
                .lock()
                .await
                .retain(|p| p.scan_id != scan_id);
        }

        // Missing preview returns 409 scan_not_found.
        let missing = super::programs_leftovers_page(&json!({
            "scanId": "nonexistent-page-scan",
            "cursor": "0"
        }))
        .await;
        assert_eq!(missing.status, 409);
        assert_eq!(missing.body["code"], json!("scan_not_found"));

        // Expired preview returns 409 scan_expired and is removed.
        super::LEFTOVER_PREVIEWS.lock().await.insert(
            0,
            super::LeftoverPreview {
                scan_id: "expired-page-scan".into(),
                created: std::time::Instant::now()
                    - std::time::Duration::from_secs(super::LEFTOVER_PREVIEW_TTL_SECS + 1),
                request: super::sw_leftovers::LeftoverScanRequest::default(),
                items: Vec::new(),
                registry_indices: Vec::new(),
                registry_plan: None,
            },
        );
        let expired = super::programs_leftovers_page(&json!({
            "scanId": "expired-page-scan",
            "cursor": "0"
        }))
        .await;
        assert_eq!(expired.status, 409);
        assert_eq!(expired.body["code"], json!("scan_expired"));
        assert!(!super::LEFTOVER_PREVIEWS
            .lock()
            .await
            .iter()
            .any(|p| p.scan_id == "expired-page-scan"));
    }

    #[tokio::test]
    async fn ipc_dashboard_preview_is_single_use() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();
        let file_name = format!("{}.tmp", super::random_id("preview"));
        let root =
            sweeper_core::sandbox::sandbox_root().join("C/Users/DefaultUser/AppData/Local/Temp");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(&file_name);
        std::fs::write(&path, b"preview-test").unwrap();
        let preview = dispatch_api(
            &backend,
            "POST",
            "/api/clean/preview",
            Some(json!({"categoryIds": ["user_temp"]})),
            None,
        )
        .await;
        assert_eq!(preview.status, 200);
        let index = preview.body["files"]
            .as_array()
            .unwrap()
            .iter()
            .position(|f| f["fileName"] == file_name)
            .unwrap();
        let selection = json!({"previewId": preview.body["scanId"], "indexes": [index]});
        let result = dispatch_api(
            &backend,
            "POST",
            "/api/clean",
            Some(selection.clone()),
            None,
        )
        .await;
        assert_eq!(result.status, 200);
        assert_eq!(result.body["report"]["totalFilesRemoved"], 1);
        assert!(!path.exists());
        let repeated = dispatch_api(&backend, "POST", "/api/clean", Some(selection), None).await;
        assert_eq!(repeated.status, 409);
    }

    #[tokio::test]
    async fn ipc_bootstrap_and_telemetry_dto_roundtrip() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();

        let boot = dispatch_api(&backend, "GET", "/api/bootstrap", None, None).await;
        assert_eq!(boot.status, 200);

        let system = boot.body.get("system").and_then(Value::as_object).unwrap();
        assert_eq!(
            system.get("environmentMode").and_then(Value::as_str),
            Some("windows-sandbox")
        );
        assert_eq!(
            system.get("isDesktopApp").and_then(Value::as_bool),
            Some(true)
        );
        assert!(system.get("appVersion").and_then(Value::as_str).is_some());
        assert!(system.get("legalVersion").and_then(Value::as_str).is_some());
        assert!(system.get("officialRepo").and_then(Value::as_str).is_some());

        let app_state = boot.body.get("state").and_then(Value::as_object).unwrap();
        assert!(app_state.contains_key("onboarding"));
        assert!(app_state.contains_key("preferences"));
        assert!(app_state.contains_key("engine"));
        assert!(app_state.contains_key("backgroundScan"));
        assert!(app_state.contains_key("updater"));
        assert!(app_state.contains_key("backupConfig"));
        assert!(app_state.contains_key("schedules"));
        assert!(app_state.contains_key("reports"));

        let app_settings = boot
            .body
            .get("appSettings")
            .and_then(Value::as_object)
            .unwrap();
        assert!(app_settings.contains_key("autoScanLeftovers"));
        assert!(app_settings.contains_key("themeMode"));
        assert!(app_settings.contains_key("accentColor"));

        assert!(boot.body.get("updateInstallStatus").is_some());
        assert!(boot
            .body
            .get("pendingScans")
            .and_then(Value::as_array)
            .is_some());

        let telem = dispatch_api(&backend, "GET", "/api/telemetry", None, None).await;
        assert_eq!(telem.status, 200);
        let disk = telem.body.get("disk").and_then(Value::as_object).unwrap();
        assert!(disk.get("driveLetter").and_then(Value::as_str).is_some());
        assert!(disk.get("available").and_then(Value::as_bool).is_some());
        assert!(disk.get("junkBytes").and_then(Value::as_u64).is_some());
        let memory = telem.body.get("memory").and_then(Value::as_object).unwrap();
        assert!(memory.get("totalGb").and_then(Value::as_f64).is_some());
        assert!(memory.get("startupCount").and_then(Value::as_u64).is_some());
    }

    #[tokio::test]
    async fn ipc_app_settings_validation_and_reset() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();

        // Set non-default settings first
        let put_ok = dispatch_api(
            &backend,
            "PUT",
            "/api/app-settings",
            Some(json!({
                "themeMode": "light",
                "autoScanLeftovers": false
            })),
            None,
        )
        .await;
        assert_eq!(put_ok.status, 200);
        assert_eq!(put_ok.body["settings"]["themeMode"].as_str(), Some("light"));
        assert_eq!(
            put_ok.body["settings"]["autoScanLeftovers"].as_bool(),
            Some(false)
        );

        // Invalid non-object payload -> 400
        let put_non_obj = dispatch_api(
            &backend,
            "PUT",
            "/api/app-settings",
            Some(json!("not-an-object")),
            None,
        )
        .await;
        assert_eq!(put_non_obj.status, 400);
        assert!(put_non_obj.body.get("error").is_some());

        // Invalid schema field type -> 400 (must NOT silently keep old settings without error)
        let put_bad_type = dispatch_api(
            &backend,
            "PUT",
            "/api/app-settings",
            Some(json!({ "autoScanLeftovers": "definitely-not-a-bool" })),
            None,
        )
        .await;
        assert_eq!(put_bad_type.status, 400);
        assert!(put_bad_type.body.get("error").is_some());

        // Invalid enum value -> 400
        let put_bad_enum = dispatch_api(
            &backend,
            "PUT",
            "/api/app-settings",
            Some(json!({ "defaultScanLevel": "ultra_extreme_invalid" })),
            None,
        )
        .await;
        assert_eq!(put_bad_enum.status, 400);
        assert!(put_bad_enum.body.get("error").is_some());

        // Existing valid settings remain intact after failed PUTs
        let get_after_bad = dispatch_api(&backend, "GET", "/api/app-settings", None, None).await;
        assert_eq!(get_after_bad.status, 200);
        assert_eq!(
            get_after_bad.body["settings"]["themeMode"].as_str(),
            Some("light")
        );
        assert_eq!(
            get_after_bad.body["settings"]["autoScanLeftovers"].as_bool(),
            Some(false)
        );

        // Mutate backgroundScan and updater.autoCheckOnStartup before resetting
        let bg_put = dispatch_api(
            &backend,
            "PUT",
            "/api/background/config",
            Some(json!({
                "enabled": false,
                "intervalMinutes": 120,
                "alertThresholdMb": 99,
                "autoCleanSafeCategories": true,
                "lowPriorityYield": false
            })),
            None,
        )
        .await;
        assert_eq!(bg_put.status, 200);

        let settings_put = dispatch_api(
            &backend,
            "PUT",
            "/api/settings",
            Some(json!({
                "updater": { "autoCheckOnStartup": true },
                "preferences": { "autoScanLeftovers": false }
            })),
            None,
        )
        .await;
        assert_eq!(settings_put.status, 200);

        // Reset app settings and verify backgroundScan, updater.autoCheckOnStartup, and preferences.autoScanLeftovers
        let reset_resp =
            dispatch_api(&backend, "POST", "/api/app-settings/reset", None, None).await;
        assert_eq!(reset_resp.status, 200);
        assert_eq!(
            reset_resp.body["settings"]["autoScanLeftovers"].as_bool(),
            Some(true)
        );
        assert_eq!(
            reset_resp.body["settings"]["themeMode"].as_str(),
            Some("dark")
        );

        let state = &reset_resp.body["state"];
        assert_eq!(
            state["preferences"]["autoScanLeftovers"].as_bool(),
            Some(true)
        );
        assert_eq!(
            state["updater"]["autoCheckOnStartup"].as_bool(),
            Some(false)
        );
        assert_eq!(state["backgroundScan"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            state["backgroundScan"]["intervalMinutes"].as_u64(),
            Some(30)
        );
        assert_eq!(
            state["backgroundScan"]["alertThresholdMb"].as_u64(),
            Some(25)
        );
        assert_eq!(
            state["backgroundScan"]["autoCleanSafeCategories"].as_bool(),
            Some(false)
        );
        assert_eq!(
            state["backgroundScan"]["lowPriorityYield"].as_bool(),
            Some(true)
        );
    }

    #[tokio::test]
    async fn ipc_schedules_validation_duplicate_and_reenable_refresh() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();

        // Invalid timeOfDay -> 400
        let bad_time = dispatch_api(
            &backend,
            "POST",
            "/api/schedules",
            Some(json!({
                "name": "Bad Time",
                "cadence": "daily",
                "timeOfDay": "25:99",
                "categories": ["windows_temp"]
            })),
            None,
        )
        .await;
        assert_eq!(bad_time.status, 400);

        // Invalid dayOfMonth = 0 -> 400
        let bad_dom_zero = dispatch_api(
            &backend,
            "POST",
            "/api/schedules",
            Some(json!({
                "name": "Bad DOM 0",
                "cadence": "monthly",
                "timeOfDay": "04:30",
                "dayOfMonth": 0,
                "categories": ["windows_temp"]
            })),
            None,
        )
        .await;
        assert_eq!(bad_dom_zero.status, 400);

        // Invalid dayOfMonth = 32 -> 400
        let bad_dom_32 = dispatch_api(
            &backend,
            "POST",
            "/api/schedules",
            Some(json!({
                "name": "Bad DOM 32",
                "cadence": "monthly",
                "timeOfDay": "04:30",
                "dayOfMonth": 32,
                "categories": ["windows_temp"]
            })),
            None,
        )
        .await;
        assert_eq!(bad_dom_32.status, 400);

        // Valid schedule creation -> 201
        let create_ok = dispatch_api(
            &backend,
            "POST",
            "/api/schedules",
            Some(json!({
                "name": "Aylık Bakım",
                "cadence": "monthly",
                "timeOfDay": "04:15",
                "dayOfWeek": 2,
                "dayOfMonth": 15,
                "categories": ["windows_temp", "user_temp"]
            })),
            None,
        )
        .await;
        assert_eq!(create_ok.status, 201);
        let sched_id = create_ok.body["schedule"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Duplicate schedule (same cadence, timeOfDay, dayOfWeek, dayOfMonth, categories) -> 409
        let dup_resp = dispatch_api(
            &backend,
            "POST",
            "/api/schedules",
            Some(json!({
                "name": "Aylık Bakım Kopya",
                "cadence": "monthly",
                "timeOfDay": "04:15",
                "dayOfWeek": 2,
                "dayOfMonth": 15,
                "categories": ["user_temp", "windows_temp"]
            })),
            None,
        )
        .await;
        assert_eq!(dup_resp.status, 409);

        // Disable and backdate next_run_at to simulate an expired schedule
        let disable_resp = dispatch_api(
            &backend,
            "PATCH",
            &format!("/api/schedules/{sched_id}"),
            Some(json!({ "enabled": false })),
            None,
        )
        .await;
        assert_eq!(disable_resp.status, 200);
        assert_eq!(
            disable_resp.body["schedule"]["enabled"].as_bool(),
            Some(false)
        );

        let expired_iso = "2020-01-01T00:00:00.000Z";
        let sid_clone = sched_id.clone();
        backend
            .store
            .update_schedules(move |schedules| {
                if let Some(s) = schedules.iter_mut().find(|item| item.id == sid_clone) {
                    s.next_run_at = expired_iso.to_string();
                }
            })
            .await
            .unwrap();

        // Re-enable -> nextRunAt must be refreshed to a future timestamp
        let now_before = Utc::now();
        let reenable_resp = dispatch_api(
            &backend,
            "PATCH",
            &format!("/api/schedules/{sched_id}"),
            Some(json!({ "enabled": true })),
            None,
        )
        .await;
        assert_eq!(reenable_resp.status, 200);
        assert_eq!(
            reenable_resp.body["schedule"]["enabled"].as_bool(),
            Some(true)
        );
        let refreshed_str = reenable_resp.body["schedule"]["nextRunAt"]
            .as_str()
            .unwrap();
        assert_ne!(refreshed_str, expired_iso);
        let refreshed_dt = DateTime::parse_from_rfc3339(refreshed_str)
            .unwrap()
            .with_timezone(&Utc);
        assert!(refreshed_dt > now_before);
    }

    #[tokio::test]
    async fn ipc_backups_and_maintenance_log_tail_roundtrips() {
        let env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();

        // GET /api/maintenance/log-tail when sweeper.log does not exist yet
        let empty_tail =
            dispatch_api(&backend, "GET", "/api/maintenance/log-tail", None, None).await;
        assert_eq!(empty_tail.status, 200);
        assert_eq!(empty_tail.body["lines"].as_array().unwrap().len(), 0);
        assert_eq!(empty_tail.body["text"].as_str(), Some(""));
        assert_eq!(empty_tail.body["truncated"].as_bool(), Some(false));
        assert_eq!(empty_tail.body["sizeBytes"].as_u64(), Some(0));

        // Initial backups list
        let initial_list = dispatch_api(&backend, "GET", "/api/backups", None, None).await;
        assert_eq!(initial_list.status, 200);
        assert!(initial_list.body["snapshots"].as_array().is_some());

        // Create registry backup snapshot
        let created = dispatch_api(
            &backend,
            "POST",
            "/api/backups/create",
            Some(json!({ "name": "IPC Test Yedek", "kind": "registry" })),
            None,
        )
        .await;
        assert_eq!(
            created.status, 201,
            "Registry snapshot failed: {}",
            created.body
        );
        let snap = &created.body["snapshot"];
        let snap_id = snap["id"].as_str().unwrap().to_string();
        assert_eq!(snap["fileExists"].as_bool(), Some(true));
        assert_eq!(snap["restorable"].as_bool(), Some(true));

        // GET /api/backups includes created snapshot with fileExists = true
        let after_create = dispatch_api(&backend, "GET", "/api/backups", None, None).await;
        assert_eq!(after_create.status, 200);
        let snapshots = after_create.body["snapshots"].as_array().unwrap();
        let found = snapshots
            .iter()
            .find(|s| s["id"].as_str() == Some(snap_id.as_str()))
            .unwrap();
        assert_eq!(found["fileExists"].as_bool(), Some(true));

        // GET /api/backups/{id}/preview returns keys & truncated flag
        let preview = dispatch_api(
            &backend,
            "GET",
            &format!("/api/backups/{snap_id}/preview"),
            None,
            None,
        )
        .await;
        assert_eq!(preview.status, 200);
        assert_eq!(preview.body["id"].as_str(), Some(snap_id.as_str()));
        let keys = preview.body["keys"].as_array().unwrap();
        assert!(!keys.is_empty());
        assert!(preview.body["truncated"].as_bool().is_some());

        // DELETE /api/backups/{id}
        let deleted = dispatch_api(
            &backend,
            "DELETE",
            &format!("/api/backups/{snap_id}"),
            None,
            None,
        )
        .await;
        assert_eq!(deleted.status, 200);
        assert_eq!(deleted.body["deleted"].as_bool(), Some(true));
        assert_eq!(deleted.body["id"].as_str(), Some(snap_id.as_str()));
        let remaining = deleted.body["overview"]["snapshots"].as_array().unwrap();
        assert!(!remaining
            .iter()
            .any(|s| s["id"].as_str() == Some(snap_id.as_str())));

        // Preview after delete -> 404
        let preview_missing = dispatch_api(
            &backend,
            "GET",
            &format!("/api/backups/{snap_id}/preview"),
            None,
            None,
        )
        .await;
        assert_eq!(preview_missing.status, 404);

        // Write 250 lines to sweeper.log -> log-tail caps at 200 lines and sets truncated = true
        let mut log_content = String::new();
        for idx in 0..250 {
            log_content.push_str(&format!("2026-12-27T00:00:00Z INFO line_{idx}\n"));
        }
        std::fs::write(env.data_dir.join("sweeper.log"), log_content).unwrap();

        let populated_tail =
            dispatch_api(&backend, "GET", "/api/maintenance/log-tail", None, None).await;
        assert_eq!(populated_tail.status, 200);
        let tail_lines = populated_tail.body["lines"].as_array().unwrap();
        assert_eq!(tail_lines.len(), 200);
        assert_eq!(populated_tail.body["truncated"].as_bool(), Some(true));
        let tail_text = populated_tail.body["text"].as_str().unwrap();
        assert!(tail_text.contains("line_249"));
        assert!(!tail_text.contains("line_0\n"));
        assert!(populated_tail.body["sizeBytes"].as_u64().unwrap() > 0);
    }

    #[tokio::test]
    async fn ipc_reports_summary_pagination_and_delete_clears_both_stores() {
        let _env = TestEnv::enter(Some("true")).await;
        let backend = build_test_backend();

        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        for idx in 0..7 {
            backend
                .store
                .append_report(CleanupReport {
                    id: format!("rep_ipc_{idx}"),
                    timestamp: now.clone(),
                    trigger: ReportTrigger::Manual,
                    action_label: format!("Temizlik {idx}"),
                    categories: Vec::new(),
                    total_files_removed: 3,
                    total_bytes_freed: 1024 * (idx as u64 + 1),
                    errors_count: 0,
                    duration_ms: 150,
                    peak_rss_mb: 24.0,
                    shred_algorithm: None,
                })
                .await
                .unwrap();
        }

        append_uninstall_history(UninstallHistoryEntry {
            id: "uh_ipc_1".into(),
            program_name: "TestApp".into(),
            publisher: "ACME".into(),
            version: "1.0.0".into(),
            mode: "standard".into(),
            bytes_freed: 4096,
            leftovers_removed: 2,
            timestamp: now,
            duration_ms: 500,
            success: true,
        })
        .await
        .unwrap();

        let page1 = dispatch_api(
            &backend,
            "GET",
            "/api/reports/summary?period=7d&limit=5&offset=0",
            None,
            None,
        )
        .await;
        assert_eq!(page1.status, 200);
        assert_eq!(page1.body["totalLogsCount"].as_u64(), Some(8));
        assert_eq!(page1.body["logs"].as_array().unwrap().len(), 5);
        assert_eq!(page1.body["completedOperations"].as_u64(), Some(8));
        assert_eq!(page1.body["trend"].as_array().unwrap().len(), 7);

        let page2 = dispatch_api(
            &backend,
            "GET",
            "/api/reports/summary?period=7d&limit=5&offset=5",
            None,
            None,
        )
        .await;
        assert_eq!(page2.status, 200);
        assert_eq!(page2.body["totalLogsCount"].as_u64(), Some(8));
        assert_eq!(page2.body["logs"].as_array().unwrap().len(), 3);

        // DELETE /api/reports clears both reports and uninstall_history.json
        let cleared = dispatch_api(&backend, "DELETE", "/api/reports", None, None).await;
        assert_eq!(cleared.status, 200);
        assert_eq!(cleared.body["reports"].as_array().unwrap().len(), 0);

        let after_clear = dispatch_api(
            &backend,
            "GET",
            "/api/reports/summary?period=7d&limit=5&offset=0",
            None,
            None,
        )
        .await;
        assert_eq!(after_clear.status, 200);
        assert_eq!(after_clear.body["totalLogsCount"].as_u64(), Some(0));
        assert_eq!(after_clear.body["logs"].as_array().unwrap().len(), 0);
        assert_eq!(after_clear.body["completedOperations"].as_u64(), Some(0));
        assert!(list_uninstall_history().await.is_empty());
    }

    #[tokio::test]
    async fn ipc_shred_seed_forbidden_in_native_and_succeeds_in_sandbox() {
        let env = TestEnv::enter(Some("true")).await;
        let backend = build_test_backend();

        // WindowsNative mode -> 403 Forbidden
        let native_resp = dispatch_api(
            &backend,
            "POST",
            "/api/shred/seed",
            Some(json!({ "fileName": "native_blocked.dat", "sizeKb": 32 })),
            None,
        )
        .await;
        assert_eq!(native_resp.status, 403);
        assert!(native_resp.body.get("error").is_some());

        // Switch to sandbox mode -> 201 Created
        env.set_native_windows(Some("false"));
        let seed_name = format!("ipc_test_seed_{}.dat", std::process::id());
        let sandbox_resp = dispatch_api(
            &backend,
            "POST",
            "/api/shred/seed",
            Some(json!({ "fileName": seed_name, "sizeKb": 32 })),
            None,
        )
        .await;
        assert_eq!(sandbox_resp.status, 201);
        let added = sandbox_resp.body["added"].as_str().unwrap();
        assert!(added.ends_with(&seed_name));
        let files = sandbox_resp.body["files"].as_array().unwrap();
        assert!(files
            .iter()
            .any(|f| f["fileName"].as_str() == Some(seed_name.as_str())));

        // Clean up seeded file inside sandbox_root
        let seeded_abs = sandbox_root().join(added);
        let _ = std::fs::remove_file(&seeded_abs);
        let queue_dir_file = get_shred_queue_directory().join(&seed_name);
        let _ = std::fs::remove_file(&queue_dir_file);
    }

    #[tokio::test]
    async fn ipc_updater_status_dto_roundtrip() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();

        let status = dispatch_api(&backend, "GET", "/api/updater/status", None, None).await;
        assert_eq!(status.status, 200);
        let obj = status.body.as_object().unwrap();
        assert!(obj.get("phase").and_then(Value::as_str).is_some());
        assert!(obj.get("progressPercent").and_then(Value::as_u64).is_some());
        assert!(obj.get("bytesDownloaded").and_then(Value::as_u64).is_some());
        assert!(obj.get("totalBytes").and_then(Value::as_u64).is_some());
        assert!(obj.get("autoLaunched").and_then(Value::as_bool).is_some());
        assert!(obj.get("updatedAt").and_then(Value::as_str).is_some());
        assert!(obj.contains_key("version"));
        assert!(obj.contains_key("assetName"));
        assert!(obj.contains_key("message"));
        assert!(obj.contains_key("error"));
    }

    #[tokio::test]
    async fn targeted_uninstall_cancel_isolates_operations() {
        use super::{cancel_uninstall_by_id, UninstallCancelGuard};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let flag_a = Arc::new(AtomicBool::new(false));
        let flag_b = Arc::new(AtomicBool::new(false));
        let id_a = "test-op-iso-a".to_string();
        let id_b = "test-op-iso-b".to_string();

        let guard_a = UninstallCancelGuard::register(id_a.clone(), Arc::clone(&flag_a)).unwrap();
        let _guard_b = UninstallCancelGuard::register(id_b.clone(), Arc::clone(&flag_b)).unwrap();

        // Duplicate active operationId must be rejected
        assert!(
            UninstallCancelGuard::register(id_a.clone(), Arc::new(AtomicBool::new(false))).is_err()
        );

        // Missing operationId -> 400
        let backend = build_test_backend();
        let missing = dispatch_api(
            &backend,
            "POST",
            "/api/programs/uninstall/cancel",
            Some(json!({})),
            None,
        )
        .await;
        assert_eq!(missing.status, 400);

        // Unknown operationId -> 200 cancelled:false
        let unknown = dispatch_api(
            &backend,
            "POST",
            "/api/programs/uninstall/cancel",
            Some(json!({ "operationId": "nonexistent-op" })),
            None,
        )
        .await;
        assert_eq!(unknown.status, 200);
        assert_eq!(unknown.body["cancelled"], json!(false));

        // Cancel only A -> B must remain untouched
        let cancel_a = dispatch_api(
            &backend,
            "POST",
            "/api/programs/uninstall/cancel",
            Some(json!({ "operationId": id_a })),
            None,
        )
        .await;
        assert_eq!(cancel_a.status, 200);
        assert_eq!(cancel_a.body["cancelled"], json!(true));
        assert!(flag_a.load(Ordering::SeqCst));
        assert!(!flag_b.load(Ordering::SeqCst));

        // After drop, A is no longer registered
        drop(guard_a);
        assert!(!cancel_uninstall_by_id(&id_a));
        assert!(cancel_uninstall_by_id(&id_b));
        assert!(flag_b.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn clean_busy_returns_409_with_code() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();
        let lock = backend.daemon.cleanup_lock();
        let _held = lock.lock().await;

        let resp = dispatch_api(
            &backend,
            "POST",
            "/api/clean",
            Some(json!({ "categoryIds": ["user_temp"] })),
            None,
        )
        .await;
        assert_eq!(resp.status, 409);
        assert_eq!(resp.body["code"], json!("cleanup_busy"));
    }

    #[tokio::test]
    async fn clean_success_includes_warnings_array() {
        let _env = TestEnv::enter(Some("false")).await;
        let backend = build_test_backend();

        let resp = dispatch_api(
            &backend,
            "POST",
            "/api/clean",
            Some(json!({ "categoryIds": ["user_temp"] })),
            None,
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(resp.body.get("report").is_some());
        assert!(resp
            .body
            .get("warnings")
            .and_then(Value::as_array)
            .is_some());
    }
}
