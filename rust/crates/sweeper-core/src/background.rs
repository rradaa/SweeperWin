//! Automatic background scanning & cleanup schedule execution daemon.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::RngCore;
use tokio::sync::{Mutex, RwLock};

use crate::error::{Result, SweeperError};
use crate::scanner::{
    execute_cleanup, run_deep_scan, CleanupParams, DeepScanParams, UserApprovedFiles,
};
use crate::schedule::{compute_next_run, ScheduleTimeInput};
use crate::shredder::execute_shred_batch;
use crate::store::{AppStore, BackgroundScanPatch};
use crate::types::{
    BackgroundScanConfig, CleanupCategoryResult, CleanupReport, CleanupSchedule, DeepScanResult,
    JunkCategoryId, ReportTrigger, SafetyLevel, ScanMode, ScheduleCadence,
};

fn random_report_id() -> String {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    format!("rep_{}", hex::encode(b))
}

fn max_future_horizon(cadence: ScheduleCadence) -> chrono::Duration {
    match cadence {
        ScheduleCadence::OnIdle => chrono::Duration::minutes(30),
        ScheduleCadence::Daily => chrono::Duration::days(2),
        ScheduleCadence::Weekly => chrono::Duration::days(8),
        ScheduleCadence::Monthly => chrono::Duration::days(32),
    }
}

pub type DataMutatedCallback = Arc<dyn Fn() + Send + Sync>;

pub struct BackgroundDaemon {
    store: Arc<AppStore>,
    approved_files: Arc<UserApprovedFiles>,
    latest_scan: RwLock<Option<Arc<DeepScanResult>>>,
    scan_lock: Mutex<()>,
    schedule_lock: Mutex<()>,
    cleanup_op_lock: Arc<Mutex<()>>,
    notifier: std::sync::RwLock<Option<DataMutatedCallback>>,
    last_tick_at: std::sync::Mutex<Option<DateTime<Utc>>>,
}

impl BackgroundDaemon {
    pub fn new(store: Arc<AppStore>, approved_files: Arc<UserApprovedFiles>) -> Self {
        Self {
            store,
            approved_files,
            latest_scan: RwLock::new(None),
            scan_lock: Mutex::new(()),
            schedule_lock: Mutex::new(()),
            cleanup_op_lock: Arc::new(Mutex::new(())),
            notifier: std::sync::RwLock::new(None),
            last_tick_at: std::sync::Mutex::new(None),
        }
    }

    pub fn set_on_data_mutated(&self, cb: DataMutatedCallback) {
        if let Ok(mut guard) = self.notifier.write() {
            *guard = Some(cb);
        }
    }

    fn notify_data_mutated(&self) {
        let cb = self
            .notifier
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone));
        if let Some(callback) = cb {
            callback();
        }
    }

    /// Shared coordination lock serializing background sweeps with manual clean/shred operations.
    pub fn cleanup_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.cleanup_op_lock)
    }

    pub async fn get_latest_scan(&self) -> Option<DeepScanResult> {
        self.shared_latest_scan().await.as_deref().cloned()
    }

    pub async fn shared_latest_scan(&self) -> Option<Arc<DeepScanResult>> {
        self.latest_scan.read().await.clone()
    }

    pub async fn set_latest_scan(&self, scan: Option<DeepScanResult>) {
        *self.latest_scan.write().await = scan.map(Arc::new);
    }

    pub async fn refresh_and_persist_scan_snapshot(
        &self,
        mode: ScanMode,
    ) -> Result<(DeepScanResult, BackgroundScanConfig)> {
        let state = self.store.shared_state().await?;
        let refreshed = run_deep_scan(DeepScanParams {
            mode,
            category_ids: None,
            min_file_age_days: state.engine.min_file_age_days,
            concurrency_limit: state.engine.concurrency_limit,
            low_priority_yield: if mode == ScanMode::Background {
                state.background_scan.low_priority_yield
            } else {
                false
            },
            unbounded_collection: false,
        })
        .await;

        self.set_latest_scan(Some(refreshed.clone())).await;
        let bg = self
            .store
            .save_scan_snapshot_and_background(
                Some(refreshed.clone()),
                BackgroundScanPatch {
                    last_scan_at: Some(Some(refreshed.completed_at.clone())),
                    last_reclaimable_bytes: Some(refreshed.total_bytes),
                    last_files_found: Some(refreshed.total_files),
                    last_duration_ms: Some(refreshed.metrics.duration_ms),
                    ..Default::default()
                },
            )
            .await?;

        Ok((refreshed, bg))
    }

    /// Runs a low-priority background scan cycle (serialized so overlapping triggers never race).
    pub async fn run_background_scan_cycle(&self) -> Result<DeepScanResult> {
        let _guard = self.scan_lock.lock().await;
        let Ok(_cleanup_guard) = self.cleanup_op_lock.try_lock() else {
            if let Some(latest) = self.get_latest_scan().await {
                return Ok(latest);
            }
            return Err(SweeperError::CommandFailed(
                "Manuel temizlik sürerken arka plan taraması ertelendi.".into(),
            ));
        };
        let state = self.store.shared_state().await?;

        let scan_result = run_deep_scan(DeepScanParams {
            mode: ScanMode::Background,
            category_ids: None,
            min_file_age_days: state.engine.min_file_age_days,
            concurrency_limit: state.engine.concurrency_limit.min(2),
            low_priority_yield: state.background_scan.low_priority_yield,
            unbounded_collection: false,
        })
        .await;

        self.set_latest_scan(Some(scan_result.clone())).await;

        let interval_mins = state.background_scan.interval_minutes.max(5) as i64;
        let next_scan_at = (Utc::now() + chrono::Duration::minutes(interval_mins))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        self.store
            .save_scan_snapshot_and_background(
                Some(scan_result.clone()),
                BackgroundScanPatch {
                    last_scan_at: Some(Some(scan_result.completed_at.clone())),
                    last_reclaimable_bytes: Some(scan_result.total_bytes),
                    last_files_found: Some(scan_result.total_files),
                    last_duration_ms: Some(scan_result.metrics.duration_ms),
                    next_scan_at: Some(Some(next_scan_at)),
                    ..Default::default()
                },
            )
            .await?;

        let threshold_bytes = (state.background_scan.alert_threshold_mb as u64) * 1024 * 1024;
        if state.background_scan.auto_clean_safe_categories
            && scan_result.total_bytes >= threshold_bytes
            && scan_result.total_files > 0
        {
            let safe_ids: Vec<JunkCategoryId> = scan_result
                .categories
                .iter()
                .filter(|c| c.safety_level == SafetyLevel::Safe && c.file_count > 0)
                .map(|c| c.id)
                .collect();

            if !safe_ids.is_empty() {
                let _op_guard = crate::CriticalOpGuard::enter();
                let cleaned = execute_cleanup(
                    CleanupParams {
                        category_ids: Some(safe_ids),
                        relative_paths: None,
                        min_file_age_days: state.engine.min_file_age_days,
                    },
                    &self.approved_files,
                )
                .await;

                if cleaned.total_files_removed > 0 {
                    let report = CleanupReport {
                        id: random_report_id(),
                        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        trigger: ReportTrigger::Background,
                        action_label: "Otomatik Arka Plan Taraması".into(),
                        categories: cleaned.categories,
                        total_files_removed: cleaned.total_files_removed,
                        total_bytes_freed: cleaned.total_bytes_freed,
                        errors_count: cleaned.errors_count,
                        duration_ms: cleaned.duration_ms,
                        peak_rss_mb: cleaned.peak_rss_mb,
                        shred_algorithm: None,
                    };
                    self.store.append_report(report).await?;
                    let (post_scan, _) = self
                        .refresh_and_persist_scan_snapshot(ScanMode::Background)
                        .await?;
                    self.notify_data_mutated();
                    return Ok(post_scan);
                }
            }
        }

        self.notify_data_mutated();
        Ok(scan_result)
    }

    /// Executes a single cleanup schedule immediately and persists its report.
    pub async fn execute_schedule_now(
        &self,
        schedule_id: &str,
    ) -> Result<(CleanupSchedule, CleanupReport)> {
        let _sched_guard = self.schedule_lock.lock().await;
        let Ok(_cleanup_guard) = self.cleanup_op_lock.try_lock() else {
            return Err(SweeperError::CommandFailed(
                "Başka bir temizlik veya parçalama işlemi şu anda sürüyor.".into(),
            ));
        };
        let _op_guard = crate::CriticalOpGuard::enter();
        let state = self.store.shared_state().await?;
        let schedule = state
            .schedules
            .iter()
            .find(|s| s.id == schedule_id)
            .cloned()
            .ok_or_else(|| SweeperError::NotFound("Zamanlama bulunamadı.".into()))?;

        let now = Utc::now();
        let report = if schedule.use_secure_shred {
            let scan = run_deep_scan(DeepScanParams {
                mode: ScanMode::Scheduled,
                category_ids: Some(schedule.categories.clone()),
                min_file_age_days: schedule.min_file_age_days,
                concurrency_limit: state.engine.concurrency_limit,
                low_priority_yield: false,
                unbounded_collection: true,
            })
            .await;

            let paths: Vec<String> = scan.files.iter().map(|f| f.relative_path.clone()).collect();
            let shred_res = execute_shred_batch(
                &paths,
                schedule.shred_algorithm,
                state.engine.shred_chunk_size_kb,
                &self.approved_files,
            )
            .await;

            let result_by_display: HashMap<&str, &crate::types::ShredFileResult> = shred_res
                .results
                .iter()
                .map(|r| (r.display_path.as_str(), r))
                .collect();

            let mut cat_map: HashMap<JunkCategoryId, CleanupCategoryResult> = HashMap::new();
            for file in &scan.files {
                let bucket = cat_map
                    .entry(file.category_id)
                    .or_insert(CleanupCategoryResult {
                        category_id: file.category_id,
                        files_deleted: 0,
                        bytes_freed: 0,
                        errors: 0,
                    });
                if let Some(entry) = result_by_display.get(file.display_path.as_str()) {
                    if entry.success {
                        bucket.files_deleted += 1;
                        bucket.bytes_freed = bucket.bytes_freed.saturating_add(entry.size_bytes);
                    } else {
                        bucket.errors += 1;
                    }
                }
            }

            let errors_count = shred_res.results.iter().filter(|r| !r.success).count();
            CleanupReport {
                id: random_report_id(),
                timestamp: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                trigger: ReportTrigger::Scheduled,
                action_label: format!("{} (Parçalama)", schedule.name),
                categories: cat_map.into_values().collect(),
                total_files_removed: shred_res.total_files_shredded,
                total_bytes_freed: shred_res.total_bytes_destroyed,
                errors_count,
                duration_ms: shred_res.duration_ms,
                peak_rss_mb: shred_res.peak_rss_mb,
                shred_algorithm: Some(schedule.shred_algorithm),
            }
        } else {
            let cleaned = execute_cleanup(
                CleanupParams {
                    category_ids: Some(schedule.categories.clone()),
                    relative_paths: None,
                    min_file_age_days: schedule.min_file_age_days,
                },
                &self.approved_files,
            )
            .await;

            CleanupReport {
                id: random_report_id(),
                timestamp: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                trigger: ReportTrigger::Scheduled,
                action_label: schedule.name.clone(),
                categories: cleaned.categories,
                total_files_removed: cleaned.total_files_removed,
                total_bytes_freed: cleaned.total_bytes_freed,
                errors_count: cleaned.errors_count,
                duration_ms: cleaned.duration_ms,
                peak_rss_mb: cleaned.peak_rss_mb,
                shred_algorithm: None,
            }
        };

        let last_run_iso = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let fallback_next = compute_next_run(
            ScheduleTimeInput {
                cadence: schedule.cadence,
                time_of_day: &schedule.time_of_day,
                day_of_week: schedule.day_of_week,
                day_of_month: schedule.day_of_month,
            },
            now,
        );
        let (updated_schedule, _) = self
            .store
            .update_schedules(|schedules| {
                if let Some(target) = schedules.iter_mut().find(|s| s.id == schedule_id) {
                    target.last_run_at = Some(last_run_iso.clone());
                    target.next_run_at = compute_next_run(
                        ScheduleTimeInput {
                            cadence: target.cadence,
                            time_of_day: &target.time_of_day,
                            day_of_week: target.day_of_week,
                            day_of_month: target.day_of_month,
                        },
                        now,
                    );
                    target.clone()
                } else {
                    CleanupSchedule {
                        last_run_at: Some(last_run_iso.clone()),
                        next_run_at: fallback_next.clone(),
                        ..schedule.clone()
                    }
                }
            })
            .await?;
        self.store.append_report(report.clone()).await?;
        let refresh_res = self
            .refresh_and_persist_scan_snapshot(ScanMode::Scheduled)
            .await;
        self.notify_data_mutated();
        let _ = refresh_res?;

        Ok((updated_schedule, report))
    }

    /// Starts the background daemon task with a callback invoked after data mutations.
    pub fn spawn_with_notifier(
        self: &Arc<Self>,
        on_data_mutated: DataMutatedCallback,
    ) -> tokio::task::JoinHandle<()> {
        self.set_on_data_mutated(on_data_mutated);
        self.spawn()
    }

    /// Starts the background daemon task (initial scan after 1.5s if due, tick every 60s).
    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let daemon = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            if let Ok(state) = daemon.store.shared_state().await {
                if state.background_scan.enabled {
                    let now = Utc::now();
                    let interval_mins = state.background_scan.interval_minutes.max(5) as i64;
                    let max_horizon = chrono::Duration::minutes(interval_mins + 10);
                    let scan_due = state
                        .background_scan
                        .next_scan_at
                        .as_deref()
                        .and_then(|iso| DateTime::parse_from_rfc3339(iso).ok())
                        .map(|dt| {
                            let utc_dt = dt.with_timezone(&Utc);
                            utc_dt <= now || utc_dt > now + max_horizon
                        })
                        .unwrap_or(true);
                    if scan_due {
                        if let Err(err) = daemon.run_background_scan_cycle().await {
                            crate::windows_system::log_local_error(
                                "daemon",
                                &format!("Initial scan failed: {err}"),
                            );
                        }
                    }
                }
            }

            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Err(err) = daemon.tick().await {
                    crate::windows_system::log_local_error(
                        "daemon",
                        &format!("Daemon tick failed: {err}"),
                    );
                }
            }
        })
    }

    async fn tick(&self) -> Result<()> {
        self.tick_with_inputs(
            Utc::now(),
            crate::windows_system::get_system_idle_duration_secs(),
        )
        .await
    }

    /// Evaluates background scans and schedules for the provided timestamp and idle duration.
    pub async fn tick_with_inputs(&self, now: DateTime<Utc>, idle_secs: Option<u64>) -> Result<()> {
        const MIN_IDLE_SECS: u64 = 300;
        const WAKE_JUMP_SECS: i64 = 120;
        const OVERDUE_ADVANCE_MINS: i64 = 30;

        let woke_or_jumped = {
            let mut guard = self.last_tick_at.lock().unwrap_or_else(|e| e.into_inner());
            let jumped = guard
                .map(|prev| {
                    let delta = (now - prev).num_seconds();
                    !(-WAKE_JUMP_SECS..=WAKE_JUMP_SECS).contains(&delta)
                })
                .unwrap_or(false);
            *guard = Some(now);
            jumped
        };

        let state = self.store.shared_state().await?;

        if state.background_scan.enabled {
            let interval_mins = state.background_scan.interval_minutes.max(5) as i64;
            let max_scan_horizon = chrono::Duration::minutes(interval_mins + 10);
            match state.background_scan.next_scan_at.as_deref() {
                Some(next_iso) => {
                    if let Ok(dt) = DateTime::parse_from_rfc3339(next_iso) {
                        let utc_dt = dt.with_timezone(&Utc);
                        if utc_dt <= now {
                            if let Err(err) = self.run_background_scan_cycle().await {
                                crate::windows_system::log_local_error(
                                    "daemon",
                                    &format!("Scheduled background scan failed: {err}"),
                                );
                            }
                        } else if utc_dt > now + max_scan_horizon {
                            let repaired_next = (now + chrono::Duration::minutes(interval_mins))
                                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                            let _ = self
                                .store
                                .update_background_scan(BackgroundScanPatch {
                                    next_scan_at: Some(Some(repaired_next)),
                                    ..Default::default()
                                })
                                .await;
                        }
                    } else {
                        let repaired_next = (now + chrono::Duration::minutes(interval_mins))
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                        let _ = self
                            .store
                            .update_background_scan(BackgroundScanPatch {
                                next_scan_at: Some(Some(repaired_next)),
                                ..Default::default()
                            })
                            .await;
                    }
                }
                None => {
                    let repaired_next = (now + chrono::Duration::minutes(interval_mins))
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                    let _ = self
                        .store
                        .update_background_scan(BackgroundScanPatch {
                            next_scan_at: Some(Some(repaired_next)),
                            ..Default::default()
                        })
                        .await;
                }
            }
        }

        let mut advance_ids: HashSet<String> = HashSet::new();
        let mut due_ids: Vec<String> = Vec::new();

        for s in &state.schedules {
            if !s.enabled {
                continue;
            }
            let parsed = DateTime::parse_from_rfc3339(&s.next_run_at)
                .ok()
                .map(|dt| dt.with_timezone(&Utc));

            match parsed {
                None => {
                    // Unparseable timestamp: repair to next valid run.
                    advance_ids.insert(s.id.clone());
                }
                Some(next_dt) if next_dt > now + max_future_horizon(s.cadence) => {
                    // Out-of-range future timestamp (clock rollback recovery).
                    advance_ids.insert(s.id.clone());
                }
                Some(next_dt) if next_dt <= now => {
                    let overdue = now - next_dt;
                    if overdue > chrono::Duration::minutes(OVERDUE_ADVANCE_MINS) {
                        // Advance stale missed schedules without triggering a catch-up storm.
                        advance_ids.insert(s.id.clone());
                    } else if s.cadence == ScheduleCadence::OnIdle {
                        if !woke_or_jumped && idle_secs.is_some_and(|secs| secs >= MIN_IDLE_SECS) {
                            due_ids.push(s.id.clone());
                        }
                    } else {
                        due_ids.push(s.id.clone());
                    }
                }
                Some(_) => {}
            }
        }

        if woke_or_jumped && due_ids.len() > 1 {
            // Coalesce post-wake due schedules into at most one run and advance the rest.
            for extra_id in due_ids.drain(1..) {
                advance_ids.insert(extra_id);
            }
        }

        if !advance_ids.is_empty() {
            let advance_ids_cloned = advance_ids.clone();
            let _ = self
                .store
                .update_schedules(move |schedules| {
                    for s in schedules.iter_mut() {
                        if advance_ids_cloned.contains(&s.id) {
                            s.next_run_at = compute_next_run(
                                ScheduleTimeInput {
                                    cadence: s.cadence,
                                    time_of_day: &s.time_of_day,
                                    day_of_week: s.day_of_week,
                                    day_of_month: s.day_of_month,
                                },
                                now,
                            );
                        }
                    }
                })
                .await;
        }

        for id in due_ids {
            if let Err(err) = self.execute_schedule_now(&id).await {
                crate::windows_system::log_local_error(
                    "daemon",
                    &format!("Schedule {id} failed: {err}"),
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::types::JunkCategoryId;

    #[tokio::test]
    async fn tick_rejects_none_idle_defers_on_wake_advances_overdue_and_repairs_rollback() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(AppStore::new(dir.path().join("config.json")));
        let approved = Arc::new(UserApprovedFiles::new());
        let daemon = BackgroundDaemon::new(Arc::clone(&store), approved);

        let base_now = Utc::now();
        let due_idle_iso = (base_now - chrono::Duration::minutes(2))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let stale_iso = (base_now - chrono::Duration::minutes(90))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let far_future_iso = (base_now + chrono::Duration::days(400))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        store
            .save_schedules(vec![
                CleanupSchedule {
                    id: "sched_idle".into(),
                    name: "Idle".into(),
                    enabled: true,
                    cadence: ScheduleCadence::OnIdle,
                    time_of_day: "03:00".into(),
                    day_of_week: 0,
                    day_of_month: 1,
                    categories: vec![JunkCategoryId::UserTemp],
                    min_file_age_days: 0,
                    use_secure_shred: false,
                    shred_algorithm: crate::types::ShredAlgorithm::Zero1Pass,
                    last_run_at: None,
                    next_run_at: due_idle_iso.clone(),
                    created_at: base_now.to_rfc3339(),
                },
                CleanupSchedule {
                    id: "sched_stale".into(),
                    name: "Stale".into(),
                    enabled: true,
                    cadence: ScheduleCadence::Daily,
                    time_of_day: "03:00".into(),
                    day_of_week: 0,
                    day_of_month: 1,
                    categories: vec![JunkCategoryId::UserTemp],
                    min_file_age_days: 0,
                    use_secure_shred: false,
                    shred_algorithm: crate::types::ShredAlgorithm::Zero1Pass,
                    last_run_at: None,
                    next_run_at: stale_iso,
                    created_at: base_now.to_rfc3339(),
                },
                CleanupSchedule {
                    id: "sched_rollback".into(),
                    name: "Rollback".into(),
                    enabled: true,
                    cadence: ScheduleCadence::Daily,
                    time_of_day: "03:00".into(),
                    day_of_week: 0,
                    day_of_month: 1,
                    categories: vec![JunkCategoryId::UserTemp],
                    min_file_age_days: 0,
                    use_secure_shred: false,
                    shred_algorithm: crate::types::ShredAlgorithm::Zero1Pass,
                    last_run_at: None,
                    next_run_at: far_future_iso,
                    created_at: base_now.to_rfc3339(),
                },
                CleanupSchedule {
                    id: "sched_bad".into(),
                    name: "Bad".into(),
                    enabled: true,
                    cadence: ScheduleCadence::Daily,
                    time_of_day: "03:00".into(),
                    day_of_week: 0,
                    day_of_month: 1,
                    categories: vec![JunkCategoryId::UserTemp],
                    min_file_age_days: 0,
                    use_secure_shred: false,
                    shred_algorithm: crate::types::ShredAlgorithm::Zero1Pass,
                    last_run_at: None,
                    next_run_at: "not-a-timestamp".into(),
                    created_at: base_now.to_rfc3339(),
                },
            ])
            .await
            .unwrap();

        // Disable background scan so tick only evaluates schedules
        store
            .update_background_scan(BackgroundScanPatch {
                enabled: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();

        // Tick 1 with idle_secs = None: OnIdle must NOT run; stale/rollback/bad must be repaired/advanced.
        daemon.tick_with_inputs(base_now, None).await.unwrap();
        let after_t1 = store.load_state().await.unwrap();
        assert!(
            after_t1.reports.is_empty(),
            "OnIdle must not fire when idle_secs is None"
        );
        let s_idle = after_t1
            .schedules
            .iter()
            .find(|s| s.id == "sched_idle")
            .unwrap();
        assert_eq!(s_idle.next_run_at, due_idle_iso);

        for sid in ["sched_stale", "sched_rollback", "sched_bad"] {
            let s = after_t1.schedules.iter().find(|x| x.id == sid).unwrap();
            let parsed = DateTime::parse_from_rfc3339(&s.next_run_at)
                .unwrap()
                .with_timezone(&Utc);
            assert!(parsed > base_now, "{sid} should be repaired to future");
            assert!(
                parsed <= base_now + chrono::Duration::days(2),
                "{sid} should be within cadence horizon"
            );
        }

        // Tick 2 with +180s wake jump & idle_secs = 600: OnIdle must be deferred due to wake jump!
        let wake_now = base_now + chrono::Duration::seconds(180);
        daemon.tick_with_inputs(wake_now, Some(600)).await.unwrap();
        let after_t2 = store.load_state().await.unwrap();
        let s_idle2 = after_t2
            .schedules
            .iter()
            .find(|s| s.id == "sched_idle")
            .unwrap();
        assert!(
            s_idle2.last_run_at.is_none(),
            "OnIdle must be deferred on wake jump"
        );
    }
}
