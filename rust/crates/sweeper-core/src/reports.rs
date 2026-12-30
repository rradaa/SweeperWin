//! Unified reports & activity history aggregation.

use std::collections::HashMap;

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, Weekday};
use serde::{Deserialize, Serialize};

use crate::programs::UninstallHistoryEntry;
use crate::types::{CleanupReport, ReportTrigger};

const DEFAULT_LOGS_LIMIT: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyTrendPoint {
    pub day_label: String,
    pub bytes: u64,
    pub percent: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedActivityLog {
    pub id: String,
    pub timestamp: String,
    pub title: String,
    pub bytes: u64,
    pub kind: String, // "temizlik" | "parcalama" | "kaldirma"
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportsSummary {
    pub period: String,
    pub total_bytes_saved: u64,
    pub completed_operations: usize,
    pub avg_duration_seconds: f64,
    pub trend: Vec<DailyTrendPoint>,
    pub logs: Vec<UnifiedActivityLog>,
    pub total_logs_count: usize,
}

fn tr_weekday_short(w: Weekday) -> &'static str {
    match w {
        Weekday::Mon => "Pzt",
        Weekday::Tue => "Sal",
        Weekday::Wed => "Çar",
        Weekday::Thu => "Per",
        Weekday::Fri => "Cum",
        Weekday::Sat => "Cmt",
        Weekday::Sun => "Paz",
    }
}

fn parse_local_dt(ts: &str) -> Option<DateTime<Local>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Local))
}

fn in_period_local(parsed: Option<DateTime<Local>>, period: &str, today: NaiveDate) -> bool {
    match period {
        "all" => true,
        "7d" => parsed.is_some_and(|dt| {
            let d = dt.date_naive();
            d >= today - Duration::days(6) && d <= today
        }),
        "30d" => parsed.is_some_and(|dt| {
            let d = dt.date_naive();
            d >= today - Duration::days(29) && d <= today
        }),
        _ => true,
    }
}

fn scale_trend_buckets(buckets: Vec<(String, u64)>) -> Vec<DailyTrendPoint> {
    let max_b = buckets.iter().map(|(_, b)| *b).max().unwrap_or(0).max(1);
    buckets
        .into_iter()
        .map(|(day_label, bytes)| DailyTrendPoint {
            day_label,
            bytes,
            percent: if bytes == 0 {
                12
            } else {
                (16 + ((bytes as f64 / max_b as f64) * 84.0).round() as u32).min(100)
            },
        })
        .collect()
}

fn format_range_label(start: NaiveDate, end: NaiveDate) -> String {
    if start == end {
        format!("{:02}.{:02}", start.day(), start.month())
    } else if start.month() == end.month() {
        format!("{:02}-{:02}.{:02}", start.day(), end.day(), end.month())
    } else {
        format!(
            "{:02}.{:02}-{:02}.{:02}",
            start.day(),
            start.month(),
            end.day(),
            end.month()
        )
    }
}

fn build_trend_buckets(
    daily_totals: &HashMap<NaiveDate, u64>,
    period: &str,
    today: NaiveDate,
) -> Vec<DailyTrendPoint> {
    match period {
        "30d" => {
            // 6 contiguous 5-day buckets covering [today - 29 ..= today]
            let start_30d = today - Duration::days(29);
            let mut buckets = Vec::with_capacity(6);
            for idx in 0..6i64 {
                let b_start = start_30d + Duration::days(idx * 5);
                let b_end = b_start + Duration::days(4);
                let mut sum = 0u64;
                let mut d = b_start;
                while d <= b_end {
                    if let Some(&v) = daily_totals.get(&d) {
                        sum = sum.saturating_add(v);
                    }
                    d += Duration::days(1);
                }
                buckets.push((format_range_label(b_start, b_end), sum));
            }
            scale_trend_buckets(buckets)
        }
        "all" => {
            let min_date = daily_totals.keys().copied().min();
            let max_date = daily_totals.keys().copied().max();
            match (min_date, max_date) {
                (Some(min_d), Some(max_d)) => {
                    let end_d = max_d.max(today);
                    let span_days = (end_d - min_d).num_days() + 1;
                    if span_days <= 7 {
                        let start_d = end_d - Duration::days(6);
                        let mut buckets = Vec::with_capacity(7);
                        for i in 0..7i64 {
                            let target = start_d + Duration::days(i);
                            let sum = daily_totals.get(&target).copied().unwrap_or(0);
                            buckets.push((tr_weekday_short(target.weekday()).to_string(), sum));
                        }
                        scale_trend_buckets(buckets)
                    } else {
                        let bucket_days = (span_days + 6) / 7;
                        let mut buckets = Vec::with_capacity(7);
                        for i in 0..7i64 {
                            let b_start = min_d + Duration::days(i * bucket_days);
                            if b_start > end_d {
                                break;
                            }
                            let b_end =
                                (min_d + Duration::days((i + 1) * bucket_days - 1)).min(end_d);
                            let mut sum = 0u64;
                            for (&d, &v) in daily_totals {
                                if d >= b_start && d <= b_end {
                                    sum = sum.saturating_add(v);
                                }
                            }
                            buckets.push((format_range_label(b_start, b_end), sum));
                        }
                        scale_trend_buckets(buckets)
                    }
                }
                _ => {
                    let mut buckets = Vec::with_capacity(7);
                    for i in 0..7i64 {
                        let target = today - Duration::days(6 - i);
                        buckets.push((tr_weekday_short(target.weekday()).to_string(), 0));
                    }
                    scale_trend_buckets(buckets)
                }
            }
        }
        _ => {
            // "7d": 7 daily local-calendar buckets aligned with [today - 6 ..= today]
            let mut buckets = Vec::with_capacity(7);
            for i in 0..7i64 {
                let target = today - Duration::days(6 - i);
                let sum = daily_totals.get(&target).copied().unwrap_or(0);
                buckets.push((tr_weekday_short(target.weekday()).to_string(), sum));
            }
            scale_trend_buckets(buckets)
        }
    }
}

/// Builds KPI metrics, trend buckets, and unified activity feed from cleanup/shred/uninstall logs.
pub fn build_reports_summary(
    reports: &[CleanupReport],
    uninstall_history: &[UninstallHistoryEntry],
    period: &str,
) -> ReportsSummary {
    build_reports_summary_paged(
        reports,
        uninstall_history,
        period,
        0,
        Some(DEFAULT_LOGS_LIMIT),
    )
}

/// Builds paginated KPI metrics, trend buckets, and unified activity feed.
pub fn build_reports_summary_paged(
    reports: &[CleanupReport],
    uninstall_history: &[UninstallHistoryEntry],
    period: &str,
    offset: usize,
    limit: Option<usize>,
) -> ReportsSummary {
    build_reports_summary_filtered(reports, uninstall_history, period, None, offset, limit)
}

/// Builds paginated KPI metrics, trend buckets, and unified activity feed with optional kind filter.
/// KPIs and trend buckets always cover the full `period`; `kind` filters the returned activity logs
/// across the entire history before pagination.
pub fn build_reports_summary_filtered(
    reports: &[CleanupReport],
    uninstall_history: &[UninstallHistoryEntry],
    period: &str,
    kind: Option<&str>,
    offset: usize,
    limit: Option<usize>,
) -> ReportsSummary {
    let local_now = Local::now();
    let today = local_now.date_naive();
    let normalized_period = match period {
        "7d" | "30d" | "all" => period,
        _ => "7d",
    };

    let mut daily_totals: HashMap<NaiveDate, u64> = HashMap::new();
    let mut total_bytes_saved = 0u64;
    let mut total_duration_ms = 0u64;
    let mut completed_operations = 0usize;
    let mut sortable_logs: Vec<(i64, UnifiedActivityLog)> = Vec::new();

    for r in reports {
        let parsed = parse_local_dt(&r.timestamp);
        if let Some(dt) = parsed {
            let entry = daily_totals.entry(dt.date_naive()).or_insert(0);
            *entry = entry.saturating_add(r.total_bytes_freed);
        }
        if !in_period_local(parsed, normalized_period, today) {
            continue;
        }
        completed_operations += 1;
        total_bytes_saved = total_bytes_saved.saturating_add(r.total_bytes_freed);
        total_duration_ms = total_duration_ms.saturating_add(r.duration_ms);
        let kind = match r.trigger {
            ReportTrigger::Shred => "parcalama",
            _ => "temizlik",
        };
        let status = if r.errors_count == 0 {
            "Başarılı"
        } else {
            "Kısmi"
        };
        let sort_ms = parsed.map(|dt| dt.timestamp_millis()).unwrap_or(i64::MIN);
        sortable_logs.push((
            sort_ms,
            UnifiedActivityLog {
                id: r.id.clone(),
                timestamp: r.timestamp.clone(),
                title: r.action_label.clone(),
                bytes: r.total_bytes_freed,
                kind: kind.into(),
                status: status.into(),
            },
        ));
    }

    for u in uninstall_history {
        let parsed = parse_local_dt(&u.timestamp);
        if let Some(dt) = parsed {
            let entry = daily_totals.entry(dt.date_naive()).or_insert(0);
            *entry = entry.saturating_add(u.bytes_freed);
        }
        if !in_period_local(parsed, normalized_period, today) {
            continue;
        }
        completed_operations += 1;
        total_bytes_saved = total_bytes_saved.saturating_add(u.bytes_freed);
        total_duration_ms = total_duration_ms.saturating_add(u.duration_ms);
        let sort_ms = parsed.map(|dt| dt.timestamp_millis()).unwrap_or(i64::MIN);
        sortable_logs.push((
            sort_ms,
            UnifiedActivityLog {
                id: u.id.clone(),
                timestamp: u.timestamp.clone(),
                title: format!("Program Kaldırma: {}", u.program_name),
                bytes: u.bytes_freed,
                kind: "kaldirma".into(),
                status: if u.success { "Başarılı" } else { "Kısmi" }.into(),
            },
        ));
    }

    sortable_logs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
    if let Some(k) = kind.filter(|k| matches!(*k, "temizlik" | "parcalama" | "kaldirma")) {
        sortable_logs.retain(|(_, log)| log.kind == k);
    }
    let total_logs_count = sortable_logs.len();

    let logs_iter = sortable_logs.into_iter().map(|(_, log)| log).skip(offset);
    let logs: Vec<UnifiedActivityLog> = match limit {
        Some(lim) => logs_iter.take(lim).collect(),
        None => logs_iter.collect(),
    };

    let avg_duration_seconds = if completed_operations > 0 {
        ((total_duration_ms as f64 / completed_operations as f64) / 1000.0 * 10.0).round() / 10.0
    } else {
        0.0
    };

    let trend = build_trend_buckets(&daily_totals, normalized_period, today);

    ReportsSummary {
        period: normalized_period.into(),
        total_bytes_saved,
        completed_operations,
        avg_duration_seconds,
        trend,
        logs,
        total_logs_count,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::types::CleanupReport;
    use chrono::Utc;

    #[test]
    fn summarizes_cleanup_shred_and_uninstall_logs() {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let reports = vec![
            CleanupReport {
                id: "rep_1".into(),
                timestamp: now.clone(),
                trigger: ReportTrigger::Manual,
                action_label: "Deep Clean".into(),
                categories: Vec::new(),
                total_files_removed: 10,
                total_bytes_freed: 1_000_000,
                errors_count: 0,
                duration_ms: 2_000,
                peak_rss_mb: 32.0,
                shred_algorithm: None,
            },
            CleanupReport {
                id: "rep_2".into(),
                timestamp: now.clone(),
                trigger: ReportTrigger::Shred,
                action_label: "Shred".into(),
                categories: Vec::new(),
                total_files_removed: 1,
                total_bytes_freed: 500_000,
                errors_count: 0,
                duration_ms: 4_000,
                peak_rss_mb: 32.0,
                shred_algorithm: None,
            },
        ];
        let uninstalls = vec![UninstallHistoryEntry {
            id: "u_1".into(),
            program_name: "DemoApp".into(),
            publisher: "ACME".into(),
            version: "1.0".into(),
            mode: "standard".into(),
            bytes_freed: 500_000,
            leftovers_removed: 2,
            timestamp: now,
            duration_ms: 3_000,
            success: true,
        }];

        let summary = build_reports_summary(&reports, &uninstalls, "7d");
        assert_eq!(summary.total_bytes_saved, 2_000_000);
        assert_eq!(summary.completed_operations, 3);
        assert_eq!(summary.avg_duration_seconds, 3.0);
        assert_eq!(summary.trend.len(), 7);
        assert_eq!(summary.logs.len(), 3);
        assert_eq!(summary.total_logs_count, 3);
        assert_eq!(summary.trend.last().unwrap().percent, 100);
    }

    #[test]
    fn rejects_corrupt_timestamps_from_7d_30d_and_sorts_by_epoch() {
        let now = Local::now();
        let t_old = (now - Duration::hours(2))
            .with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let t_new = (now - Duration::minutes(5))
            .with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let reports = vec![
            CleanupReport {
                id: "rep_corrupt".into(),
                timestamp: "not-a-timestamp".into(),
                trigger: ReportTrigger::Manual,
                action_label: "Corrupt".into(),
                categories: Vec::new(),
                total_files_removed: 1,
                total_bytes_freed: 999,
                errors_count: 0,
                duration_ms: 1_000,
                peak_rss_mb: 10.0,
                shred_algorithm: None,
            },
            CleanupReport {
                id: "rep_old".into(),
                timestamp: t_old,
                trigger: ReportTrigger::Manual,
                action_label: "Older".into(),
                categories: Vec::new(),
                total_files_removed: 1,
                total_bytes_freed: 100,
                errors_count: 0,
                duration_ms: 1_000,
                peak_rss_mb: 10.0,
                shred_algorithm: None,
            },
            CleanupReport {
                id: "rep_new".into(),
                timestamp: t_new,
                trigger: ReportTrigger::Manual,
                action_label: "Newer".into(),
                categories: Vec::new(),
                total_files_removed: 1,
                total_bytes_freed: 200,
                errors_count: 0,
                duration_ms: 1_000,
                peak_rss_mb: 10.0,
                shred_algorithm: None,
            },
        ];

        let s7 = build_reports_summary(&reports, &[], "7d");
        assert_eq!(s7.completed_operations, 2);
        assert_eq!(s7.total_bytes_saved, 300);
        assert_eq!(s7.logs[0].id, "rep_new");
        assert_eq!(s7.logs[1].id, "rep_old");

        let s30 = build_reports_summary(&reports, &[], "30d");
        assert_eq!(s30.trend.len(), 6);
        assert_eq!(s30.completed_operations, 2);

        let sall = build_reports_summary(&reports, &[], "all");
        assert!(sall.trend.len() <= 7);
        assert_eq!(sall.completed_operations, 3);
    }

    #[test]
    fn filtered_summary_finds_matching_logs_beyond_first_200() {
        let now = Local::now();
        let mut reports = Vec::with_capacity(205);
        for i in 0..204 {
            let ts = (now - Duration::minutes(i)).to_rfc3339();
            reports.push(CleanupReport {
                id: format!("rep_{i:03}"),
                timestamp: ts,
                trigger: ReportTrigger::Manual,
                action_label: format!("Temizlik {i}"),
                categories: Vec::new(),
                total_files_removed: 1,
                total_bytes_freed: 10,
                errors_count: 0,
                duration_ms: 100,
                peak_rss_mb: 10.0,
                shred_algorithm: None,
            });
        }
        reports.push(CleanupReport {
            id: "rep_shred_old".into(),
            timestamp: (now - Duration::minutes(300)).to_rfc3339(),
            trigger: ReportTrigger::Shred,
            action_label: "Eski Parçalama".into(),
            categories: Vec::new(),
            total_files_removed: 1,
            total_bytes_freed: 50,
            errors_count: 0,
            duration_ms: 200,
            peak_rss_mb: 10.0,
            shred_algorithm: None,
        });

        let unfiltered = build_reports_summary_filtered(&reports, &[], "all", None, 0, Some(200));
        assert_eq!(unfiltered.total_logs_count, 205);
        assert_eq!(unfiltered.logs.len(), 200);
        assert!(!unfiltered.logs.iter().any(|l| l.id == "rep_shred_old"));

        let filtered =
            build_reports_summary_filtered(&reports, &[], "all", Some("parcalama"), 0, Some(200));
        assert_eq!(filtered.total_logs_count, 1);
        assert_eq!(filtered.logs.len(), 1);
        assert_eq!(filtered.logs[0].id, "rep_shred_old");
        // KPIs still cover the full period regardless of kind filter.
        assert_eq!(filtered.completed_operations, 205);
    }
}
