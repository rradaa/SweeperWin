//! Pure deterministic utilities for SemVer 2.0 comparison, schedule next-run
//! calculation, locale resolution, and numeric clamping.

use std::cmp::Ordering;

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, NaiveTime, TimeZone, Utc};

use crate::types::{LanguagePreference, ResolvedLanguage, ScheduleCadence};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemverParts {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

/// Parses a version tag like `"v1.4.2"`, `"1.4.2-beta.10"`, or `"2.0"`.
pub fn parse_semver(input: &str) -> Option<SemverParts> {
    let cleaned = input.trim();
    let cleaned = cleaned
        .strip_prefix('v')
        .or_else(|| cleaned.strip_prefix('V'))
        .unwrap_or(cleaned);

    // Strip build metadata (+...)
    let without_build = cleaned.split('+').next()?;
    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, pre)) if !pre.is_empty() => {
            if !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            (c, Some(pre.to_string()))
        }
        Some(_) => return None,
        None => (without_build, None),
    };

    let mut nums = core.split('.');
    let major: u64 = nums.next()?.parse().ok()?;
    let minor: u64 = nums.next()?.parse().ok()?;
    let patch: u64 = match nums.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if nums.next().is_some() {
        return None;
    }

    Some(SemverParts {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn compare_prerelease(a_pre: &str, b_pre: &str) -> Ordering {
    let a_parts: Vec<&str> = a_pre.split('.').collect();
    let b_parts: Vec<&str> = b_pre.split('.').collect();
    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        let a_seg = a_parts.get(i).copied();
        let b_seg = b_parts.get(i).copied();
        match (a_seg, b_seg) {
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
            (Some(a), Some(b)) if a == b => continue,
            (Some(a), Some(b)) => {
                let a_num = a
                    .parse::<u64>()
                    .ok()
                    .filter(|_| a.bytes().all(|c| c.is_ascii_digit()));
                let b_num = b
                    .parse::<u64>()
                    .ok()
                    .filter(|_| b.bytes().all(|c| c.is_ascii_digit()));
                return match (a_num, b_num) {
                    (Some(an), Some(bn)) => an.cmp(&bn),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => a.cmp(b),
                };
            }
        }
    }
    Ordering::Equal
}

/// Compares two semantic version strings per SemVer 2.0.
/// Returns `Ordering::Greater` if `candidate` > `current`.
pub fn compare_semver(candidate: &str, current: &str) -> Ordering {
    let (Some(a), Some(b)) = (parse_semver(candidate), parse_semver(current)) else {
        return Ordering::Equal;
    };

    match a.major.cmp(&b.major) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match a.minor.cmp(&b.minor) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match a.patch.cmp(&b.patch) {
        Ordering::Equal => {}
        ord => return ord,
    }

    match (a.prerelease.as_deref(), b.prerelease.as_deref()) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(ap), Some(bp)) => compare_prerelease(ap, bp),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScheduleTimeInput<'a> {
    pub cadence: ScheduleCadence,
    pub time_of_day: &'a str,
    pub day_of_week: u32,
    pub day_of_month: u32,
}

/// Strictly parses `"HH:MM"` (`00..=23`, `00..=59`) with exact 5-byte ASCII format.
pub fn parse_strict_hhmm(raw: &str) -> Option<(u32, u32)> {
    let bytes = raw.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' {
        return None;
    }
    if !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
    {
        return None;
    }
    let hour: u32 = raw[0..2].parse().ok()?;
    let minute: u32 = raw[3..5].parse().ok()?;
    if hour <= 23 && minute <= 59 {
        Some((hour, minute))
    } else {
        None
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(next_year, next_month, 1)
        .and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(28)
}

/// Computes the next scheduled RFC 3339 UTC timestamp strictly after `reference_date`.
pub fn compute_next_run(input: ScheduleTimeInput<'_>, reference_date: DateTime<Utc>) -> String {
    let (hour, minute) = parse_strict_hhmm(input.time_of_day).unwrap_or((3, 0));

    if input.cadence == ScheduleCadence::OnIdle {
        return (reference_date + Duration::minutes(15))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }

    let local_ref = reference_date.with_timezone(&Local);
    let target_time = NaiveTime::from_hms_opt(hour, minute, 0).unwrap_or(NaiveTime::MIN);

    let resolve_local = |date: NaiveDate| -> DateTime<Utc> {
        let naive = date.and_time(target_time);
        match Local.from_local_datetime(&naive) {
            chrono::LocalResult::Single(dt) => dt.with_timezone(&Utc),
            chrono::LocalResult::Ambiguous(earliest, _) => earliest.with_timezone(&Utc),
            chrono::LocalResult::None => {
                // DST spring-forward gap: advance in local wall time rather than interpreting as UTC
                for hours in [1i64, 2i64] {
                    let shifted = naive + Duration::hours(hours);
                    match Local.from_local_datetime(&shifted) {
                        chrono::LocalResult::Single(dt) => return dt.with_timezone(&Utc),
                        chrono::LocalResult::Ambiguous(earliest, _) => {
                            return earliest.with_timezone(&Utc)
                        }
                        chrono::LocalResult::None => continue,
                    }
                }
                (naive + Duration::hours(1)).and_utc()
            }
        }
    };

    let next_utc = match input.cadence {
        ScheduleCadence::Daily => {
            let today = local_ref.date_naive();
            let candidate = resolve_local(today);
            if candidate <= reference_date {
                resolve_local(today + Duration::days(1))
            } else {
                candidate
            }
        }
        ScheduleCadence::Weekly => {
            let target_day = input.day_of_week.min(6) as i64;
            let current_day = local_ref.weekday().num_days_from_sunday() as i64;
            let mut delta = (target_day - current_day + 7) % 7;
            let today = local_ref.date_naive();
            let mut candidate = resolve_local(today + Duration::days(delta));
            if candidate <= reference_date {
                delta += 7;
                candidate = resolve_local(today + Duration::days(delta));
            }
            candidate
        }
        ScheduleCadence::Monthly => {
            let requested_dom = input.day_of_month.clamp(1, 31);
            let mut year = local_ref.year();
            let mut month = local_ref.month();
            let dom_this = requested_dom.min(days_in_month(year, month));
            let mut date = NaiveDate::from_ymd_opt(year, month, dom_this)
                .unwrap_or_else(|| local_ref.date_naive());
            let mut candidate = resolve_local(date);
            if candidate <= reference_date {
                if month == 12 {
                    year += 1;
                    month = 1;
                } else {
                    month += 1;
                }
                let dom_next = requested_dom.min(days_in_month(year, month));
                date = NaiveDate::from_ymd_opt(year, month, dom_next).unwrap_or(date);
                candidate = resolve_local(date);
            }
            candidate
        }
        ScheduleCadence::OnIdle => reference_date + Duration::minutes(15),
    };

    next_utc.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn clamp_u32(value: Option<f64>, min: u32, max: u32, fallback: u32) -> u32 {
    match value {
        Some(v) if v.is_finite() => (v.floor() as i64).clamp(min as i64, max as i64) as u32,
        _ => fallback,
    }
}

/// Resolves the active UI language (`en` or `tr`) from user preference and OS locales.
pub fn resolve_locale(preference: LanguagePreference, system_locales: &[&str]) -> ResolvedLanguage {
    match preference {
        LanguagePreference::En => return ResolvedLanguage::En,
        LanguagePreference::Tr => return ResolvedLanguage::Tr,
        LanguagePreference::Auto => {}
    }

    for raw in system_locales {
        let norm = raw.trim().to_lowercase();
        if norm == "tr" || norm.starts_with("tr-") || norm.starts_with("tr_") {
            return ResolvedLanguage::Tr;
        }
        if norm == "en" || norm.starts_with("en-") || norm.starts_with("en_") {
            return ResolvedLanguage::En;
        }
    }

    ResolvedLanguage::En
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_strict_hhmm_validates_exact_format() {
        assert_eq!(parse_strict_hhmm("00:00"), Some((0, 0)));
        assert_eq!(parse_strict_hhmm("03:45"), Some((3, 45)));
        assert_eq!(parse_strict_hhmm("23:59"), Some((23, 59)));

        for invalid in [
            "", "9:00", "24:00", "03:60", "14:30:00", "03:45 ", " 03:45", "bad:45", "+3:00",
            "03:-1",
        ] {
            assert_eq!(
                parse_strict_hhmm(invalid),
                None,
                "expected None for {invalid:?}"
            );
        }
    }

    #[test]
    fn monthly_schedule_clamps_31_to_month_length() {
        // Non-leap Feb 2026 -> 28
        let jan_ref = Local
            .with_ymd_and_hms(2026, 1, 31, 23, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc);
        let feb_next = compute_next_run(
            ScheduleTimeInput {
                cadence: ScheduleCadence::Monthly,
                time_of_day: "04:00",
                day_of_week: 0,
                day_of_month: 31,
            },
            jan_ref,
        );
        let feb_local = DateTime::parse_from_rfc3339(&feb_next)
            .unwrap()
            .with_timezone(&Local);
        assert_eq!(
            (feb_local.year(), feb_local.month(), feb_local.day()),
            (2026, 2, 28)
        );

        // Leap Feb 2024 -> 29
        let leap_ref = Local
            .with_ymd_and_hms(2024, 2, 1, 0, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc);
        let leap_next = compute_next_run(
            ScheduleTimeInput {
                cadence: ScheduleCadence::Monthly,
                time_of_day: "04:00",
                day_of_week: 0,
                day_of_month: 31,
            },
            leap_ref,
        );
        let leap_local = DateTime::parse_from_rfc3339(&leap_next)
            .unwrap()
            .with_timezone(&Local);
        assert_eq!(
            (leap_local.year(), leap_local.month(), leap_local.day()),
            (2024, 2, 29)
        );

        // April 2026 -> 30
        let apr_ref = Local
            .with_ymd_and_hms(2026, 4, 1, 0, 0, 0)
            .single()
            .unwrap()
            .with_timezone(&Utc);
        let apr_next = compute_next_run(
            ScheduleTimeInput {
                cadence: ScheduleCadence::Monthly,
                time_of_day: "04:00",
                day_of_week: 0,
                day_of_month: 31,
            },
            apr_ref,
        );
        let apr_local = DateTime::parse_from_rfc3339(&apr_next)
            .unwrap()
            .with_timezone(&Local);
        assert_eq!(
            (apr_local.year(), apr_local.month(), apr_local.day()),
            (2026, 4, 30)
        );
    }
}
