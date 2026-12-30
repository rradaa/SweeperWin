//! Advanced-level Windows Firewall rule discovery matching exact full product executable paths.
//!
//! Reads local firewall rule definitions directly from registry without spawning PowerShell
//! or blocking COM. Ambiguous or duplicate rule IDs are skipped. All firewall items are
//! strictly report-only (`Action::ReportOnly`).

use std::collections::{HashMap, HashSet};

use super::jobs::Job;
use super::providers::ProviderRead;
use super::{
    random_id, Coverage, Issue, LeftoverCategory, LeftoverConfidence, LeftoverItem, Provider,
    ProviderResult,
};

#[cfg(windows)]
use super::policy;

/// Parses the `App=` field from a Windows Firewall rule registry string (e.g. `v2.31|Action=Allow|...|App=C:\App\foo.exe|`).
pub(crate) fn extract_firewall_rule_app(rule_data: &str) -> Option<String> {
    for part in rule_data.split('|') {
        if let Some(val) = part
            .strip_prefix("App=")
            .or_else(|| part.strip_prefix("app="))
        {
            let expanded = crate::programs::expand_windows_env_vars(val.trim());
            if expanded.is_empty() {
                return None;
            }
            return Some(expanded);
        }
    }
    None
}

/// Pure matcher used by both Windows provider and deterministic tests.
/// Skips duplicate/ambiguous `(policy_store, rule_id)` entries and matches strictly against
/// full verified executable paths.
pub(crate) fn match_firewall_rules(
    policy_store: &str,
    rules: &[(String, String)],
    owned_exes: &[String],
) -> Vec<(String, String, String)> {
    let exe_set: HashSet<String> = owned_exes
        .iter()
        .map(|e| {
            e.trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase()
        })
        .filter(|e| !e.is_empty())
        .collect();
    if exe_set.is_empty() {
        return Vec::new();
    }

    // Detect duplicate rule IDs within the same policy store and skip ambiguous ones.
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for (rule_id, _) in rules {
        *id_counts.entry(rule_id.to_ascii_lowercase()).or_insert(0) += 1;
    }

    let mut out = Vec::new();
    for (rule_id, raw_data) in rules {
        let key = rule_id.to_ascii_lowercase();
        if rule_id.trim().is_empty() || id_counts.get(&key).copied().unwrap_or(0) != 1 {
            continue;
        }
        let Some(app_path) = extract_firewall_rule_app(raw_data) else {
            continue;
        };
        if crate::programs::is_shared_launcher_or_host(&app_path) {
            continue;
        }
        if crate::security::validate_safe_target_path(&app_path).is_err() {
            continue;
        }
        let norm = app_path.replace('/', "\\").to_ascii_lowercase();
        if exe_set.contains(&norm) {
            out.push((policy_store.to_string(), rule_id.clone(), app_path));
        }
    }
    out
}

/// Scans local Windows Firewall rule registry store for rules bound to exact product EXEs.
pub(super) fn scan_firewall_rules(
    executables: &[String],
    job: &Job,
) -> ProviderRead<Vec<LeftoverItem>> {
    #[cfg(not(windows))]
    {
        let _ = (executables, job);
        ProviderRead::unavailable(Provider::Firewall, Vec::new(), Issue::Unsupported)
    }

    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        if executables.is_empty() {
            return ProviderRead::complete(Provider::Firewall, Vec::new(), 0);
        }

        const STORE: &str = "PersistentStore";
        const RULES_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let key = match hklm.open_subkey_with_flags(RULES_SUBKEY, KEY_READ) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return ProviderRead::complete(Provider::Firewall, Vec::new(), 0);
            }
            Err(e) => {
                let issue = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    Issue::Denied
                } else {
                    Issue::Io
                };
                return ProviderRead::unavailable(Provider::Firewall, Vec::new(), issue);
            }
        };

        let mut rules = Vec::new();
        let mut visited = 0u64;
        let mut coverage = Coverage::Complete;
        let mut issues = Vec::new();

        for (rule_id, raw_val) in key.enum_values().flatten() {
            visited = visited.saturating_add(1);
            if !job.step_for(Provider::Firewall) {
                coverage = if job.cancelled() {
                    Coverage::Cancelled
                } else {
                    Coverage::Partial
                };
                issues.push(if job.cancelled() {
                    Issue::Cancelled
                } else if job.timed_out() {
                    Issue::Timeout
                } else {
                    Issue::Limit
                });
                break;
            }
            let text = String::from_utf8_lossy(&raw_val.bytes);
            let value_str: String = key
                .get_value(&rule_id)
                .unwrap_or_else(|_| text.trim_end_matches('\0').to_string());
            rules.push((rule_id, value_str));
        }

        let matched = match_firewall_rules(STORE, &rules, executables);
        let items = matched
            .into_iter()
            .map(|(store, rule_id, app_path)| LeftoverItem {
                decision: policy::Decision::from_source(policy::Source::Hint),
                id: random_id("lo_fw"),
                category: LeftoverCategory::Firewall,
                kind: "firewall_rule".into(),
                path: format!("{store}::{rule_id}"),
                size_bytes: 0,
                confidence: LeftoverConfidence::Probable,
                score: 65,
                selected_by_default: false,
                reason: "Güvenlik duvarı kuralı".into(),
                match_detail: format!("Uygulama yolu: {app_path}"),
                risk_flags: vec!["Yalnızca rapor • güvenlik duvarı kuralı silinmez".into()],
                registry: None,
            })
            .collect();

        ProviderRead {
            items,
            result: ProviderResult {
                provider: Provider::Firewall,
                coverage,
                visited,
                issues,
            },
        }
    }
}
