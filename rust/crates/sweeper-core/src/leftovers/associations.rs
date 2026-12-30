//! Moderate-level file/URL association discovery via Windows `RegisteredApplications` ->
//! `Capabilities` -> `FileAssociations` / `URLAssociations` -> `Software\Classes\<ProgID>\shell\open\command`.
//!
//! All discovered association chains are strictly report-only (`Action::ReportOnly`).

use std::collections::HashSet;

use super::jobs::Job;
use super::providers::ProviderRead;
use super::{
    random_id, Coverage, Hive, Issue, LeftoverCategory, LeftoverConfidence, LeftoverItem,
    LeftoverScanRequest, Provider, ProviderResult, RegKeyId, View,
};

#[cfg(windows)]
use super::policy;

/// Scans `RegisteredApplications` chains matching verified full executable paths.
pub(super) fn scan_associations(
    _req: &LeftoverScanRequest,
    executables: &[String],
    job: &Job,
) -> ProviderRead<Vec<LeftoverItem>> {
    #[cfg(not(windows))]
    {
        let _ = (executables, job);
        ProviderRead::unavailable(Provider::Associations, Vec::new(), Issue::Unsupported)
    }

    #[cfg(windows)]
    {
        use winreg::enums::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        };
        use winreg::RegKey;

        let exe_set: HashSet<String> = executables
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
            return ProviderRead::complete(Provider::Associations, Vec::new(), 0);
        }

        let mut items = Vec::new();
        let mut seen_keys = HashSet::new();
        let mut visited_prog_ids = HashSet::new();
        let mut visited = 0u64;
        let mut issues = Vec::new();
        let mut coverage = Coverage::Complete;

        let specs: &[(winreg::HKEY, Hive, View, u32, &str)] = &[
            (
                HKEY_CURRENT_USER,
                Hive::Hkcu,
                View::Shared,
                KEY_READ,
                r"SOFTWARE\RegisteredApplications",
            ),
            (
                HKEY_LOCAL_MACHINE,
                Hive::Hklm,
                View::X64,
                KEY_READ | KEY_WOW64_64KEY,
                r"SOFTWARE\RegisteredApplications",
            ),
            (
                HKEY_LOCAL_MACHINE,
                Hive::Hklm,
                View::X86,
                KEY_READ | KEY_WOW64_32KEY,
                r"SOFTWARE\RegisteredApplications",
            ),
        ];

        for &(hive_handle, hive, view, flags, reg_apps_sub) in specs {
            if !job.step_for(Provider::Associations) {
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
            let root = RegKey::predef(hive_handle);
            let reg_apps = match root.open_subkey_with_flags(reg_apps_sub, flags) {
                Ok(k) => k,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    coverage = Coverage::Partial;
                    issues.push(if e.kind() == std::io::ErrorKind::PermissionDenied {
                        Issue::Denied
                    } else {
                        Issue::Io
                    });
                    continue;
                }
            };

            for (app_name, _) in reg_apps.enum_values().flatten() {
                visited = visited.saturating_add(1);
                if !job.step_for(Provider::Associations) {
                    coverage = if job.cancelled() {
                        Coverage::Cancelled
                    } else {
                        Coverage::Partial
                    };
                    break;
                }
                let Ok(cap_path) = reg_apps.get_value::<String, _>(&app_name) else {
                    continue;
                };
                let cap_norm = cap_path.trim().trim_matches('\\').replace('/', "\\");
                if cap_norm.is_empty() || cap_norm.contains("..") {
                    continue;
                }
                let Ok(cap_key) = root.open_subkey_with_flags(&cap_norm, flags) else {
                    continue;
                };

                for assoc_branch in ["FileAssociations", "URLAssociations"] {
                    let Ok(assoc_key) = cap_key.open_subkey_with_flags(assoc_branch, flags) else {
                        continue;
                    };
                    for (ext_or_proto, _) in assoc_key.enum_values().flatten() {
                        visited = visited.saturating_add(1);
                        if !job.step_for(Provider::Associations) {
                            coverage = if job.cancelled() {
                                Coverage::Cancelled
                            } else {
                                Coverage::Partial
                            };
                            break;
                        }
                        let Ok(prog_id) = assoc_key.get_value::<String, _>(&ext_or_proto) else {
                            continue;
                        };
                        let prog_id_clean = prog_id.trim();
                        if prog_id_clean.is_empty()
                            || prog_id_clean.contains(['\\', '/', '\0'])
                            || prog_id_clean.contains("..")
                        {
                            continue;
                        }
                        let cycle_key =
                            format!("{hive:?}|{view:?}|{}", prog_id_clean.to_ascii_lowercase());
                        if !visited_prog_ids.insert(cycle_key) {
                            continue;
                        }

                        // Resolve Software\Classes\<ProgID>\shell\open\command (check matching view, then HKCU fallback)
                        let cmd_sub =
                            format!(r"Software\Classes\{prog_id_clean}\shell\open\command");
                        let cmd_opt = root
                            .open_subkey_with_flags(&cmd_sub, flags)
                            .ok()
                            .and_then(|k| k.get_value::<String, _>("").ok())
                            .or_else(|| {
                                if hive == Hive::Hklm {
                                    RegKey::predef(HKEY_CURRENT_USER)
                                        .open_subkey_with_flags(&cmd_sub, KEY_READ)
                                        .ok()
                                        .and_then(|k| k.get_value::<String, _>("").ok())
                                } else {
                                    None
                                }
                            });
                        let Some(raw_cmd) = cmd_opt else {
                            continue;
                        };
                        let Some((exe, _)) = crate::security::parse_direct_exe_command(&raw_cmd)
                        else {
                            continue;
                        };
                        if crate::programs::is_shared_launcher_or_host(&exe) {
                            continue;
                        }
                        let exe_norm = exe.replace('/', "\\").to_ascii_lowercase();
                        if !exe_set.contains(&exe_norm) {
                            continue;
                        }

                        let key_id = RegKeyId::new_simple(
                            hive,
                            view,
                            format!(r"Software\Classes\{prog_id_clean}"),
                        );
                        let display = key_id.display_path();
                        if !seen_keys.insert(display.to_ascii_lowercase()) {
                            continue;
                        }
                        items.push(LeftoverItem {
                            decision: policy::Decision::from_source(policy::Source::Hint),
                            id: random_id("lo_assoc"),
                            category: LeftoverCategory::Registry,
                            kind: "registry_key".into(),
                            path: display,
                            size_bytes: 0,
                            confidence: LeftoverConfidence::Probable,
                            score: 65,
                            selected_by_default: false,
                            reason: format!("Dosya/URL ilişkilendirmesi ({ext_or_proto})"),
                            match_detail: format!(
                                "Doğrulanmış ilişkilendirme zinciri ({prog_id_clean})"
                            ),
                            risk_flags: vec!["Yalnızca rapor • kayıt ağacı silinmez".into()],
                            registry: None,
                        });
                    }
                }
            }
        }

        ProviderRead {
            items,
            result: ProviderResult {
                provider: Provider::Associations,
                coverage,
                visited,
                issues,
            },
        }
    }
}

/// Pure resolver helper for deterministic unit tests (fake registry map).
/// Resolves `RegisteredApplications` -> `Capabilities` -> `FileAssociations`/`URLAssociations` -> `ProgID` command.
/// Guards against cycles, missing ProgIDs, and shared handlers.
#[cfg(test)]
pub(crate) fn resolve_chain_from_map(
    reg_apps: &[(String, String)],
    capabilities: &std::collections::HashMap<String, Vec<(String, String)>>,
    prog_id_commands: &std::collections::HashMap<String, String>,
    owned_exes: &[String],
) -> Vec<(String, String, String)> {
    let exe_set: HashSet<String> = owned_exes
        .iter()
        .map(|e| e.trim().replace('/', "\\").to_ascii_lowercase())
        .collect();
    let mut visited = HashSet::new();
    let mut out = Vec::new();
    for (app, cap_path) in reg_apps {
        let Some(entries) = capabilities.get(cap_path) else {
            continue;
        };
        for (ext, prog_id) in entries {
            if !visited.insert((cap_path.to_ascii_lowercase(), prog_id.to_ascii_lowercase())) {
                continue;
            }
            let Some(cmd) = prog_id_commands.get(prog_id) else {
                continue;
            };
            let Some((exe, _)) = crate::security::parse_direct_exe_command(cmd) else {
                continue;
            };
            if crate::programs::is_shared_launcher_or_host(&exe) {
                continue;
            }
            if exe_set.contains(&exe.replace('/', "\\").to_ascii_lowercase()) {
                out.push((app.clone(), ext.clone(), prog_id.clone()));
            }
        }
    }
    out
}
