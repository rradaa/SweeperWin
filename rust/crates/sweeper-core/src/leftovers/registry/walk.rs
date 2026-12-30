//! Deep iterative Registry walker (SPEC §2).
//!
//! - Priority seed pass followed by full name-unfiltered iterative DFS.
//! - Separate `KEY_WOW64_64KEY` and `KEY_WOW64_32KEY` passes on 64-bit Windows
//!   (single `Native` pass on 32-bit); never synthesizes `WOW6432Node`.
//! - No fixed depth, child-count, field-name, or 60s timeout cutoff.
//! - Respects symlinks (never follows), cycles (visited set), cancellation at every
//!   key/value step, and single retry on changing branches.
//! - Any skipped/denied/corrupt/changing branch marks coverage `Partial`.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest, Sha256};

use super::correlation::{
    decode_msi_packed_guid, decode_utf16_strings, find_guid_in_binary_chunked, make_evidence,
    matches_boundary_token, normalize_guid, parse_windows_command, path_matches_boundary,
    score_registry_evidence, CorrelationGraph, PTS_BOUNDARY_TOKEN, PTS_COMPONENT_CHAIN,
    PTS_DIRECT_VERIFIED, PTS_EXACT_PRODUCT_NAME, PTS_EXCLUSIVE_INSTALL_ROOT, PTS_PUBLISHER,
};
use super::plan::audit_tree_manifest;
use super::policy::{evaluate_registry_policy, is_shared_branch_segment, PolicyContext};
use super::{
    RawRegValue, RegistryBackend, RegistryCoverage, RegistryCoverageState, RegistryError,
    RegistryEvidence, RegistryEvidenceField, RegistryFinding, RegistryOperation,
    RegistryProgressStage, RegistryProgressState, RegistryProgressTracker, TreeManifest,
    TreeNodeManifest,
};
use crate::leftovers::{AccessView, Hive, LeftoverConfidence, RegKeyId, Target, View};

const SEED_SUBKEYS_HKLM_SOFTWARE: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\RegisteredApplications",
    r"SOFTWARE\Classes\Applications",
    r"SOFTWARE\Classes\AppID",
    r"SOFTWARE\Classes\CLSID",
    r"SOFTWARE\Classes\Interface",
    r"SOFTWARE\Classes\TypeLib",
    r"SOFTWARE\Classes\Installer\Products",
    r"SOFTWARE\Classes\Installer\Features",
    r"SOFTWARE\Classes\Installer\Components",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags",
];

const SEED_SUBKEYS_USER: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"Software\Microsoft\Windows\CurrentVersion\App Paths",
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\RegisteredApplications",
    r"Software\Classes\Applications",
    r"Software\Classes\AppID",
    r"Software\Classes\CLSID",
    r"Software\Classes\Interface",
    r"Software\Classes\TypeLib",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts",
    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags",
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
];

#[derive(Debug, Clone)]
pub struct WalkConfig {
    pub program_name: String,
    pub program_id: String,
    pub publisher: String,
    pub install_location: String,
    pub executables: Vec<String>,
    pub msi_product_code: Option<String>,
    pub pre_uninstall_verified: bool,
    pub uninstall_succeeded: bool,
    pub uninstall_absence_proven: bool,
    pub pre_uninstall_registration: Option<RegKeyId>,
    /// Independent pre-uninstall known relative child key paths keyed by lowercase root subkey.
    pub pre_uninstall_known_tree_keys: std::collections::HashMap<String, HashSet<String>>,
    /// Independent pre-uninstall known value names keyed by lowercase root subkey.
    pub pre_uninstall_known_values: std::collections::HashMap<String, HashSet<String>>,
    pub inventory_complete: bool,
    pub is_msi_product: bool,
    pub is_system_component: bool,
    pub is_protected_launcher: bool,
    pub has_active_conflict: bool,
    pub tokens: Vec<String>,
    /// Memory budget for in-memory candidate map before spilling index hints.
    pub spill_threshold_entries: usize,
}

/// Trusted standard schema value names permitted strictly under `Uninstall\<id>`.
fn trusted_uninstall_schema_values() -> HashSet<String> {
    [
        "displayname",
        "displayversion",
        "displayicon",
        "publisher",
        "installlocation",
        "installsource",
        "installdate",
        "uninstallstring",
        "quietuninstallstring",
        "modifypath",
        "repairpath",
        "estimatedsize",
        "nomodify",
        "norepair",
        "noremove",
        "systemcomponent",
        "versionmajor",
        "versionminor",
        "urlinfoabout",
        "urlupdateinfo",
        "helplink",
        "helptelephone",
        "comments",
        "contact",
        "readme",
        "windowsinstaller",
        "language",
        "bundleupgradeCode",
        "bundlecachepath",
        "bundleproviderkey",
    ]
    .into_iter()
    .map(|s| s.to_ascii_lowercase())
    .collect()
}

#[derive(Debug)]
pub struct WalkOutput {
    pub findings: Vec<RegistryFinding>,
    pub coverage: Vec<RegistryCoverage>,
    pub keys_visited: u64,
    pub values_visited: u64,
    pub cancelled: bool,
}

/// Computes canonical SHA-256 digest binding value type ID and raw bytes (length-prefixed).
pub fn value_digest(reg_type: u32, bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SW_REG_VAL_V1");
    h.update(reg_type.to_le_bytes());
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
    h.finalize().into()
}

/// Computes canonical length-prefixed SHA-256 digest for a full key tree manifest.
pub fn tree_digest(nodes: &[TreeNodeManifest]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SW_REG_TREE_V1");
    h.update((nodes.len() as u64).to_le_bytes());
    for node in nodes {
        h.update((node.rel_path_utf16.len() as u64).to_le_bytes());
        for u in &node.rel_path_utf16 {
            h.update(u.to_le_bytes());
        }
        h.update([if node.is_symlink { 1u8 } else { 0u8 }]);
        if let Some(cls) = &node.class_name {
            let b = cls.as_bytes();
            h.update([1u8]);
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
        } else {
            h.update([0u8]);
        }
        if let Some(sd) = &node.security_descriptor {
            h.update([1u8]);
            h.update((sd.len() as u64).to_le_bytes());
            h.update(sd);
        } else {
            h.update([0u8]);
        }
        h.update((node.values.len() as u64).to_le_bytes());
        for v in &node.values {
            h.update((v.name_utf16.len() as u64).to_le_bytes());
            for u in &v.name_utf16 {
                h.update(u.to_le_bytes());
            }
            h.update(value_digest(v.reg_type, &v.bytes));
        }
    }
    h.finalize().into()
}

/// Reads a full recursive tree manifest for `root` using `backend`, without following symlinks.
/// Marks `complete = false` on any access error, symlink, unknown type, or cancellation.
pub fn capture_tree_manifest(
    backend: &dyn RegistryBackend,
    root: &RegKeyId,
    cancel: &AtomicBool,
) -> Result<TreeManifest, RegistryError> {
    let mut nodes: Vec<TreeNodeManifest> = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut stack: Vec<(RegKeyId, String)> = vec![(root.clone(), String::new())];
    let mut complete = true;
    let mut has_symlink = false;
    let mut has_unknown_type = false;
    let mut total_values = 0u64;

    while let Some((cur_key, rel_path)) = stack.pop() {
        if cancel.load(Ordering::Acquire) {
            return Err(RegistryError::Cancelled);
        }
        let visit_id = rel_path.to_ascii_lowercase();
        if !visited.insert(visit_id) {
            continue;
        }
        let is_sym = match backend.is_symlink(&cur_key) {
            Ok(s) => s,
            Err(RegistryError::NotFound) if rel_path.is_empty() => {
                return Err(RegistryError::NotFound);
            }
            Err(e) => {
                if rel_path.is_empty() {
                    return Err(e);
                }
                complete = false;
                continue;
            }
        };
        if is_sym {
            has_symlink = true;
            complete = false;
            nodes.push(TreeNodeManifest {
                rel_path_utf16: rel_path.encode_utf16().collect(),
                rel_path,
                class_name: None,
                security_descriptor: None,
                values: Vec::new(),
                value_digests: Vec::new(),
                is_symlink: true,
            });
            continue;
        }
        let mut values = match backend.enum_values(&cur_key, cancel) {
            Ok(v) => v,
            Err(RegistryError::Cancelled) => return Err(RegistryError::Cancelled),
            Err(_) => {
                complete = false;
                Vec::new()
            }
        };
        values.sort_by(|a, b| a.name_utf16.cmp(&b.name_utf16));
        for v in &values {
            if v.reg_type > 11 {
                has_unknown_type = true;
            }
        }
        total_values = total_values.saturating_add(values.len() as u64);

        let security_descriptor = match backend.read_security_descriptor(&cur_key) {
            Ok(sd) => sd,
            Err(_) => {
                complete = false;
                None
            }
        };
        let class_name = match backend.read_key_class(&cur_key) {
            Ok(c) => c,
            Err(_) => {
                complete = false;
                None
            }
        };

        nodes.push(TreeNodeManifest {
            rel_path_utf16: rel_path.encode_utf16().collect(),
            rel_path: rel_path.clone(),
            class_name,
            security_descriptor,
            values,
            value_digests: Vec::new(),
            is_symlink: false,
        });

        let subkeys = match backend.enum_subkeys(&cur_key, cancel) {
            Ok(s) => s,
            Err(RegistryError::Cancelled) => return Err(RegistryError::Cancelled),
            Err(_) => {
                complete = false;
                Vec::new()
            }
        };
        for child in subkeys {
            let child_rel = if rel_path.is_empty() {
                child.name.clone()
            } else {
                format!(r"{rel_path}\{}", child.name)
            };
            let child_subkey = if cur_key.subkey.is_empty() {
                child.name.clone()
            } else {
                format!(r"{}\{}", cur_key.subkey, child.name)
            };
            let mut child_utf16 = cur_key.subkey_utf16.clone();
            child_utf16.push(child.name_utf16);
            let child_key = RegKeyId {
                hive: cur_key.hive,
                sid: cur_key.sid.clone(),
                view: cur_key.view,
                access_view: cur_key.access_view,
                subkey: child_subkey,
                subkey_utf16: child_utf16,
            };
            stack.push((child_key, child_rel));
        }
    }

    nodes.sort_by(|a, b| a.rel_path_utf16.cmp(&b.rel_path_utf16));
    let digest = tree_digest(&nodes);
    let key_count = nodes.len() as u64;
    Ok(TreeManifest {
        nodes,
        digest,
        key_count,
        value_count: total_values,
        complete,
        has_symlink,
        has_unknown_type,
    })
}

/// Runs the complete deep Registry scan across HKLM\SOFTWARE (x64 & x86 on 64-bit OS),
/// loaded HKU\<SID> & <SID>_Classes, and restricted HKLM\SYSTEM\CurrentControlSet\Services.
pub fn run_deep_walk(
    backend: &dyn RegistryBackend,
    cfg: &WalkConfig,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) -> WalkOutput {
    let mut coverage: Vec<RegistryCoverage> = Vec::new();
    let mut store = SpillableCandidateStore::new(cfg.spill_threshold_entries.max(1));
    let mut graph = CorrelationGraph::default();
    let mut total_keys = 0u64;
    let mut total_values = 0u64;
    let mut found_keys: HashSet<String> = HashSet::new();

    let current_sid = backend.current_user_sid();
    let target_exes: HashSet<String> = cfg
        .executables
        .iter()
        .map(|e| {
            e.trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase()
        })
        .filter(|e| !e.is_empty())
        .collect();
    let mut target_guids: HashSet<String> = HashSet::new();
    if let Some(msi) = cfg.msi_product_code.as_deref() {
        if let Some(g) = normalize_guid(msi) {
            target_guids.insert(g.clone());
            graph.mark_direct_owner(&g);
        }
    }
    if let Some(g) = normalize_guid(&cfg.program_id) {
        target_guids.insert(g);
    }

    let seed_nodes: Vec<String> = target_guids.iter().cloned().collect();

    let views: Vec<(View, AccessView)> = if backend.is_64bit_os() {
        vec![(View::X64, AccessView::X64), (View::X86, AccessView::X86)]
    } else {
        vec![(View::Shared, AccessView::Native)]
    };

    // 1. Seed + full iterative DFS of HKLM\SOFTWARE per view
    tracker.set_state_stage(
        RegistryProgressState::Running,
        RegistryProgressStage::Seed,
        Some(r"HKLM\SOFTWARE".to_string()),
        views.first().map(|v| v.1),
    );
    for &(view, access_view) in &views {
        if cancel.load(Ordering::Acquire) {
            coverage.push(RegistryCoverage {
                root: r"HKLM\SOFTWARE".to_string(),
                sid_label: None,
                view: access_view,
                state: RegistryCoverageState::Cancelled,
                keys_visited: 0,
                values_visited: 0,
                skipped: 0,
                issues: Vec::new(),
            });
            break;
        }
        let mut cov = RegistryCoverage {
            root: r"HKLM\SOFTWARE".to_string(),
            sid_label: None,
            view: access_view,
            state: RegistryCoverageState::Complete,
            keys_visited: 0,
            values_visited: 0,
            skipped: 0,
            issues: Vec::new(),
        };
        let mut visited: HashSet<String> = HashSet::new();
        // Priority seed pass
        for seed in SEED_SUBKEYS_HKLM_SOFTWARE {
            if cancel.load(Ordering::Acquire) {
                cov.state = RegistryCoverageState::Cancelled;
                break;
            }
            let root = RegKeyId {
                hive: Hive::Hklm,
                sid: None,
                view,
                access_view,
                subkey: (*seed).to_string(),
                subkey_utf16: seed
                    .split('\\')
                    .map(|s| s.encode_utf16().collect())
                    .collect(),
            };
            walk_subtree(
                backend,
                &root,
                None,
                cfg,
                &target_exes,
                &target_guids,
                &mut visited,
                &mut cov,
                &mut store,
                &mut graph,
                &mut found_keys,
                tracker,
                cancel,
            );
        }
        // Full unfiltered DFS pass over remaining HKLM\SOFTWARE
        tracker.set_state_stage(
            RegistryProgressState::Running,
            RegistryProgressStage::Walk,
            Some(r"HKLM\SOFTWARE".to_string()),
            Some(access_view),
        );
        if !cancel.load(Ordering::Acquire) {
            let sw_root = RegKeyId {
                hive: Hive::Hklm,
                sid: None,
                view,
                access_view,
                subkey: "SOFTWARE".to_string(),
                subkey_utf16: vec!["SOFTWARE".encode_utf16().collect()],
            };
            walk_subtree(
                backend,
                &sw_root,
                None,
                cfg,
                &target_exes,
                &target_guids,
                &mut visited,
                &mut cov,
                &mut store,
                &mut graph,
                &mut found_keys,
                tracker,
                cancel,
            );
        }
        total_keys = total_keys.saturating_add(cov.keys_visited);
        total_values = total_values.saturating_add(cov.values_visited);
        coverage.push(cov);
    }

    // 2. Loaded HKU\<SID> and <SID>_Classes (deduplicating current user HKCU alias)
    if !cancel.load(Ordering::Acquire) {
        match backend.list_loaded_user_sids() {
            Ok((sids, excluded_count)) => {
                if excluded_count > 0 {
                    coverage.push(RegistryCoverage {
                        root: r"HKU\SYSTEM_AND_DEFAULT".to_string(),
                        sid_label: None,
                        view: AccessView::Native,
                        state: RegistryCoverageState::Excluded,
                        keys_visited: 0,
                        values_visited: 0,
                        skipped: excluded_count,
                        issues: Vec::new(),
                    });
                }
                for sid in sids {
                    if cancel.load(Ordering::Acquire) {
                        break;
                    }
                    let is_current = current_sid
                        .as_deref()
                        .is_some_and(|cs| cs.eq_ignore_ascii_case(&sid));
                    let sid_label =
                        super::format_sid_label(Hive::Hku, Some(&sid), current_sid.as_deref());
                    let hive = if is_current { Hive::Hkcu } else { Hive::Hku };
                    let root_sid = if is_current { None } else { Some(sid.clone()) };
                    let mut cov = RegistryCoverage {
                        root: format!(r"HKU\{sid}"),
                        sid_label,
                        view: AccessView::Native,
                        state: RegistryCoverageState::Complete,
                        keys_visited: 0,
                        values_visited: 0,
                        skipped: 0,
                        issues: Vec::new(),
                    };
                    let mut visited: HashSet<String> = HashSet::new();
                    for seed in SEED_SUBKEYS_USER {
                        if cancel.load(Ordering::Acquire) {
                            cov.state = RegistryCoverageState::Cancelled;
                            break;
                        }
                        let root = RegKeyId {
                            hive,
                            sid: root_sid.clone(),
                            view: View::Shared,
                            access_view: AccessView::Native,
                            subkey: (*seed).to_string(),
                            subkey_utf16: seed
                                .split('\\')
                                .map(|s| s.encode_utf16().collect())
                                .collect(),
                        };
                        walk_subtree(
                            backend,
                            &root,
                            Some(&sid),
                            cfg,
                            &target_exes,
                            &target_guids,
                            &mut visited,
                            &mut cov,
                            &mut store,
                            &mut graph,
                            &mut found_keys,
                            tracker,
                            cancel,
                        );
                    }
                    if !cancel.load(Ordering::Acquire) {
                        let user_root = RegKeyId {
                            hive,
                            sid: root_sid.clone(),
                            view: View::Shared,
                            access_view: AccessView::Native,
                            subkey: String::new(),
                            subkey_utf16: Vec::new(),
                        };
                        walk_subtree(
                            backend,
                            &user_root,
                            Some(&sid),
                            cfg,
                            &target_exes,
                            &target_guids,
                            &mut visited,
                            &mut cov,
                            &mut store,
                            &mut graph,
                            &mut found_keys,
                            tracker,
                            cancel,
                        );
                    }
                    // On 64-bit Windows, walk redirected user Classes roots in BOTH X64 and X86 views.
                    if backend.is_64bit_os() && !cancel.load(Ordering::Acquire) {
                        for &(cls_view, cls_access) in
                            &[(View::X64, AccessView::X64), (View::X86, AccessView::X86)]
                        {
                            if cancel.load(Ordering::Acquire) {
                                cov.state = RegistryCoverageState::Cancelled;
                                break;
                            }
                            let cls_key = RegKeyId {
                                hive,
                                sid: root_sid.clone(),
                                view: cls_view,
                                access_view: cls_access,
                                subkey: r"Software\Classes".to_string(),
                                subkey_utf16: vec![
                                    "Software".encode_utf16().collect(),
                                    "Classes".encode_utf16().collect(),
                                ],
                            };
                            walk_subtree(
                                backend,
                                &cls_key,
                                Some(&sid),
                                cfg,
                                &target_exes,
                                &target_guids,
                                &mut visited,
                                &mut cov,
                                &mut store,
                                &mut graph,
                                &mut found_keys,
                                tracker,
                                cancel,
                            );
                        }
                    }
                    total_keys = total_keys.saturating_add(cov.keys_visited);
                    total_values = total_values.saturating_add(cov.values_visited);
                    coverage.push(cov);
                }
            }
            Err(e) => {
                let mut cov = RegistryCoverage {
                    root: "HKU".to_string(),
                    sid_label: None,
                    view: AccessView::Native,
                    state: RegistryCoverageState::Unavailable,
                    keys_visited: 0,
                    values_visited: 0,
                    skipped: 0,
                    issues: Vec::new(),
                };
                cov.push_issue("HKU", "seed", e.code(), e.win32_code());
                coverage.push(cov);
            }
        }
    }

    // 3. Restricted HKLM\SYSTEM\CurrentControlSet\Services (service name, ImagePath, Parameters\ServiceDll ONLY)
    if !cancel.load(Ordering::Acquire) {
        let mut cov = RegistryCoverage {
            root: r"HKLM\SYSTEM\CurrentControlSet\Services".to_string(),
            sid_label: None,
            view: AccessView::Native,
            state: RegistryCoverageState::Complete,
            keys_visited: 0,
            values_visited: 0,
            skipped: 0,
            issues: Vec::new(),
        };
        scan_services_restricted(
            backend,
            cfg,
            &target_exes,
            &mut cov,
            &mut store,
            &mut found_keys,
            tracker,
            cancel,
        );
        total_keys = total_keys.saturating_add(cov.keys_visited);
        total_values = total_values.saturating_add(cov.values_visited);
        coverage.push(cov);
    }

    // Record excluded sensitive roots explicitly.
    coverage.push(RegistryCoverage {
        root: r"HKLM\{SAM,SECURITY,HARDWARE,BCD,SYSTEM\other}".to_string(),
        sid_label: None,
        view: AccessView::Native,
        state: RegistryCoverageState::Excluded,
        keys_visited: 0,
        values_visited: 0,
        skipped: 5,
        issues: Vec::new(),
    });

    if cancel.load(Ordering::Acquire) {
        tracker.set_state_stage(
            RegistryProgressState::Cancelled,
            RegistryProgressStage::Walk,
            None,
            None,
        );
        return WalkOutput {
            findings: Vec::new(),
            coverage,
            keys_visited: total_keys,
            values_visited: total_values,
            cancelled: true,
        };
    }

    // 4. Correlation fixed-point pass (cancellable at every node/edge step)
    tracker.set_state_stage(
        RegistryProgressState::Running,
        RegistryProgressStage::Correlate,
        None,
        None,
    );
    let resolved_chains = match graph.resolve(&seed_nodes, cancel) {
        Ok(c) => c,
        Err(RegistryError::Cancelled) => {
            tracker.set_state_stage(
                RegistryProgressState::Cancelled,
                RegistryProgressStage::Correlate,
                None,
                None,
            );
            return WalkOutput {
                findings: Vec::new(),
                coverage,
                keys_visited: total_keys,
                values_visited: total_values,
                cancelled: true,
            };
        }
        Err(_) => std::collections::HashMap::new(),
    };

    // 5. Classification & Policy Evaluation pass using bounded streaming chunk merge
    tracker.set_state_stage(
        RegistryProgressState::Running,
        RegistryProgressStage::Classify,
        None,
        None,
    );

    let mut spill_read_failed = false;
    let mut findings: Vec<RegistryFinding> = Vec::new();
    let chunk_size = cfg.spill_threshold_entries.clamp(64, 4096);
    let merge_cancelled = store.stream_chunks(
        chunk_size,
        cancel,
        |chunk| {
            for (target, mut acc) in chunk {
                if cancel.load(Ordering::Acquire) {
                    return false;
                }
                // Attach correlation chain evidence if reachable from verified seed GUIDs
                for (node, chain) in &resolved_chains {
                    if acc.related_guids.contains(node) && chain.len() > 1 {
                        acc.evidence.push(make_evidence(
                            "component_chain",
                            RegistryEvidenceField::Registration,
                            node,
                            "component_chain",
                            chain.clone(),
                            PTS_COMPONENT_CHAIN,
                            "verified_component_chain",
                            true,
                        ));
                    }
                }

                let (score, confidence, family_count, has_direct_65) =
                    score_registry_evidence(&acc.evidence);
                if score == 0 {
                    continue;
                }

                let (key, value_name) = match &target {
                    Target::Reg { key, value } => (key, value.as_deref()),
                    _ => continue,
                };
                let display_guard = match value_name {
                    Some("") => format!("{}::(Varsayılan)", key.display_path()),
                    Some(vn) => format!("{}::{vn}", key.display_path()),
                    None => key.display_path(),
                };
                if crate::programs::is_protected_launcher_registry_path(
                    &display_guard,
                    &cfg.program_name,
                    &cfg.program_id,
                ) {
                    continue;
                }

                let target_scope_complete =
                    is_target_scope_complete(&coverage, key, current_sid.as_deref());

                let is_tree_candidate = value_name.is_none();
                let tree_manifest = if is_tree_candidate && has_direct_65 && score >= 90 {
                    capture_tree_manifest(backend, key, cancel).ok()
                } else {
                    None
                };

                // Strict vendor + product root verification: reject ANY shared/generic segment
                // (blocks `Software\Sync\Profiles`) and foreign vendor with same product name.
                let norm_sub = key.subkey.trim_matches('\\').to_ascii_lowercase();
                let segs: Vec<&str> = norm_sub.split('\\').filter(|s| !s.is_empty()).collect();
                let any_shared_seg =
                    segs.len() >= 2 && segs[1..].iter().any(|s| is_shared_branch_segment(s));
                let matches_pre_reg = cfg.pre_uninstall_registration.as_ref().is_some_and(|reg| {
                    reg.view == key.view
                        && reg
                            .subkey
                            .trim_matches('\\')
                            .eq_ignore_ascii_case(key.subkey.trim_matches('\\'))
                });
                let norm_prog = cfg.program_name.trim().to_ascii_lowercase();
                let norm_pub = cfg.publisher.trim().to_ascii_lowercase();
                let matches_dedicated_root = !any_shared_seg
                    && segs.first() == Some(&"software")
                    && match segs.len() {
                        2 => {
                            !norm_prog.is_empty()
                                && segs[1] == norm_prog
                                && (norm_pub.is_empty() || segs[1] != norm_pub)
                        }
                        3.. => {
                            (!norm_pub.is_empty()
                                && segs[1] == norm_pub
                                && !norm_prog.is_empty()
                                && segs[2] == norm_prog)
                                || (norm_pub.is_empty()
                                    && !norm_prog.is_empty()
                                    && segs[1] == norm_prog)
                        }
                        _ => false,
                    };
                let product_root_verified = matches_pre_reg || matches_dedicated_root;

                // NEVER derive known_rel_paths from the live tree being audited!
                // Use ONLY independent pre-uninstall inventory (plus trusted Uninstall schema for exact Uninstall\<id>).
                let known_rel_paths: HashSet<String> = cfg
                    .pre_uninstall_known_tree_keys
                    .get(&norm_sub)
                    .cloned()
                    .unwrap_or_default();
                let mut known_value_names: HashSet<String> = cfg
                    .pre_uninstall_known_values
                    .get(&norm_sub)
                    .cloned()
                    .unwrap_or_default();
                if norm_sub.starts_with(r"software\microsoft\windows\currentversion\uninstall\") {
                    known_value_names.extend(trusted_uninstall_schema_values());
                }

                let (has_foreign_child, has_sensitive_data) = match &tree_manifest {
                    Some(m) => {
                        let audit = audit_tree_manifest(
                            m,
                            &cfg.install_location,
                            &cfg.executables,
                            &known_rel_paths,
                            &known_value_names,
                        );
                        (
                            acc.has_foreign_child || audit.has_foreign_or_unknown_child,
                            acc.has_sensitive_data || audit.has_sensitive_or_user_data,
                        )
                    }
                    None => (acc.has_foreign_child, acc.has_sensitive_data),
                };

                let requested_op = if is_tree_candidate {
                    RegistryOperation::DeleteTree
                } else {
                    RegistryOperation::DeleteValue
                };

                let ctx = PolicyContext {
                    current_user_sid: current_sid.as_deref(),
                    pre_uninstall_verified: cfg.pre_uninstall_verified,
                    pre_uninstall_registration: cfg.pre_uninstall_registration.as_ref(),
                    inventory_complete: cfg.inventory_complete,
                    has_active_conflict: cfg.has_active_conflict,
                    has_shared_client: acc.has_shared_client,
                    is_reinstalled: cfg.has_active_conflict,
                    is_msi_product: cfg.is_msi_product,
                    is_system_component: cfg.is_system_component,
                    is_protected_launcher: cfg.is_protected_launcher,
                    program_publisher: &cfg.publisher,
                    program_name: &cfg.program_name,
                    target_has_direct_65_evidence: has_direct_65,
                    independent_family_count: family_count,
                    score,
                    confidence,
                    ownership_scope_complete: target_scope_complete,
                    value_is_exclusive_single_owner: acc.exclusive_value,
                    is_direct_single_program_command: acc.is_direct_single_command,
                    product_root_verified,
                    tree_manifest: tree_manifest.as_ref(),
                    tree_has_foreign_or_unknown_child: has_foreign_child,
                    tree_has_sensitive_or_user_data: has_sensitive_data,
                    uninstall_absence_proven: cfg.uninstall_succeeded
                        && cfg.uninstall_absence_proven
                        && !cfg.has_active_conflict,
                };

                let decision = evaluate_registry_policy(key, value_name, requested_op, &ctx);
                let mut risks = acc.risks;
                if !decision.selectable {
                    risks.push(format!("Yalnızca rapor ({})", decision.reason_code));
                }

                let (child_key_count, value_count, final_digest) = match &tree_manifest {
                    Some(m) => (m.key_count.saturating_sub(1), m.value_count, m.digest),
                    None => (acc.child_key_count, acc.value_count, acc.digest),
                };

                findings.push(RegistryFinding {
                    target,
                    evidence: acc.evidence,
                    risks,
                    score,
                    confidence,
                    operation: decision.operation,
                    selectable: decision.selectable,
                    digest: final_digest,
                    owner_id: Some(cfg.program_id.clone()),
                    coverage_refs: acc.coverage_refs,
                    child_key_count,
                    value_count,
                    value_type: acc.value_type,
                    tree_manifest,
                    has_shared_client: acc.has_shared_client,
                    value_is_exclusive_single_owner: acc.exclusive_value,
                    is_direct_single_program_command: acc.is_direct_single_command,
                    ownership_scope_complete: target_scope_complete,
                    product_root_verified,
                    known_rel_paths,
                    known_value_names,
                });
            }
            true
        },
        &mut spill_read_failed,
    );

    if spill_read_failed {
        let mut cov = RegistryCoverage {
            root: "index::spill".to_string(),
            sid_label: None,
            view: AccessView::Native,
            state: RegistryCoverageState::Partial,
            keys_visited: 0,
            values_visited: 0,
            skipped: 0,
            issues: Vec::new(),
        };
        cov.push_issue("index", "merge", "spill_read_failed", None);
        coverage.push(cov);
        for f in &mut findings {
            f.ownership_scope_complete = false;
            f.selectable = false;
            f.operation = RegistryOperation::ReportOnly;
        }
    }

    if merge_cancelled || cancel.load(Ordering::Acquire) {
        tracker.set_state_stage(
            RegistryProgressState::Cancelled,
            RegistryProgressStage::Classify,
            None,
            None,
        );
        return WalkOutput {
            findings: Vec::new(),
            coverage,
            keys_visited: total_keys,
            values_visited: total_values,
            cancelled: true,
        };
    }

    // Deterministic stable order: selectable first, then highest score, then path.
    findings.sort_by(|a, b| {
        b.selectable
            .cmp(&a.selectable)
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.target.cmp(&b.target))
    });

    let worst = coverage
        .iter()
        .fold(RegistryCoverageState::Complete, |acc, c| {
            if c.state == RegistryCoverageState::Excluded {
                acc
            } else {
                acc.worst(c.state)
            }
        });
    let final_state = match worst {
        RegistryCoverageState::Complete => RegistryProgressState::Completed,
        RegistryCoverageState::Cancelled => RegistryProgressState::Cancelled,
        _ => RegistryProgressState::Partial,
    };
    tracker.set_state_stage(final_state, RegistryProgressStage::Classify, None, None);

    WalkOutput {
        findings,
        coverage,
        keys_visited: total_keys,
        values_visited: total_values,
        cancelled: false,
    }
}

fn is_target_scope_complete(
    coverage: &[RegistryCoverage],
    key: &RegKeyId,
    current_sid: Option<&str>,
) -> bool {
    let target_sid = match key.hive {
        Hive::Hklm => None,
        Hive::Hkcu => current_sid,
        Hive::Hku => key.sid.as_deref(),
    };
    for c in coverage {
        if c.state == RegistryCoverageState::Excluded {
            continue;
        }
        // Any non-complete HKLM\SOFTWARE scope impacts ownership verification globally.
        if c.root.eq_ignore_ascii_case(r"HKLM\SOFTWARE")
            && c.state != RegistryCoverageState::Complete
        {
            return false;
        }
        // For user roots, only the target's own SID scope impacts this target.
        if let Some(sid) = target_sid {
            let expected_root = format!(r"HKU\{sid}");
            if c.root.eq_ignore_ascii_case(&expected_root)
                && c.state != RegistryCoverageState::Complete
            {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct CandidateAccum {
    evidence: Vec<RegistryEvidence>,
    risks: Vec<String>,
    digest: [u8; 32],
    coverage_refs: Vec<String>,
    related_guids: HashSet<String>,
    has_shared_client: bool,
    exclusive_value: bool,
    is_direct_single_command: bool,
    has_foreign_child: bool,
    has_sensitive_data: bool,
    child_key_count: u64,
    value_count: u64,
    value_type: Option<String>,
}

/// Memory-bounded candidate store that spills overflow entries to a user-private
/// temporary JSONL file when `spill_threshold` is reached, streams chunks during merge,
/// checks cancellation on every record, reports read/parse errors, and deletes the file on `Drop`.
pub(super) struct SpillableCandidateStore {
    in_memory: BTreeMap<Target, CandidateAccum>,
    spill_threshold: usize,
    spill_path: Option<PathBuf>,
    spilled_count: usize,
    peak_in_memory: usize,
    spill_failed: bool,
}

impl SpillableCandidateStore {
    pub(super) fn new(spill_threshold: usize) -> Self {
        Self {
            in_memory: BTreeMap::new(),
            spill_threshold: spill_threshold.max(1),
            spill_path: None,
            spilled_count: 0,
            peak_in_memory: 0,
            spill_failed: false,
        }
    }

    fn merge_accum(dst: &mut CandidateAccum, src: CandidateAccum) {
        dst.evidence.extend(src.evidence);
        dst.risks.extend(src.risks);
        if src.digest != [0u8; 32] {
            dst.digest = src.digest;
        }
        dst.coverage_refs.extend(src.coverage_refs);
        dst.related_guids.extend(src.related_guids);
        dst.has_shared_client |= src.has_shared_client;
        dst.exclusive_value |= src.exclusive_value;
        dst.is_direct_single_command |= src.is_direct_single_command;
        dst.has_foreign_child |= src.has_foreign_child;
        dst.has_sensitive_data |= src.has_sensitive_data;
        dst.child_key_count = dst.child_key_count.max(src.child_key_count);
        dst.value_count = dst.value_count.max(src.value_count);
        if dst.value_type.is_none() {
            dst.value_type = src.value_type;
        }
    }

    fn record(
        &mut self,
        target: Target,
        mut update: impl FnMut(&mut CandidateAccum),
        cov: &mut RegistryCoverage,
    ) {
        if self.in_memory.contains_key(&target) || self.in_memory.len() < self.spill_threshold {
            let acc = self.in_memory.entry(target).or_default();
            update(acc);
            if self.in_memory.len() > self.peak_in_memory {
                self.peak_in_memory = self.in_memory.len();
            }
            return;
        }
        // Spill this overflow record to a protected temporary index file.
        let mut acc = CandidateAccum::default();
        update(&mut acc);
        if self.spill_entry(&target, &acc).is_ok() {
            self.spilled_count = self.spilled_count.saturating_add(1);
        } else {
            self.spill_failed = true;
            cov.push_issue("index", "spill", "spill_failed", None);
        }
    }

    fn spill_entry(&mut self, target: &Target, acc: &CandidateAccum) -> Result<(), ()> {
        let path = match &self.spill_path {
            Some(p) => p.clone(),
            None => {
                let tmp_dir = std::env::temp_dir();
                let anchor = tmp_dir.join("sweeper_reg_idx.jsonl");
                let (p, _f) = crate::windows_system::create_exclusive_temp_file(&anchor, "jsonl")
                    .map_err(|_| ())?;
                self.spill_path = Some(p.clone());
                p
            }
        };
        let line = serde_json::to_string(&(target, acc)).map_err(|_| ())?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|_| ())?;
        writeln!(f, "{line}").map_err(|_| ())?;
        Ok(())
    }

    /// Streams candidates in bounded chunks of at most `chunk_size` entries.
    /// Returns `true` if cancelled before finishing. Sets `had_error = true` on any I/O or JSON error.
    fn stream_chunks(
        mut self,
        chunk_size: usize,
        cancel: &AtomicBool,
        mut on_chunk: impl FnMut(BTreeMap<Target, CandidateAccum>) -> bool,
        had_error: &mut bool,
    ) -> bool {
        if self.spill_failed {
            *had_error = true;
        }
        let chunk_cap = chunk_size.max(1);
        let mut chunk: BTreeMap<Target, CandidateAccum> = BTreeMap::new();

        // 1. Flush in-memory entries in bounded chunks
        for (t, acc) in std::mem::take(&mut self.in_memory) {
            if cancel.load(Ordering::Acquire) {
                return true;
            }
            chunk.insert(t, acc);
            if chunk.len() >= chunk_cap && !on_chunk(std::mem::take(&mut chunk)) {
                return true;
            }
        }
        if !chunk.is_empty() {
            if cancel.load(Ordering::Acquire) {
                return true;
            }
            if !on_chunk(std::mem::take(&mut chunk)) {
                return true;
            }
        }

        // 2. Stream spilled JSONL file in bounded chunks (never loading all spilled rows into RAM).
        if let Some(path) = self.spill_path.take() {
            match std::fs::File::open(&path) {
                Ok(file) => {
                    let reader = std::io::BufReader::new(file);
                    for line_res in reader.lines() {
                        if cancel.load(Ordering::Acquire) {
                            let _ = std::fs::remove_file(&path);
                            return true;
                        }
                        let line = match line_res {
                            Ok(l) => l,
                            Err(_) => {
                                *had_error = true;
                                continue;
                            }
                        };
                        if line.trim().is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<(Target, CandidateAccum)>(&line) {
                            Ok((t, acc)) => {
                                let entry = chunk.entry(t).or_default();
                                Self::merge_accum(entry, acc);
                                if chunk.len() >= chunk_cap && !on_chunk(std::mem::take(&mut chunk))
                                {
                                    let _ = std::fs::remove_file(&path);
                                    return true;
                                }
                            }
                            Err(_) => {
                                *had_error = true;
                            }
                        }
                    }
                    if !chunk.is_empty() && !on_chunk(chunk) {
                        let _ = std::fs::remove_file(&path);
                        return true;
                    }
                }
                Err(_) => {
                    *had_error = true;
                }
            }
            let _ = std::fs::remove_file(&path);
        }
        false
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn spilled_count(&self) -> usize {
        self.spilled_count
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn peak_in_memory(&self) -> usize {
        self.peak_in_memory
    }
}

impl Drop for SpillableCandidateStore {
    fn drop(&mut self) {
        if let Some(path) = self.spill_path.take() {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_subtree(
    backend: &dyn RegistryBackend,
    start_key: &RegKeyId,
    sid_for_env: Option<&str>,
    cfg: &WalkConfig,
    target_exes: &HashSet<String>,
    target_guids: &HashSet<String>,
    visited: &mut HashSet<String>,
    cov: &mut RegistryCoverage,
    candidates: &mut SpillableCandidateStore,
    graph: &mut CorrelationGraph,
    found_keys: &mut HashSet<String>,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) {
    let mut stack: Vec<(RegKeyId, bool)> = vec![(start_key.clone(), false)]; // (key, retried)

    while let Some((cur, retried)) = stack.pop() {
        if cancel.load(Ordering::Acquire) {
            cov.state = RegistryCoverageState::Cancelled;
            return;
        }
        let visit_key = format!(
            "{:?}|{:?}|{:?}|{}",
            cur.hive,
            cur.sid,
            cur.access_view,
            cur.subkey.to_ascii_lowercase()
        );
        if !retried && !visited.insert(visit_key.clone()) {
            continue;
        }

        // Single-handle open + segment symlink check + subkey & value enumeration.
        let snapshot = match backend.read_key_snapshot(&cur, cancel) {
            Ok(s) => s,
            Err(RegistryError::Cancelled) => {
                cov.state = RegistryCoverageState::Cancelled;
                return;
            }
            Err(RegistryError::Symlink) => {
                cov.push_issue(&cur.subkey, "walk", "symlink_skipped", None);
                continue;
            }
            Err(RegistryError::Changed) if !retried => {
                stack.push((cur, true));
                continue;
            }
            Err(RegistryError::NotFound) => continue,
            Err(e) => {
                cov.push_issue(&cur.subkey, "walk", e.code(), e.win32_code());
                continue;
            }
        };

        cov.keys_visited = cov.keys_visited.saturating_add(1);
        cov.values_visited = cov
            .values_visited
            .saturating_add(snapshot.values.len() as u64);
        tracker.update_counts(
            Some(&cur.subkey),
            Some(cur.access_view),
            1,
            snapshot.values.len() as u64,
            0,
            0,
            false,
        );

        let subkeys = snapshot.subkeys;
        let values = snapshot.values;

        // Evaluate MSI Installer component sharing (2+ distinct client ProductCodes -> mark shared!).
        let norm_cur_sub = cur.subkey.to_ascii_lowercase();
        if norm_cur_sub.contains(r"\installer\components\")
            || norm_cur_sub.contains(r"\installer\userdata\")
                && norm_cur_sub.contains(r"\components\")
        {
            let mut client_guids: HashSet<String> = HashSet::new();
            for v in &values {
                if let Some(g) = normalize_guid(&v.name).or_else(|| decode_msi_packed_guid(&v.name))
                {
                    client_guids.insert(g.clone());
                    graph.add_edge(&g, "msi_component", &norm_cur_sub, true);
                }
            }
            if client_guids.len() >= 2
                || client_guids
                    .iter()
                    .any(|g| !target_guids.is_empty() && !target_guids.contains(g))
            {
                graph.mark_shared(&norm_cur_sub);
                for g in &client_guids {
                    if target_guids.contains(g) {
                        let key_target = Target::Reg {
                            key: cur.clone(),
                            value: None,
                        };
                        candidates.record(
                            key_target,
                            |acc| {
                                acc.has_shared_client = true;
                                acc.risks
                                    .push("Ortak MSI bileşeni (çoklu istemci)".to_string());
                            },
                            cov,
                        );
                    }
                }
            }
        }

        // Evaluate key name segments (even if the key has no values!).
        inspect_key_name(
            &cur,
            subkeys.len() as u64,
            values.len() as u64,
            cfg,
            target_guids,
            cov,
            candidates,
            graph,
            found_keys,
            tracker,
        );

        // Evaluate every value (including default unnamed value "").
        for val in &values {
            if cancel.load(Ordering::Acquire) {
                cov.state = RegistryCoverageState::Cancelled;
                return;
            }
            inspect_value(
                backend,
                &cur,
                val,
                sid_for_env,
                cfg,
                target_exes,
                target_guids,
                cov,
                candidates,
                graph,
                found_keys,
                tracker,
            );
        }

        // Push child keys in reverse so DFS visits them in deterministic order.
        for child in subkeys.into_iter().rev() {
            let child_subkey = if cur.subkey.is_empty() {
                child.name
            } else {
                format!(r"{}\{}", cur.subkey, child.name)
            };
            let mut child_utf16 = cur.subkey_utf16.clone();
            child_utf16.push(child.name_utf16);
            stack.push((
                RegKeyId {
                    hive: cur.hive,
                    sid: cur.sid.clone(),
                    view: cur.view,
                    access_view: cur.access_view,
                    subkey: child_subkey,
                    subkey_utf16: child_utf16,
                },
                false,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_key_name(
    key: &RegKeyId,
    child_key_count: u64,
    value_count: u64,
    cfg: &WalkConfig,
    target_guids: &HashSet<String>,
    cov: &mut RegistryCoverage,
    candidates: &mut SpillableCandidateStore,
    graph: &mut CorrelationGraph,
    found_keys: &mut HashSet<String>,
    tracker: &RegistryProgressTracker,
) {
    let mut evs: Vec<RegistryEvidence> = Vec::new();
    let mut related_guids: HashSet<String> = HashSet::new();

    let segs: Vec<&str> = key.subkey.split('\\').filter(|s| !s.is_empty()).collect();
    let last_idx = segs.len().saturating_sub(1);
    for (idx, seg) in segs.iter().enumerate() {
        let is_leaf = idx == last_idx;
        if let Some(g) = normalize_guid(seg).or_else(|| decode_msi_packed_guid(seg)) {
            if target_guids.contains(&g) {
                related_guids.insert(g.clone());
                graph.add_edge(&g, "reg_key", &key.subkey, true);
                // Direct 65-pt GUID ownership applies ONLY to the exact leaf key, NEVER to descendants.
                if is_leaf {
                    evs.push(make_evidence(
                        "direct_reg_id",
                        RegistryEvidenceField::KeyName,
                        &key.display_path(),
                        "guid_key_match",
                        vec![g],
                        PTS_DIRECT_VERIFIED,
                        "exact_product_guid",
                        true,
                    ));
                } else {
                    evs.push(make_evidence(
                        "boundary_token",
                        RegistryEvidenceField::KeyName,
                        &key.display_path(),
                        "ancestor_guid_hint",
                        vec![g],
                        PTS_BOUNDARY_TOKEN,
                        "ancestor_guid_descendant_hint",
                        false,
                    ));
                }
            }
        }
        if !cfg.program_name.trim().is_empty() && seg.eq_ignore_ascii_case(cfg.program_name.trim())
        {
            evs.push(make_evidence(
                "exact_name",
                RegistryEvidenceField::KeyName,
                &key.display_path(),
                "exact_product_name",
                Vec::new(),
                PTS_EXACT_PRODUCT_NAME,
                "exact_product_name",
                true,
            ));
        } else if !cfg.publisher.trim().is_empty() && seg.eq_ignore_ascii_case(cfg.publisher.trim())
        {
            evs.push(make_evidence(
                "publisher",
                RegistryEvidenceField::KeyName,
                &key.display_path(),
                "publisher_segment",
                Vec::new(),
                PTS_PUBLISHER,
                "publisher_match",
                true,
            ));
        } else {
            for tok in &cfg.tokens {
                if matches_boundary_token(seg, tok) {
                    evs.push(make_evidence(
                        "boundary_token",
                        RegistryEvidenceField::KeyName,
                        &key.display_path(),
                        "boundary_token",
                        Vec::new(),
                        PTS_BOUNDARY_TOKEN,
                        "boundary_token",
                        false,
                    ));
                    break;
                }
            }
        }
    }

    if evs.is_empty() {
        return;
    }

    let key_display = key.display_path();
    if crate::programs::is_protected_launcher_registry_path(
        &key_display,
        &cfg.program_name,
        &cfg.program_id,
    ) {
        return;
    }

    let target = Target::Reg {
        key: key.clone(),
        value: None,
    };
    let unique_id = format!("K|{}", key.display_path().to_ascii_lowercase());
    if found_keys.insert(unique_id) {
        tracker.update_counts(None, None, 0, 0, 1, 0, false);
    }
    let cov_root = cov.root.clone();
    candidates.record(
        target,
        |acc| {
            acc.evidence.extend(evs.clone());
            acc.related_guids.extend(related_guids.clone());
            acc.child_key_count = child_key_count;
            acc.value_count = value_count;
            if !acc.coverage_refs.contains(&cov_root) {
                acc.coverage_refs.push(cov_root.clone());
            }
        },
        cov,
    );
}

#[allow(clippy::too_many_arguments)]
fn inspect_value(
    backend: &dyn RegistryBackend,
    key: &RegKeyId,
    val: &RawRegValue,
    sid_for_env: Option<&str>,
    cfg: &WalkConfig,
    target_exes: &HashSet<String>,
    target_guids: &HashSet<String>,
    cov: &mut RegistryCoverage,
    candidates: &mut SpillableCandidateStore,
    graph: &mut CorrelationGraph,
    found_keys: &mut HashSet<String>,
    tracker: &RegistryProgressTracker,
) {
    let mut evs: Vec<RegistryEvidence> = Vec::new();
    let mut risks: Vec<String> = Vec::new();
    let mut exclusive_value = false;
    let mut is_direct_single_command = false;
    let mut related_guids: HashSet<String> = HashSet::new();

    // Check value name (e.g. AppCompatFlags / MuiCache key by EXE path)
    if !val.name.is_empty() {
        if let Some(norm_name) = backend.expand_env_for_sid(sid_for_env, &val.name) {
            let low = norm_name.replace('/', "\\").to_ascii_lowercase();
            if target_exes.contains(&low) {
                evs.push(make_evidence(
                    "direct_exe",
                    RegistryEvidenceField::ValueName,
                    &key.display_path(),
                    "exe_value_name",
                    Vec::new(),
                    PTS_DIRECT_VERIFIED,
                    "direct_exe_match",
                    true,
                ));
                exclusive_value = true;
            } else if !cfg.install_location.is_empty()
                && path_matches_boundary(&cfg.install_location, &norm_name)
            {
                evs.push(make_evidence(
                    "install_root",
                    RegistryEvidenceField::ValueName,
                    &key.display_path(),
                    "install_root_value_name",
                    Vec::new(),
                    PTS_EXCLUSIVE_INSTALL_ROOT,
                    "install_root_match",
                    true,
                ));
            }
        }
        if !cfg.program_name.trim().is_empty()
            && matches_boundary_token(&val.name, &cfg.program_name)
        {
            evs.push(make_evidence(
                "exact_name",
                RegistryEvidenceField::ValueName,
                &key.display_path(),
                "exact_product_name",
                Vec::new(),
                PTS_EXACT_PRODUCT_NAME,
                "exact_product_name",
                true,
            ));
        }
    }

    // Check value data according to exact Win32 type
    match val.reg_type {
        1 | 2 | 7 => {
            // REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ
            match decode_utf16_strings(val.reg_type, &val.bytes) {
                Ok(strings) => {
                    let is_multi = val.reg_type == 7;
                    for s in &strings {
                        let expanded_opt = if val.reg_type == 2 {
                            backend.expand_env_for_sid(sid_for_env, s)
                        } else {
                            Some(s.clone())
                        };
                        let Some(text) = expanded_opt else {
                            risks.push("Çözümlenemeyen ortam değişkeni".to_string());
                            continue;
                        };
                        // Direct command match
                        if let Some(parsed) = parse_windows_command(&text) {
                            if !parsed.is_carrier {
                                let exe_low =
                                    parsed.executable.replace('/', "\\").to_ascii_lowercase();
                                if target_exes.contains(&exe_low) {
                                    evs.push(make_evidence(
                                        "direct_exe",
                                        RegistryEvidenceField::ValueData,
                                        &key.display_path(),
                                        "direct_exe_command",
                                        Vec::new(),
                                        PTS_DIRECT_VERIFIED,
                                        "direct_exe_match",
                                        true,
                                    ));
                                    if !is_multi {
                                        exclusive_value = true;
                                        is_direct_single_command = true;
                                    }
                                } else if !cfg.install_location.is_empty()
                                    && path_matches_boundary(
                                        &cfg.install_location,
                                        &parsed.executable,
                                    )
                                {
                                    evs.push(make_evidence(
                                        "install_root",
                                        RegistryEvidenceField::ValueData,
                                        &key.display_path(),
                                        "install_root_command",
                                        Vec::new(),
                                        PTS_EXCLUSIVE_INSTALL_ROOT,
                                        "install_root_match",
                                        true,
                                    ));
                                }
                            }
                        } else if !cfg.install_location.is_empty()
                            && path_matches_boundary(&cfg.install_location, &text)
                        {
                            evs.push(make_evidence(
                                "install_root",
                                RegistryEvidenceField::ValueData,
                                &key.display_path(),
                                "install_root_data",
                                Vec::new(),
                                PTS_EXCLUSIVE_INSTALL_ROOT,
                                "install_root_match",
                                true,
                            ));
                        }

                        // GUID match in data
                        if let Some(g) =
                            normalize_guid(&text).or_else(|| decode_msi_packed_guid(&text))
                        {
                            if target_guids.contains(&g) {
                                related_guids.insert(g.clone());
                                graph.add_edge(&g, "reg_value", &key.subkey, true);
                                evs.push(make_evidence(
                                    "direct_reg_id",
                                    RegistryEvidenceField::ValueData,
                                    &key.display_path(),
                                    "guid_value_match",
                                    vec![g],
                                    PTS_DIRECT_VERIFIED,
                                    "exact_product_guid",
                                    true,
                                ));
                            }
                        }
                    }
                    if is_multi && strings.len() > 1 {
                        // Never mark multi-string shared list as single-owned value.
                        exclusive_value = false;
                        is_direct_single_command = false;
                    }
                }
                Err(_) => {
                    risks.push("Bozuk UTF-16 veri (yalnızca ipucu)".to_string());
                }
            }
        }
        3 => {
            // REG_BINARY: scan for 16-byte GUIDs with overlap. Binary matches NEVER grant write authority.
            let matched = find_guid_in_binary_chunked(&val.bytes, target_guids);
            for g in matched {
                related_guids.insert(g.clone());
                evs.push(make_evidence(
                    "boundary_token",
                    RegistryEvidenceField::ValueData,
                    &key.display_path(),
                    "binary_guid_hint",
                    vec![g],
                    PTS_BOUNDARY_TOKEN,
                    "binary_guid_hint",
                    false,
                ));
            }
        }
        _ => {}
    }

    if evs.is_empty() {
        return;
    }

    let value_display = format!("{}::{}", key.display_path(), val.name);
    if crate::programs::is_protected_launcher_registry_path(
        &value_display,
        &cfg.program_name,
        &cfg.program_id,
    ) {
        return;
    }

    let target = Target::Reg {
        key: key.clone(),
        value: Some(val.name.clone()),
    };
    let unique_id = format!(
        "V|{}::{}",
        key.display_path().to_ascii_lowercase(),
        val.name
    );
    if found_keys.insert(unique_id) {
        tracker.update_counts(None, None, 0, 0, 1, 0, false);
    }
    let cov_root = cov.root.clone();
    let vdig = value_digest(val.reg_type, &val.bytes);
    let vlabel = val.type_label();
    // Aggregate direct value evidence onto the containing key when it is a dedicated product root
    // (never onto shared containers like Run, SOFTWARE, Classes, Sync/Profiles, or bare vendor roots).
    let norm_sub = key.subkey.trim_matches('\\').to_ascii_lowercase();
    let segs: Vec<&str> = norm_sub.split('\\').filter(|s| !s.is_empty()).collect();
    let any_shared_seg = segs.len() >= 2 && segs[1..].iter().any(|s| is_shared_branch_segment(s));
    let norm_prog = cfg.program_name.trim().to_ascii_lowercase();
    let norm_pub = cfg.publisher.trim().to_ascii_lowercase();
    let is_dedicated_product_root = (!any_shared_seg
        && segs.first() == Some(&"software")
        && match segs.len() {
            2 => !norm_prog.is_empty() && segs[1] == norm_prog && segs[1] != norm_pub,
            3 => {
                (!norm_pub.is_empty()
                    && segs[1] == norm_pub
                    && !norm_prog.is_empty()
                    && segs[2] == norm_prog)
                    || (norm_pub.is_empty() && !norm_prog.is_empty() && segs[1] == norm_prog)
            }
            _ => false,
        })
        || cfg.pre_uninstall_registration.as_ref().is_some_and(|reg| {
            reg.view == key.view
                && reg
                    .subkey
                    .trim_matches('\\')
                    .eq_ignore_ascii_case(key.subkey.trim_matches('\\'))
        });
    let value_has_mixed_or_corrupt = !risks.is_empty() || (val.reg_type == 7 && !exclusive_value);
    if is_dedicated_product_root && (!evs.is_empty() || value_has_mixed_or_corrupt) {
        let key_target = Target::Reg {
            key: key.clone(),
            value: None,
        };
        let key_evs: Vec<RegistryEvidence> = evs
            .iter()
            .filter(|e| {
                matches!(
                    e.family.as_str(),
                    "direct_exe" | "direct_reg_id" | "install_root"
                ) && e.verified
            })
            .cloned()
            .collect();
        if !key_evs.is_empty() || value_has_mixed_or_corrupt {
            candidates.record(
                key_target,
                |acc| {
                    acc.evidence.extend(key_evs.clone());
                    acc.related_guids.extend(related_guids.clone());
                    if value_has_mixed_or_corrupt {
                        acc.has_foreign_child = true;
                    }
                    if !acc.coverage_refs.contains(&cov_root) {
                        acc.coverage_refs.push(cov_root.clone());
                    }
                },
                cov,
            );
        }
    }
    candidates.record(
        target,
        |acc| {
            acc.evidence.extend(evs.clone());
            acc.risks.extend(risks.clone());
            acc.digest = vdig;
            acc.related_guids.extend(related_guids.clone());
            acc.exclusive_value |= exclusive_value;
            acc.is_direct_single_command |= is_direct_single_command;
            acc.value_type = Some(vlabel.clone());
            if !acc.coverage_refs.contains(&cov_root) {
                acc.coverage_refs.push(cov_root.clone());
            }
        },
        cov,
    );
}

#[allow(clippy::too_many_arguments)]
fn scan_services_restricted(
    backend: &dyn RegistryBackend,
    cfg: &WalkConfig,
    target_exes: &HashSet<String>,
    cov: &mut RegistryCoverage,
    candidates: &mut SpillableCandidateStore,
    found_keys: &mut HashSet<String>,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) {
    let services_root = RegKeyId {
        hive: Hive::Hklm,
        sid: None,
        view: View::Shared,
        access_view: AccessView::Native,
        subkey: r"SYSTEM\CurrentControlSet\Services".to_string(),
        subkey_utf16: vec![
            "SYSTEM".encode_utf16().collect(),
            "CurrentControlSet".encode_utf16().collect(),
            "Services".encode_utf16().collect(),
        ],
    };
    let services = match backend.enum_subkeys(&services_root, cancel) {
        Ok(s) => s,
        Err(RegistryError::Cancelled) => {
            cov.state = RegistryCoverageState::Cancelled;
            return;
        }
        Err(e) => {
            cov.push_issue(&services_root.subkey, "services", e.code(), e.win32_code());
            return;
        }
    };
    for svc in services {
        if cancel.load(Ordering::Acquire) {
            cov.state = RegistryCoverageState::Cancelled;
            return;
        }
        cov.keys_visited = cov.keys_visited.saturating_add(1);
        let svc_key = RegKeyId {
            hive: Hive::Hklm,
            sid: None,
            view: View::Shared,
            access_view: AccessView::Native,
            subkey: format!(r"SYSTEM\CurrentControlSet\Services\{}", svc.name),
            subkey_utf16: {
                let mut v = services_root.subkey_utf16.clone();
                v.push(svc.name_utf16.clone());
                v
            },
        };
        if let Ok(img) = backend.read_value(&svc_key, "ImagePath") {
            cov.values_visited = cov.values_visited.saturating_add(1);
            if let Ok(strs) = decode_utf16_strings(img.reg_type, &img.bytes) {
                if let Some(first) = strs.first() {
                    let expanded = backend
                        .expand_env_for_sid(None, first)
                        .unwrap_or_else(|| first.clone());
                    let matched = parse_windows_command(&expanded).is_some_and(|p| {
                        !p.is_carrier
                            && target_exes
                                .contains(&p.executable.replace('/', "\\").to_ascii_lowercase())
                    }) || (!cfg.install_location.is_empty()
                        && path_matches_boundary(&cfg.install_location, &expanded));
                    if matched {
                        let target = Target::Reg {
                            key: svc_key.clone(),
                            value: Some("ImagePath".to_string()),
                        };
                        let uid = format!("SVC|{}", svc.name.to_ascii_lowercase());
                        if found_keys.insert(uid) {
                            tracker.update_counts(
                                Some(&svc_key.subkey),
                                Some(AccessView::Native),
                                0,
                                0,
                                1,
                                0,
                                false,
                            );
                        }
                        let cov_root = cov.root.clone();
                        let vdig = value_digest(img.reg_type, &img.bytes);
                        let vlabel = img.type_label();
                        let origin = svc_key.display_path();
                        candidates.record(
                            target,
                            |acc| {
                                acc.evidence.push(make_evidence(
                                    "direct_exe",
                                    RegistryEvidenceField::ValueData,
                                    &origin,
                                    "service_image_path",
                                    Vec::new(),
                                    PTS_DIRECT_VERIFIED,
                                    "service_match_report_only",
                                    true,
                                ));
                                acc.risks
                                    .push("Servis kayıtları yalnızca raporlanır".to_string());
                                acc.digest = vdig;
                                acc.value_type = Some(vlabel.clone());
                                acc.coverage_refs.push(cov_root.clone());
                            },
                            cov,
                        );
                    }
                }
            }
        }
        // Only check Parameters\ServiceDll if present
        let params_key = RegKeyId {
            hive: Hive::Hklm,
            sid: None,
            view: View::Shared,
            access_view: AccessView::Native,
            subkey: format!(r"SYSTEM\CurrentControlSet\Services\{}\Parameters", svc.name),
            subkey_utf16: {
                let mut v = svc_key.subkey_utf16.clone();
                v.push("Parameters".encode_utf16().collect());
                v
            },
        };
        if let Ok(dll) = backend.read_value(&params_key, "ServiceDll") {
            cov.values_visited = cov.values_visited.saturating_add(1);
            if let Ok(strs) = decode_utf16_strings(dll.reg_type, &dll.bytes) {
                if let Some(first) = strs.first() {
                    let expanded = backend
                        .expand_env_for_sid(None, first)
                        .unwrap_or_else(|| first.clone());
                    if !cfg.install_location.is_empty()
                        && path_matches_boundary(&cfg.install_location, &expanded)
                    {
                        let target = Target::Reg {
                            key: params_key.clone(),
                            value: Some("ServiceDll".to_string()),
                        };
                        let cov_root = cov.root.clone();
                        let vdig = value_digest(dll.reg_type, &dll.bytes);
                        let vlabel = dll.type_label();
                        let origin = params_key.display_path();
                        candidates.record(
                            target,
                            |acc| {
                                acc.evidence.push(make_evidence(
                                    "install_root",
                                    RegistryEvidenceField::ValueData,
                                    &origin,
                                    "service_dll",
                                    Vec::new(),
                                    PTS_EXCLUSIVE_INSTALL_ROOT,
                                    "service_dll_report_only",
                                    true,
                                ));
                                acc.risks
                                    .push("Servis DLL kayıtları yalnızca raporlanır".to_string());
                                acc.digest = vdig;
                                acc.value_type = Some(vlabel.clone());
                                acc.coverage_refs.push(cov_root.clone());
                            },
                            cov,
                        );
                    }
                }
            }
        }
    }
}

/// Helper to create a minimal report-only `RegistryFinding` for non-deep callers.
pub fn report_only_finding(
    target: Target,
    score: u8,
    confidence: LeftoverConfidence,
    reason_code: &str,
) -> RegistryFinding {
    RegistryFinding {
        target,
        evidence: vec![make_evidence(
            "boundary_token",
            RegistryEvidenceField::KeyName,
            "legacy_discovery",
            reason_code,
            Vec::new(),
            score.min(59),
            reason_code,
            false,
        )],
        risks: vec!["Yalnızca rapor".to_string()],
        score: score.min(59),
        confidence,
        operation: RegistryOperation::ReportOnly,
        selectable: false,
        digest: [0u8; 32],
        owner_id: None,
        coverage_refs: Vec::new(),
        child_key_count: 0,
        value_count: 0,
        value_type: None,
        tree_manifest: None,
        has_shared_client: false,
        value_is_exclusive_single_owner: false,
        is_direct_single_program_command: false,
        ownership_scope_complete: false,
        product_root_verified: false,
        known_rel_paths: HashSet::new(),
        known_value_names: HashSet::new(),
    }
}

/// Runs the exact same deep walk + correlation + policy pipeline scoped to explicit `roots`.
/// Used by isolated real-Win32 tests to verify scanned findings >= 90 without traversing the host OS hive.
pub fn run_walk_on_roots(
    backend: &dyn RegistryBackend,
    roots: &[RegKeyId],
    cfg: &WalkConfig,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) -> WalkOutput {
    let mut coverage: Vec<RegistryCoverage> = Vec::new();
    let mut store = SpillableCandidateStore::new(cfg.spill_threshold_entries.max(1));
    let mut graph = CorrelationGraph::default();
    let mut total_keys = 0u64;
    let mut total_values = 0u64;
    let mut found_keys: HashSet<String> = HashSet::new();
    let current_sid = backend.current_user_sid();
    let target_exes: HashSet<String> = cfg
        .executables
        .iter()
        .map(|e| {
            e.trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase()
        })
        .filter(|e| !e.is_empty())
        .collect();
    let mut target_guids: HashSet<String> = HashSet::new();
    if let Some(msi) = cfg.msi_product_code.as_deref() {
        if let Some(g) = normalize_guid(msi) {
            target_guids.insert(g.clone());
            graph.mark_direct_owner(&g);
        }
    }
    if let Some(g) = normalize_guid(&cfg.program_id) {
        target_guids.insert(g);
    }
    let seed_nodes: Vec<String> = target_guids.iter().cloned().collect();

    for root in roots {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let mut cov = RegistryCoverage {
            root: root.display_path(),
            sid_label: None,
            view: root.access_view,
            state: RegistryCoverageState::Complete,
            keys_visited: 0,
            values_visited: 0,
            skipped: 0,
            issues: Vec::new(),
        };
        let mut visited: HashSet<String> = HashSet::new();
        walk_subtree(
            backend,
            root,
            current_sid.as_deref(),
            cfg,
            &target_exes,
            &target_guids,
            &mut visited,
            &mut cov,
            &mut store,
            &mut graph,
            &mut found_keys,
            tracker,
            cancel,
        );
        total_keys = total_keys.saturating_add(cov.keys_visited);
        total_values = total_values.saturating_add(cov.values_visited);
        coverage.push(cov);
    }

    let resolved_chains = graph.resolve(&seed_nodes, cancel).unwrap_or_default();
    let mut spill_read_failed = false;
    let mut findings: Vec<RegistryFinding> = Vec::new();
    let _ = store.stream_chunks(
        cfg.spill_threshold_entries.clamp(64, 4096),
        cancel,
        |chunk| {
            for (target, mut acc) in chunk {
                if cancel.load(Ordering::Acquire) {
                    return false;
                }
                for (node, chain) in &resolved_chains {
                    if acc.related_guids.contains(node) && chain.len() > 1 {
                        acc.evidence.push(make_evidence(
                            "component_chain",
                            RegistryEvidenceField::Registration,
                            node,
                            "component_chain",
                            chain.clone(),
                            PTS_COMPONENT_CHAIN,
                            "verified_component_chain",
                            true,
                        ));
                    }
                }
                let (score, confidence, family_count, has_direct_65) =
                    score_registry_evidence(&acc.evidence);
                if score == 0 {
                    continue;
                }
                let Target::Reg { key, value } = &target else {
                    continue;
                };
                let display_guard = match value.as_deref() {
                    Some("") => format!("{}::(Varsayılan)", key.display_path()),
                    Some(vn) => format!("{}::{vn}", key.display_path()),
                    None => key.display_path(),
                };
                if crate::programs::is_protected_launcher_registry_path(
                    &display_guard,
                    &cfg.program_name,
                    &cfg.program_id,
                ) {
                    continue;
                }
                let norm_sub = key.subkey.trim_matches('\\').to_ascii_lowercase();
                let segs: Vec<&str> = norm_sub.split('\\').filter(|s| !s.is_empty()).collect();
                let norm_prog = cfg.program_name.trim().to_ascii_lowercase();
                let norm_pub = cfg.publisher.trim().to_ascii_lowercase();
                let product_root_verified =
                    cfg.pre_uninstall_registration.as_ref().is_some_and(|reg| {
                        reg.view == key.view
                            && reg
                                .subkey
                                .trim_matches('\\')
                                .eq_ignore_ascii_case(key.subkey.trim_matches('\\'))
                    }) || (segs.first() == Some(&"software")
                        && segs.len() >= 3
                        && segs[1] == norm_pub
                        && segs[2] == norm_prog);

                let known_rel_paths = cfg
                    .pre_uninstall_known_tree_keys
                    .get(&norm_sub)
                    .cloned()
                    .unwrap_or_default();
                let known_value_names = cfg
                    .pre_uninstall_known_values
                    .get(&norm_sub)
                    .cloned()
                    .unwrap_or_default();
                let tree_manifest = if value.is_none() && has_direct_65 && score >= 90 {
                    capture_tree_manifest(backend, key, cancel).ok()
                } else {
                    None
                };
                let (has_foreign_child, has_sensitive_data) = match &tree_manifest {
                    Some(m) => {
                        let a = audit_tree_manifest(
                            m,
                            &cfg.install_location,
                            &cfg.executables,
                            &known_rel_paths,
                            &known_value_names,
                        );
                        (a.has_foreign_or_unknown_child, a.has_sensitive_or_user_data)
                    }
                    None => (false, false),
                };
                let op = if value.is_none() {
                    RegistryOperation::DeleteTree
                } else {
                    RegistryOperation::DeleteValue
                };
                let ctx = PolicyContext {
                    current_user_sid: current_sid.as_deref(),
                    pre_uninstall_verified: cfg.pre_uninstall_verified,
                    pre_uninstall_registration: cfg.pre_uninstall_registration.as_ref(),
                    inventory_complete: cfg.inventory_complete,
                    has_active_conflict: cfg.has_active_conflict,
                    has_shared_client: acc.has_shared_client,
                    is_reinstalled: cfg.has_active_conflict,
                    is_msi_product: cfg.is_msi_product,
                    is_system_component: cfg.is_system_component,
                    is_protected_launcher: cfg.is_protected_launcher,
                    program_publisher: &cfg.publisher,
                    program_name: &cfg.program_name,
                    target_has_direct_65_evidence: has_direct_65,
                    independent_family_count: family_count,
                    score,
                    confidence,
                    ownership_scope_complete: true,
                    value_is_exclusive_single_owner: acc.exclusive_value,
                    is_direct_single_program_command: acc.is_direct_single_command,
                    product_root_verified,
                    tree_manifest: tree_manifest.as_ref(),
                    tree_has_foreign_or_unknown_child: has_foreign_child,
                    tree_has_sensitive_or_user_data: has_sensitive_data,
                    uninstall_absence_proven: cfg.uninstall_succeeded
                        && cfg.uninstall_absence_proven,
                };
                let decision = evaluate_registry_policy(key, value.as_deref(), op, &ctx);
                let (child_key_count, value_count, final_digest) = match &tree_manifest {
                    Some(m) => (m.key_count.saturating_sub(1), m.value_count, m.digest),
                    None => (acc.child_key_count, acc.value_count, acc.digest),
                };
                findings.push(RegistryFinding {
                    target,
                    evidence: acc.evidence,
                    risks: acc.risks,
                    score,
                    confidence,
                    operation: decision.operation,
                    selectable: decision.selectable,
                    digest: final_digest,
                    owner_id: Some(cfg.program_id.clone()),
                    coverage_refs: acc.coverage_refs,
                    child_key_count,
                    value_count,
                    value_type: acc.value_type,
                    tree_manifest,
                    has_shared_client: acc.has_shared_client,
                    value_is_exclusive_single_owner: acc.exclusive_value,
                    is_direct_single_program_command: acc.is_direct_single_command,
                    ownership_scope_complete: true,
                    product_root_verified,
                    known_rel_paths,
                    known_value_names,
                });
            }
            true
        },
        &mut spill_read_failed,
    );
    if spill_read_failed {
        for f in &mut findings {
            f.ownership_scope_complete = false;
            f.selectable = false;
            f.operation = RegistryOperation::ReportOnly;
        }
    }
    WalkOutput {
        findings,
        coverage,
        keys_visited: total_keys,
        values_visited: total_values,
        cancelled: cancel.load(Ordering::Acquire),
    }
}

/// Captures pre-uninstall registry tree inventory (relative child paths & exact `rel_path::value_name`)
/// bound to each root's exact hive, SID, and access view. Reused by both production `identity::capture`
/// and real-Win32 integration tests.
pub fn capture_pre_uninstall_registry_inventory(
    backend: &dyn RegistryBackend,
    roots: &[RegKeyId],
    cancel: &AtomicBool,
) -> Vec<super::PreUninstallRegistryTree> {
    let mut out = Vec::new();
    for root in roots {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let Ok(manifest) = capture_tree_manifest(backend, root, cancel) else {
            continue;
        };
        if !manifest.complete || manifest.has_symlink || manifest.has_unknown_type {
            continue;
        }
        let mut known_rel_paths = Vec::new();
        let mut known_value_names = Vec::new();
        for node in &manifest.nodes {
            let rel_low = node.rel_path.trim_matches('\\').to_ascii_lowercase();
            if !rel_low.is_empty() {
                known_rel_paths.push(rel_low.clone());
            }
            for v in &node.values {
                let vn = v.name.to_ascii_lowercase();
                if rel_low.is_empty() {
                    known_value_names.push(vn);
                } else {
                    known_value_names.push(format!(r"{rel_low}::{vn}"));
                }
            }
        }
        out.push(super::PreUninstallRegistryTree {
            hive: root.hive,
            sid: root.sid.clone(),
            view: root.view,
            access_view: root.access_view,
            root_subkey: root.subkey.clone(),
            known_rel_paths,
            known_value_names,
        });
    }
    out
}
