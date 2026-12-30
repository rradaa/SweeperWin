//! Transactional Registry plan builder and executor (SPEC §3).
//!
//! Execution order:
//! 1. Acquire single-writer lock, reject duplicate/expired/non-selectable/ancestor-descendant
//!    overlapping selections before first write.
//! 2. Re-read & verify live policy and digests for every selected entry.
//! 3. Create & verify a single versioned DPAPI-protected backup package BEFORE any mutation;
//!    abort the entire Registry batch with `backup_aborted = true` on any backup error.
//! 4. Write durable intent journal before each mutation; execute `DeleteValue` first, then
//!    `DeleteTree` leaf-to-root inside per-target KTM transactions.
//! 5. Check cancellation before commit; commit; close handles; re-read to verify absence.
//!    Only explicit `NotFound` counts as `Removed`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::correlation::{decode_utf16_strings, parse_windows_command, path_matches_boundary};
use super::policy::{evaluate_registry_policy, is_shared_branch_segment, PolicyContext};
use super::recovery::{
    append_journal_entry, create_and_verify_backup_package, BackupEntry, BackupStorage,
    JournalEntry,
};
use super::walk::{capture_tree_manifest, value_digest};
use super::{
    is_sensitive_value_name, PlanSource, RegistryBackend, RegistryError, RegistryFinding,
    RegistryItemResult, RegistryItemStatus, RegistryOperation, RegistryPlan, RegistryPlanEntry,
    RegistryProgressStage, RegistryProgressState, RegistryProgressTracker, TreeManifest,
    POLICY_VERSION,
};
use crate::leftovers::{LeftoverConfidence, RegKeyId, Target};

pub const PLAN_TTL_SECS: u64 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeAuditResult {
    pub has_foreign_or_unknown_child: bool,
    pub has_sensitive_or_user_data: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ActiveProgramSnapshot {
    pub id: String,
    pub name: String,
    pub install_location: String,
    pub display_icon: String,
    pub uninstall_string: String,
    pub registry_path: String,
    pub registry_view: String,
}

/// Evaluates whether the plan conflicts with currently active installed programs.
/// Returns `true` (conflict / veto writes) if inventory is incomplete, OR any active
/// program matches `program_id`, shares/overlaps `install_location`, references any
/// executable in `program_executables`, or shares `pre_uninstall_registration`.
pub fn evaluate_active_conflicts(
    plan: &RegistryPlan,
    active: &[ActiveProgramSnapshot],
    inventory_complete: bool,
) -> bool {
    if !inventory_complete {
        return true;
    }
    let exe_set: HashSet<String> = plan
        .program_executables
        .iter()
        .map(|e| {
            e.trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase()
        })
        .filter(|e| !e.is_empty())
        .collect();
    let plan_root = plan.program_install_location.trim();
    let plan_reg = plan
        .pre_uninstall_registration
        .as_ref()
        .map(|r| r.subkey.trim_matches('\\').to_ascii_lowercase());

    for p in active {
        if !plan.program_id.is_empty() && p.id.eq_ignore_ascii_case(&plan.program_id) {
            return true;
        }
        if !plan_root.is_empty()
            && !p.install_location.trim().is_empty()
            && (path_matches_boundary(plan_root, &p.install_location)
                || path_matches_boundary(&p.install_location, plan_root))
        {
            return true;
        }
        if let Some(ref reg_sub) = plan_reg {
            let p_reg = p
                .registry_path
                .trim()
                .replace('/', "\\")
                .to_ascii_lowercase();
            if !p_reg.is_empty() && p_reg.ends_with(reg_sub) {
                return true;
            }
        }
        if !exe_set.is_empty() {
            let icon_exe = p
                .display_icon
                .split(',')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase();
            if !icon_exe.is_empty() && exe_set.contains(&icon_exe) {
                return true;
            }
            if let Some(parsed) = parse_windows_command(&p.uninstall_string) {
                let uexe = parsed.executable.replace('/', "\\").to_ascii_lowercase();
                if exe_set.contains(&uexe) {
                    return true;
                }
            }
            if !p.install_location.trim().is_empty()
                && exe_set
                    .iter()
                    .any(|exe| path_matches_boundary(&p.install_location, exe))
            {
                return true;
            }
        }
    }
    false
}

/// Proves independent absence of a removed program's filesystem footprint.
/// Requires at least ONE concrete path (install location or executable) and uses `try_exists()`
/// so access errors NEVER count as absence.
pub fn prove_independent_absence(install_location: &str, executables: &[String]) -> bool {
    let mut checked_any = false;
    let loc = install_location.trim();
    if !loc.is_empty() {
        checked_any = true;
        match std::path::Path::new(loc).try_exists() {
            Ok(false) => {}
            _ => return false,
        }
    }
    for exe in executables {
        let e = exe.trim().trim_matches('"');
        if e.is_empty() {
            continue;
        }
        checked_any = true;
        match std::path::Path::new(e).try_exists() {
            Ok(false) => {}
            _ => return false,
        }
    }
    checked_any
}

/// Audits every node and value of a `TreeManifest` for foreign references, unknown children,
/// unexplained values (e.g. foreign DWORDs), mixed MULTI_SZ entries, corrupt/unexpanded strings,
/// shared branch names, secrets, and user docs.
/// NEVER treats an empty `known_rel_paths` as permission to delete arbitrary children.
pub fn audit_tree_manifest(
    manifest: &TreeManifest,
    program_install_location: &str,
    program_executables: &[String],
    known_rel_paths: &HashSet<String>,
    known_value_names: &HashSet<String>,
) -> TreeAuditResult {
    let mut has_foreign_or_unknown_child = false;
    let mut has_sensitive_or_user_data = false;

    let exe_set: HashSet<String> = program_executables
        .iter()
        .map(|e| {
            e.trim()
                .trim_matches('"')
                .replace('/', "\\")
                .to_ascii_lowercase()
        })
        .filter(|e| !e.is_empty())
        .collect();

    for node in &manifest.nodes {
        let rel_low = node.rel_path.trim_matches('\\').to_ascii_lowercase();
        if !rel_low.is_empty() {
            // Every non-root child MUST be explicitly present in independent known_rel_paths.
            if !known_rel_paths.contains(&rel_low) {
                has_foreign_or_unknown_child = true;
            }
            for seg in node.rel_path.split('\\') {
                if is_shared_branch_segment(seg) {
                    has_foreign_or_unknown_child = true;
                }
            }
        }
        for val in &node.values {
            if is_sensitive_value_name(&val.name) {
                has_sensitive_or_user_data = true;
            }
            // Exact relative-key + value-name match ONLY (no bare name fallback across nested keys).
            let val_key = if rel_low.is_empty() {
                val.name.to_ascii_lowercase()
            } else {
                format!(r"{rel_low}::{}", val.name.to_ascii_lowercase())
            };
            let is_known_val = known_value_names.contains(&val_key);
            let mut all_elements_owned = false;
            let mut any_element_foreign = false;

            if matches!(val.reg_type, 1 | 2 | 7) {
                match decode_utf16_strings(val.reg_type, &val.bytes) {
                    Ok(strings) => {
                        if !strings.is_empty() {
                            all_elements_owned = true;
                        }
                        for s in strings {
                            // Unexpanded %VAR% cannot be verified -> veto tree.
                            if val.reg_type == 2 && s.contains('%') {
                                any_element_foreign = true;
                                all_elements_owned = false;
                                continue;
                            }
                            if s.contains(r"\Documents\")
                                || s.contains(r"\Desktop\")
                                || s.contains(r"\Pictures\")
                            {
                                has_sensitive_or_user_data = true;
                                all_elements_owned = false;
                                continue;
                            }
                            if let Some(parsed) = parse_windows_command(&s) {
                                if parsed.is_carrier {
                                    any_element_foreign = true;
                                    all_elements_owned = false;
                                } else {
                                    let exe_low =
                                        parsed.executable.replace('/', "\\").to_ascii_lowercase();
                                    let owned_exe = exe_set.contains(&exe_low)
                                        || (!program_install_location.is_empty()
                                            && path_matches_boundary(
                                                program_install_location,
                                                &parsed.executable,
                                            ));
                                    if !owned_exe {
                                        any_element_foreign = true;
                                        all_elements_owned = false;
                                    }
                                }
                            } else if !program_install_location.is_empty()
                                && path_matches_boundary(program_install_location, &s)
                            {
                                // This element is owned by install_location.
                            } else {
                                // Non-owned plain text or foreign path element (even inside MULTI_SZ!).
                                all_elements_owned = false;
                                if val.reg_type == 7 || !is_known_val {
                                    any_element_foreign = true;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        // Corrupt UTF-16 always vetoes the tree.
                        any_element_foreign = true;
                        all_elements_owned = false;
                    }
                }
            }
            if any_element_foreign || (!is_known_val && !all_elements_owned) {
                has_foreign_or_unknown_child = true;
            }
        }
    }

    TreeAuditResult {
        has_foreign_or_unknown_child,
        has_sensitive_or_user_data,
    }
}

/// Builds a server-side `RegistryPlan` from verified scan findings.
#[allow(clippy::too_many_arguments)]
pub fn build_registry_plan(
    scan_id: String,
    session_id: String,
    source: PlanSource,
    program_name: String,
    program_id: String,
    program_publisher: String,
    program_install_location: String,
    program_executables: Vec<String>,
    program_msi_product: Option<String>,
    program_is_msi: bool,
    pre_uninstall_verified: bool,
    pre_uninstall_registration: Option<RegKeyId>,
    inventory_complete: bool,
    items_with_ids: Vec<(String, RegistryFinding)>,
) -> RegistryPlan {
    let mut entries = std::collections::BTreeMap::new();
    for (item_id, f) in items_with_ids {
        let Target::Reg { key, value } = f.target else {
            continue;
        };
        entries.insert(
            item_id.clone(),
            RegistryPlanEntry {
                item_id,
                key,
                value_name: value,
                operation: f.operation,
                selectable: f.selectable,
                expected_digest: f.digest,
                tree_manifest: f.tree_manifest,
                value_type: None,
                child_key_count: f.child_key_count,
                value_count: f.value_count,
                owner_id: f.owner_id,
                score: f.score,
                evidence: f.evidence,
                risks: f.risks,
                has_shared_client: f.has_shared_client,
                value_is_exclusive_single_owner: f.value_is_exclusive_single_owner,
                is_direct_single_program_command: f.is_direct_single_program_command,
                ownership_scope_complete: f.ownership_scope_complete,
                product_root_verified: f.product_root_verified,
                known_rel_paths: f.known_rel_paths,
                known_value_names: f.known_value_names,
            },
        );
    }
    RegistryPlan {
        scan_id,
        session_id,
        source,
        program_name,
        program_id,
        program_publisher,
        program_install_location,
        program_executables,
        program_msi_product,
        program_is_msi,
        is_system_component: false,
        is_protected_launcher: false,
        pre_uninstall_verified,
        uninstall_succeeded: false,
        uninstall_absence_proven: false,
        pre_uninstall_registration,
        inventory_complete,
        policy_version: POLICY_VERSION,
        created_at: Instant::now(),
        expires_in: Duration::from_secs(PLAN_TTL_SECS),
        entries,
    }
}

#[derive(Debug, Clone)]
pub struct PlanExecutionReport {
    pub results: Vec<RegistryItemResult>,
    pub backup_id: Option<String>,
    pub backup_aborted: bool,
    pub cancelled: bool,
    pub verified_removed_count: usize,
}

/// Validates whether two selected registry targets overlap in an ancestor/descendant relationship.
pub fn selections_overlap(a: &RegistryPlanEntry, b: &RegistryPlanEntry) -> bool {
    if a.key.hive != b.key.hive || a.key.sid != b.key.sid || a.key.access_view != b.key.access_view
    {
        return false;
    }
    let pa = a.key.subkey.trim_matches('\\').to_ascii_lowercase();
    let pb = b.key.subkey.trim_matches('\\').to_ascii_lowercase();
    if pa == pb {
        // Same key: overlaps if either is a tree deletion or both target the same value.
        return a.operation == RegistryOperation::DeleteTree
            || b.operation == RegistryOperation::DeleteTree
            || a.value_name == b.value_name;
    }
    if a.operation == RegistryOperation::DeleteTree && pb.starts_with(&format!("{pa}\\")) {
        return true;
    }
    if b.operation == RegistryOperation::DeleteTree && pa.starts_with(&format!("{pb}\\")) {
        return true;
    }
    false
}

/// Executes selected entries from a server-issued `RegistryPlan` atomically against `backend`.
/// Never uses `RegDeleteTreeW`, `RegDeleteKeyExW`, or PowerShell.
pub fn execute_registry_plan(
    backend: &dyn RegistryBackend,
    storage: &dyn BackupStorage,
    plan: &RegistryPlan,
    selected_item_ids: &[String],
    active_has_conflict: bool,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
) -> PlanExecutionReport {
    execute_registry_plan_with_hook(
        backend,
        storage,
        plan,
        selected_item_ids,
        active_has_conflict,
        tracker,
        cancel,
        None,
    )
}

/// Same as `execute_registry_plan`, with an optional test hook invoked right before `tx.commit()`
/// so isolated real-Win32 tests can inject an independent concurrent write mid-transaction.
#[allow(clippy::too_many_arguments)]
pub fn execute_registry_plan_with_hook(
    backend: &dyn RegistryBackend,
    storage: &dyn BackupStorage,
    plan: &RegistryPlan,
    selected_item_ids: &[String],
    active_has_conflict: bool,
    tracker: &RegistryProgressTracker,
    cancel: &AtomicBool,
    before_commit: Option<&(dyn Fn(&str) + Sync)>,
) -> PlanExecutionReport {
    // 1. Pre-flight validation: expiry, uniqueness, existence, selectability, overlap.
    if plan.created_at.elapsed() >= plan.expires_in {
        return all_status_report(
            selected_item_ids,
            plan,
            RegistryProgressStage::Classify,
            RegistryItemStatus::NotAttempted,
            "plan_expired",
        );
    }

    let mut seen = HashSet::new();
    let mut selected: Vec<&RegistryPlanEntry> = Vec::new();
    for id in selected_item_ids {
        if !seen.insert(id.as_str()) {
            return all_status_report(
                selected_item_ids,
                plan,
                RegistryProgressStage::Classify,
                RegistryItemStatus::Protected,
                "duplicate_selection",
            );
        }
        let Some(entry) = plan.entries.get(id) else {
            return all_status_report(
                selected_item_ids,
                plan,
                RegistryProgressStage::Classify,
                RegistryItemStatus::Protected,
                "unknown_item_id",
            );
        };
        if !entry.selectable || entry.operation == RegistryOperation::ReportOnly {
            return all_status_report(
                selected_item_ids,
                plan,
                RegistryProgressStage::Classify,
                RegistryItemStatus::Protected,
                "non_selectable_item",
            );
        }
        selected.push(entry);
    }

    if selected.is_empty() {
        return PlanExecutionReport {
            results: Vec::new(),
            backup_id: None,
            backup_aborted: false,
            cancelled: false,
            verified_removed_count: 0,
        };
    }

    // Reject ancestor/descendant overlap before touching anything.
    for i in 0..selected.len() {
        for j in (i + 1)..selected.len() {
            if selections_overlap(selected[i], selected[j]) {
                return all_status_report(
                    selected_item_ids,
                    plan,
                    RegistryProgressStage::Classify,
                    RegistryItemStatus::Protected,
                    "overlapping_selection",
                );
            }
        }
    }

    let current_sid = backend.current_user_sid();
    let total = selected.len() as u64;
    tracker.set_item_progress(0, total);
    tracker.set_state_stage(
        RegistryProgressState::Running,
        RegistryProgressStage::Backup,
        None,
        None,
    );

    // 2. Re-read & re-check policy + live digest before building backup package.
    let mut backup_entries: Vec<BackupEntry> = Vec::new();
    let mut precheck_failures: std::collections::HashMap<
        String,
        (RegistryItemStatus, &'static str, Option<u32>),
    > = std::collections::HashMap::new();

    for entry in &selected {
        if cancel.load(Ordering::Acquire) {
            return all_status_report(
                selected_item_ids,
                plan,
                RegistryProgressStage::Backup,
                RegistryItemStatus::Cancelled,
                "cancelled_before_backup",
            );
        }

        // Check live state, digest, and re-audit policy right before backup/write.
        match entry.operation {
            RegistryOperation::DeleteValue => {
                let vname = entry.value_name.as_deref().unwrap_or("");
                match backend.read_value(&entry.key, vname) {
                    Ok(raw) => {
                        let d = value_digest(raw.reg_type, &raw.bytes);
                        if d != entry.expected_digest {
                            precheck_failures.insert(
                                entry.item_id.clone(),
                                (RegistryItemStatus::Changed, "value_digest_mismatch", None),
                            );
                            continue;
                        }
                        let is_multi = raw.reg_type == 7;
                        let live_direct_cmd = !is_multi
                            && matches!(raw.reg_type, 1 | 2)
                            && decode_utf16_strings(raw.reg_type, &raw.bytes)
                                .ok()
                                .and_then(|v| (v.len() == 1).then(|| v[0].clone()))
                                .and_then(|s| parse_windows_command(&s))
                                .is_some_and(|p| {
                                    !p.is_carrier
                                        && plan.program_executables.iter().any(|e| {
                                            e.replace('/', "\\").eq_ignore_ascii_case(
                                                &p.executable.replace('/', "\\"),
                                            )
                                        })
                                });
                        let pctx = PolicyContext {
                            current_user_sid: current_sid.as_deref(),
                            pre_uninstall_verified: plan.pre_uninstall_verified,
                            pre_uninstall_registration: plan.pre_uninstall_registration.as_ref(),
                            inventory_complete: plan.inventory_complete,
                            has_active_conflict: active_has_conflict,
                            has_shared_client: entry.has_shared_client,
                            is_reinstalled: active_has_conflict,
                            is_msi_product: plan.program_is_msi,
                            is_system_component: plan.is_system_component,
                            is_protected_launcher: plan.is_protected_launcher,
                            program_publisher: &plan.program_publisher,
                            program_name: &plan.program_name,
                            target_has_direct_65_evidence: entry.evidence.iter().any(|e| {
                                matches!(e.family.as_str(), "direct_exe" | "direct_reg_id")
                                    && e.points >= 65
                                    && e.verified
                            }),
                            independent_family_count: {
                                let fams: HashSet<&str> =
                                    entry.evidence.iter().map(|e| e.family.as_str()).collect();
                                fams.len()
                            },
                            score: entry.score,
                            confidence: if entry.score >= 90 {
                                LeftoverConfidence::Certain
                            } else if entry.score >= 60 {
                                LeftoverConfidence::Probable
                            } else {
                                LeftoverConfidence::Review
                            },
                            ownership_scope_complete: plan.inventory_complete
                                && entry.ownership_scope_complete,
                            value_is_exclusive_single_owner: !is_multi
                                && entry.value_is_exclusive_single_owner,
                            is_direct_single_program_command: entry
                                .is_direct_single_program_command
                                && live_direct_cmd,
                            product_root_verified: entry.product_root_verified,
                            tree_manifest: None,
                            tree_has_foreign_or_unknown_child: false,
                            tree_has_sensitive_or_user_data: false,
                            uninstall_absence_proven: plan.uninstall_succeeded
                                && plan.uninstall_absence_proven
                                && !active_has_conflict,
                        };
                        let decision = evaluate_registry_policy(
                            &entry.key,
                            entry.value_name.as_deref(),
                            entry.operation,
                            &pctx,
                        );
                        if !decision.selectable || decision.operation != entry.operation {
                            precheck_failures.insert(
                                entry.item_id.clone(),
                                (RegistryItemStatus::Protected, decision.reason_code, None),
                            );
                            continue;
                        }
                        // Mandatory parent security descriptor read for rollback integrity.
                        let parent_sd_digest = match backend.read_security_descriptor(&entry.key) {
                            Ok(opt_sd) => opt_sd.map(|sd| {
                                use sha2::{Digest, Sha256};
                                Sha256::digest(&sd).into()
                            }),
                            Err(_) => {
                                return all_status_report_aborted(
                                    selected_item_ids,
                                    plan,
                                    RegistryProgressStage::Backup,
                                    RegistryItemStatus::BackupFailed,
                                    "parent_sd_read_failed",
                                );
                            }
                        };
                        backup_entries.push(BackupEntry::Value {
                            item_id: entry.item_id.clone(),
                            key: entry.key.clone(),
                            value: raw,
                            digest: d,
                            parent_sd_digest,
                        });
                    }
                    Err(RegistryError::NotFound) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::AlreadyMissing, "already_missing", None),
                        );
                    }
                    Err(RegistryError::AccessDenied(c)) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::AccessDenied, "access_denied", c),
                        );
                    }
                    Err(RegistryError::Locked(c)) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::Locked, "locked", c),
                        );
                    }
                    Err(e) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::Failed, e.code(), e.win32_code()),
                        );
                    }
                }
            }
            RegistryOperation::DeleteTree => {
                match capture_tree_manifest(backend, &entry.key, cancel) {
                    Ok(manifest) => {
                        if !manifest.complete || manifest.has_symlink || manifest.has_unknown_type {
                            precheck_failures.insert(
                                entry.item_id.clone(),
                                (RegistryItemStatus::Protected, "tree_vetoed_on_reread", None),
                            );
                            continue;
                        }
                        if manifest.digest != entry.expected_digest {
                            precheck_failures.insert(
                                entry.item_id.clone(),
                                (RegistryItemStatus::Changed, "tree_digest_mismatch", None),
                            );
                            continue;
                        }
                        let audit = audit_tree_manifest(
                            &manifest,
                            &plan.program_install_location,
                            &plan.program_executables,
                            &entry.known_rel_paths,
                            &entry.known_value_names,
                        );
                        let pctx = PolicyContext {
                            current_user_sid: current_sid.as_deref(),
                            pre_uninstall_verified: plan.pre_uninstall_verified,
                            pre_uninstall_registration: plan.pre_uninstall_registration.as_ref(),
                            inventory_complete: plan.inventory_complete,
                            has_active_conflict: active_has_conflict,
                            has_shared_client: entry.has_shared_client,
                            is_reinstalled: active_has_conflict,
                            is_msi_product: plan.program_is_msi,
                            is_system_component: plan.is_system_component,
                            is_protected_launcher: plan.is_protected_launcher,
                            program_publisher: &plan.program_publisher,
                            program_name: &plan.program_name,
                            target_has_direct_65_evidence: entry.evidence.iter().any(|e| {
                                matches!(e.family.as_str(), "direct_exe" | "direct_reg_id")
                                    && e.points >= 65
                                    && e.verified
                            }),
                            independent_family_count: {
                                let fams: HashSet<&str> =
                                    entry.evidence.iter().map(|e| e.family.as_str()).collect();
                                fams.len()
                            },
                            score: entry.score,
                            confidence: if entry.score >= 90 {
                                LeftoverConfidence::Certain
                            } else if entry.score >= 60 {
                                LeftoverConfidence::Probable
                            } else {
                                LeftoverConfidence::Review
                            },
                            ownership_scope_complete: plan.inventory_complete
                                && entry.ownership_scope_complete,
                            value_is_exclusive_single_owner: false,
                            is_direct_single_program_command: false,
                            product_root_verified: entry.product_root_verified,
                            tree_manifest: Some(&manifest),
                            tree_has_foreign_or_unknown_child: audit.has_foreign_or_unknown_child,
                            tree_has_sensitive_or_user_data: audit.has_sensitive_or_user_data,
                            uninstall_absence_proven: plan.uninstall_succeeded
                                && plan.uninstall_absence_proven
                                && !active_has_conflict,
                        };
                        let decision =
                            evaluate_registry_policy(&entry.key, None, entry.operation, &pctx);
                        if !decision.selectable || decision.operation != entry.operation {
                            precheck_failures.insert(
                                entry.item_id.clone(),
                                (RegistryItemStatus::Protected, decision.reason_code, None),
                            );
                            continue;
                        }
                        let parent_key = parent_of_key(&entry.key);
                        // Mandatory parent security descriptor read for rollback integrity.
                        let parent_sd_digest = match &parent_key {
                            Some(pk) => match backend.read_security_descriptor(pk) {
                                Ok(opt_sd) => opt_sd.map(|sd| {
                                    use sha2::{Digest, Sha256};
                                    Sha256::digest(&sd).into()
                                }),
                                Err(_) => {
                                    return all_status_report_aborted(
                                        selected_item_ids,
                                        plan,
                                        RegistryProgressStage::Backup,
                                        RegistryItemStatus::BackupFailed,
                                        "parent_sd_read_failed",
                                    );
                                }
                            },
                            None => None,
                        };
                        backup_entries.push(BackupEntry::Tree {
                            item_id: entry.item_id.clone(),
                            key: entry.key.clone(),
                            parent_key,
                            parent_sd_digest,
                            manifest,
                        });
                    }
                    Err(RegistryError::NotFound) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::AlreadyMissing, "already_missing", None),
                        );
                    }
                    Err(RegistryError::AccessDenied(c)) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::AccessDenied, "access_denied", c),
                        );
                    }
                    Err(RegistryError::Locked(c)) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::Locked, "locked", c),
                        );
                    }
                    Err(RegistryError::Cancelled) => {
                        return all_status_report(
                            selected_item_ids,
                            plan,
                            RegistryProgressStage::Backup,
                            RegistryItemStatus::Cancelled,
                            "cancelled_before_backup",
                        );
                    }
                    Err(e) => {
                        precheck_failures.insert(
                            entry.item_id.clone(),
                            (RegistryItemStatus::Failed, e.code(), e.win32_code()),
                        );
                    }
                }
            }
            RegistryOperation::ReportOnly => {
                precheck_failures.insert(
                    entry.item_id.clone(),
                    (RegistryItemStatus::Protected, "report_only", None),
                );
            }
        }
    }

    // If nothing needs mutation, return precheck results directly.
    if backup_entries.is_empty() {
        let mut results = Vec::with_capacity(selected.len());
        for entry in &selected {
            let (status, reason, win32_code) = precheck_failures
                .get(&entry.item_id)
                .copied()
                .unwrap_or((RegistryItemStatus::NotAttempted, "not_attempted", None));
            results.push(RegistryItemResult {
                item_id: entry.item_id.clone(),
                operation: entry.operation,
                stage: RegistryProgressStage::Verify,
                status,
                win32_code,
                reason_code: reason.to_string(),
                backup_id: None,
                verified: matches!(status, RegistryItemStatus::AlreadyMissing),
                affected_keys: 0,
                affected_values: 0,
            });
        }
        return PlanExecutionReport {
            results,
            backup_id: None,
            backup_aborted: false,
            cancelled: false,
            verified_removed_count: 0,
        };
    }

    // 3. Create & verify single backup package BEFORE any mutation.
    let backup_id = match create_and_verify_backup_package(
        storage,
        &backend.machine_id(),
        current_sid.as_deref(),
        &plan.scan_id,
        &plan.program_name,
        &backup_entries,
    ) {
        Ok(id) => id,
        Err(_) => {
            let mut results = Vec::with_capacity(selected.len());
            for entry in &selected {
                let (status, reason, win32_code) = precheck_failures
                    .get(&entry.item_id)
                    .copied()
                    .unwrap_or((RegistryItemStatus::BackupFailed, "backup_failed", None));
                results.push(RegistryItemResult {
                    item_id: entry.item_id.clone(),
                    operation: entry.operation,
                    stage: RegistryProgressStage::Backup,
                    status,
                    win32_code,
                    reason_code: reason.to_string(),
                    backup_id: None,
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                });
            }
            tracker.set_state_stage(
                RegistryProgressState::Failed,
                RegistryProgressStage::Backup,
                None,
                None,
            );
            return PlanExecutionReport {
                results,
                backup_id: None,
                backup_aborted: true,
                cancelled: false,
                verified_removed_count: 0,
            };
        }
    };

    // 4. Fail closed if backend does not support KTM transactions.
    if !backend.supports_transactions() {
        let results = selected
            .iter()
            .map(|entry| {
                let (status, reason, win32_code) =
                    precheck_failures.get(&entry.item_id).copied().unwrap_or((
                        RegistryItemStatus::Unsupported,
                        "ktm_transactions_unsupported",
                        None,
                    ));
                RegistryItemResult {
                    item_id: entry.item_id.clone(),
                    operation: entry.operation,
                    stage: RegistryProgressStage::Apply,
                    status,
                    win32_code,
                    reason_code: reason.to_string(),
                    backup_id: Some(backup_id.clone()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                }
            })
            .collect();
        return PlanExecutionReport {
            results,
            backup_id: Some(backup_id),
            backup_aborted: false,
            cancelled: false,
            verified_removed_count: 0,
        };
    }

    // Order: DeleteValue first, then DeleteTree.
    let mut ordered: Vec<&RegistryPlanEntry> = selected.clone();
    ordered.sort_by_key(|e| match e.operation {
        RegistryOperation::DeleteValue => 0,
        RegistryOperation::DeleteTree => 1,
        RegistryOperation::ReportOnly => 2,
    });

    tracker.set_state_stage(
        RegistryProgressState::Running,
        RegistryProgressStage::Apply,
        None,
        None,
    );

    let mut results_map: std::collections::HashMap<String, RegistryItemResult> =
        std::collections::HashMap::new();
    let mut completed = 0u64;
    let mut verified_removed = 0usize;
    let mut was_cancelled = false;
    let mut journal_halted = false;

    for entry in ordered {
        if let Some((status, reason, win32_code)) = precheck_failures.get(&entry.item_id) {
            results_map.insert(
                entry.item_id.clone(),
                RegistryItemResult {
                    item_id: entry.item_id.clone(),
                    operation: entry.operation,
                    stage: RegistryProgressStage::Verify,
                    status: *status,
                    win32_code: *win32_code,
                    reason_code: (*reason).to_string(),
                    backup_id: Some(backup_id.clone()),
                    verified: matches!(status, RegistryItemStatus::AlreadyMissing),
                    affected_keys: 0,
                    affected_values: 0,
                },
            );
            completed = completed.saturating_add(1);
            tracker.set_item_progress(completed, total);
            continue;
        }

        if journal_halted {
            results_map.insert(
                entry.item_id.clone(),
                RegistryItemResult {
                    item_id: entry.item_id.clone(),
                    operation: entry.operation,
                    stage: RegistryProgressStage::Apply,
                    status: RegistryItemStatus::NotAttempted,
                    win32_code: None,
                    reason_code: "journal_integrity_lost".to_string(),
                    backup_id: Some(backup_id.clone()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                },
            );
            completed = completed.saturating_add(1);
            tracker.set_item_progress(completed, total);
            continue;
        }

        if cancel.load(Ordering::Acquire) {
            was_cancelled = true;
            results_map.insert(
                entry.item_id.clone(),
                RegistryItemResult {
                    item_id: entry.item_id.clone(),
                    operation: entry.operation,
                    stage: RegistryProgressStage::Apply,
                    status: RegistryItemStatus::Cancelled,
                    win32_code: None,
                    reason_code: "cancelled".to_string(),
                    backup_id: Some(backup_id.clone()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                },
            );
            completed = completed.saturating_add(1);
            tracker.set_item_progress(completed, total);
            continue;
        }

        // MANDATORY durable intent journal BEFORE any mutation.
        if let Err(e) = append_journal_entry(
            storage,
            &JournalEntry {
                backup_id: backup_id.clone(),
                item_id: entry.item_id.clone(),
                operation: entry.operation,
                status: "intent".to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        ) {
            journal_halted = true;
            results_map.insert(
                entry.item_id.clone(),
                RegistryItemResult {
                    item_id: entry.item_id.clone(),
                    operation: entry.operation,
                    stage: RegistryProgressStage::Backup,
                    status: RegistryItemStatus::BackupFailed,
                    win32_code: e.win32_code(),
                    reason_code: "journal_intent_failed".to_string(),
                    backup_id: Some(backup_id.clone()),
                    verified: false,
                    affected_keys: 0,
                    affected_values: 0,
                },
            );
            completed = completed.saturating_add(1);
            tracker.set_item_progress(completed, total);
            continue;
        }

        let mut item_result = match entry.operation {
            RegistryOperation::DeleteValue => {
                execute_single_value_tx(backend, entry, &backup_id, cancel, before_commit)
            }
            RegistryOperation::DeleteTree => {
                execute_tree_tx(backend, entry, &backup_id, cancel, before_commit)
            }
            RegistryOperation::ReportOnly => RegistryItemResult {
                item_id: entry.item_id.clone(),
                operation: entry.operation,
                stage: RegistryProgressStage::Apply,
                status: RegistryItemStatus::Protected,
                win32_code: None,
                reason_code: "report_only".to_string(),
                backup_id: Some(backup_id.clone()),
                verified: false,
                affected_keys: 0,
                affected_values: 0,
            },
        };

        if item_result.status == RegistryItemStatus::Cancelled {
            was_cancelled = true;
        }

        // MANDATORY post-commit journal update; failure halts remaining items and flags backup_id.
        if let Err(e) = append_journal_entry(
            storage,
            &JournalEntry {
                backup_id: backup_id.clone(),
                item_id: entry.item_id.clone(),
                operation: entry.operation,
                status: format!("{:?}", item_result.status),
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        ) {
            journal_halted = true;
            item_result.status = RegistryItemStatus::VerificationFailed;
            item_result.verified = false;
            item_result.win32_code = e.win32_code();
            item_result.reason_code = "post_commit_journal_failed".to_string();
            item_result.backup_id = Some(backup_id.clone());
        } else if item_result.status == RegistryItemStatus::Removed && item_result.verified {
            verified_removed = verified_removed.saturating_add(1);
        }

        results_map.insert(entry.item_id.clone(), item_result);
        completed = completed.saturating_add(1);
        tracker.set_item_progress(completed, total);
    }

    // Preserve selection order in output results.
    let results: Vec<RegistryItemResult> = selected
        .iter()
        .filter_map(|e| results_map.remove(&e.item_id))
        .collect();

    let final_state = if was_cancelled {
        RegistryProgressState::Cancelled
    } else if verified_removed == selected.len() {
        RegistryProgressState::Completed
    } else {
        RegistryProgressState::Partial
    };
    tracker.set_state_stage(final_state, RegistryProgressStage::Verify, None, None);

    PlanExecutionReport {
        results,
        backup_id: Some(backup_id),
        backup_aborted: false,
        cancelled: was_cancelled,
        verified_removed_count: verified_removed,
    }
}

fn execute_single_value_tx(
    backend: &dyn RegistryBackend,
    entry: &RegistryPlanEntry,
    backup_id: &str,
    cancel: &AtomicBool,
    before_commit: Option<&(dyn Fn(&str) + Sync)>,
) -> RegistryItemResult {
    let vname = entry.value_name.as_deref().unwrap_or("");
    let mut tx = match backend.begin_transaction("SweeperWin delete value") {
        Ok(t) => t,
        Err(e) => {
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                map_err_status(&e),
                e.code(),
                e.win32_code(),
            );
        }
    };

    // Re-read inside transaction to prevent TOCTOU.
    match tx.read_value(&entry.key, vname) {
        Ok(raw) => {
            if value_digest(raw.reg_type, &raw.bytes) != entry.expected_digest {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    RegistryItemStatus::Changed,
                    "tx_digest_mismatch",
                    None,
                );
            }
        }
        Err(RegistryError::NotFound) => {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                RegistryItemStatus::AlreadyMissing,
                "already_missing",
                None,
            );
        }
        Err(e) => {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                map_err_status(&e),
                e.code(),
                e.win32_code(),
            );
        }
    }

    if let Some(hook) = before_commit {
        hook(&entry.item_id);
    }

    if let Err(e) = tx.delete_value(&entry.key, vname) {
        let _ = tx.rollback();
        return make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Apply,
            map_err_status(&e),
            e.code(),
            e.win32_code(),
        );
    }

    if cancel.load(Ordering::Acquire) {
        let _ = tx.rollback();
        return make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Apply,
            RegistryItemStatus::Cancelled,
            "cancelled_before_commit",
            None,
        );
    }

    if let Err(e) = tx.commit() {
        return make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Apply,
            map_err_status(&e),
            e.code(),
            e.win32_code(),
        );
    }

    // Re-read outside transaction to verify explicit absence.
    match backend.read_value(&entry.key, vname) {
        Err(RegistryError::NotFound) => RegistryItemResult {
            item_id: entry.item_id.clone(),
            operation: entry.operation,
            stage: RegistryProgressStage::Verify,
            status: RegistryItemStatus::Removed,
            win32_code: None,
            reason_code: "verified_removed".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: true,
            affected_keys: 0,
            affected_values: 1,
        },
        Ok(_) => make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Verify,
            RegistryItemStatus::StillPresent,
            "still_present_after_commit",
            None,
        ),
        Err(e) => make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Verify,
            RegistryItemStatus::VerificationFailed,
            e.code(),
            e.win32_code(),
        ),
    }
}

fn execute_tree_tx(
    backend: &dyn RegistryBackend,
    entry: &RegistryPlanEntry,
    backup_id: &str,
    cancel: &AtomicBool,
    before_commit: Option<&(dyn Fn(&str) + Sync)>,
) -> RegistryItemResult {
    let Some(manifest) = &entry.tree_manifest else {
        return make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Apply,
            RegistryItemStatus::Protected,
            "missing_tree_manifest",
            None,
        );
    };

    let mut tx = match backend.begin_transaction("SweeperWin delete tree") {
        Ok(t) => t,
        Err(e) => {
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                map_err_status(&e),
                e.code(),
                e.win32_code(),
            );
        }
    };

    let mut deleted_keys = 0u64;
    let mut deleted_values = 0u64;

    // Pass 1 (read-only verification inside the SAME KTM transaction):
    // Verify class name, security descriptor, and exact value set/digests for every node
    // BEFORE issuing any mutation.
    for node in &manifest.nodes {
        if cancel.load(Ordering::Acquire) {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                RegistryItemStatus::Cancelled,
                "cancelled_in_tree_tx",
                None,
            );
        }
        let node_key = join_subkey(&entry.key, &node.rel_path);

        match tx.read_key_class(&node_key) {
            Ok(live_class) if live_class == node.class_name => {}
            Ok(_) => {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    RegistryItemStatus::Changed,
                    "tx_class_changed",
                    None,
                );
            }
            Err(e) => {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    map_err_status(&e),
                    e.code(),
                    e.win32_code(),
                );
            }
        }
        match tx.read_security_descriptor(&node_key) {
            Ok(live_sd) if live_sd == node.security_descriptor => {}
            Ok(_) => {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    RegistryItemStatus::Changed,
                    "tx_acl_changed",
                    None,
                );
            }
            Err(e) => {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    map_err_status(&e),
                    e.code(),
                    e.win32_code(),
                );
            }
        }

        let live_vals = match tx.enum_values(&node_key, cancel) {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    map_err_status(&e),
                    e.code(),
                    e.win32_code(),
                );
            }
        };
        if live_vals.len() != node.values.len() {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                RegistryItemStatus::Changed,
                "concurrent_value_change",
                None,
            );
        }

        for val in &node.values {
            let Some(live) = live_vals.iter().find(|lv| lv.name_utf16 == val.name_utf16) else {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    RegistryItemStatus::Changed,
                    "missing_manifest_value",
                    None,
                );
            };
            if value_digest(live.reg_type, &live.bytes) != value_digest(val.reg_type, &val.bytes) {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    RegistryItemStatus::Changed,
                    "manifest_value_digest_mismatch",
                    None,
                );
            }
        }
    }

    // Test hook placed strictly between the last verification read and mutations/commit.
    if let Some(hook) = before_commit {
        hook(&entry.item_id);
    }

    // Pass 2 (mutations inside the SAME KTM transaction): delete leaves first, root last.
    for node in manifest.nodes.iter().rev() {
        if cancel.load(Ordering::Acquire) {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                RegistryItemStatus::Cancelled,
                "cancelled_in_tree_tx",
                None,
            );
        }
        let node_key = join_subkey(&entry.key, &node.rel_path);

        for val in &node.values {
            if let Err(e) = tx.delete_value(&node_key, &val.name) {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    map_err_status(&e),
                    e.code(),
                    e.win32_code(),
                );
            }
            deleted_values = deleted_values.saturating_add(1);
        }

        // Confirm no unexpected child keys remain before deleting empty leaf.
        let remaining_children = match tx.enum_subkeys(&node_key, cancel) {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.rollback();
                return make_err_result(
                    entry,
                    backup_id,
                    RegistryProgressStage::Apply,
                    map_err_status(&e),
                    e.code(),
                    e.win32_code(),
                );
            }
        };
        if !remaining_children.is_empty() {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                RegistryItemStatus::Changed,
                "unexpected_child_key",
                None,
            );
        }

        if let Err(e) = tx.delete_empty_key(&node_key, cancel) {
            let _ = tx.rollback();
            return make_err_result(
                entry,
                backup_id,
                RegistryProgressStage::Apply,
                map_err_status(&e),
                e.code(),
                e.win32_code(),
            );
        }
        deleted_keys = deleted_keys.saturating_add(1);
    }

    if cancel.load(Ordering::Acquire) {
        let _ = tx.rollback();
        return make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Apply,
            RegistryItemStatus::Cancelled,
            "cancelled_before_commit",
            None,
        );
    }

    if let Err(e) = tx.commit() {
        return make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Apply,
            map_err_status(&e),
            e.code(),
            e.win32_code(),
        );
    }

    match backend.key_exists(&entry.key) {
        Ok(false) => RegistryItemResult {
            item_id: entry.item_id.clone(),
            operation: entry.operation,
            stage: RegistryProgressStage::Verify,
            status: RegistryItemStatus::Removed,
            win32_code: None,
            reason_code: "verified_removed".to_string(),
            backup_id: Some(backup_id.to_string()),
            verified: true,
            affected_keys: deleted_keys,
            affected_values: deleted_values,
        },
        Ok(true) => make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Verify,
            RegistryItemStatus::StillPresent,
            "still_present_after_commit",
            None,
        ),
        Err(e) => make_err_result(
            entry,
            backup_id,
            RegistryProgressStage::Verify,
            RegistryItemStatus::VerificationFailed,
            e.code(),
            e.win32_code(),
        ),
    }
}

pub fn join_subkey(root: &RegKeyId, rel_path: &str) -> RegKeyId {
    if rel_path.is_empty() {
        return root.clone();
    }
    let subkey = if root.subkey.is_empty() {
        rel_path.to_string()
    } else {
        format!(r"{}\{rel_path}", root.subkey)
    };
    let mut subkey_utf16 = root.subkey_utf16.clone();
    for seg in rel_path.split('\\').filter(|s| !s.is_empty()) {
        subkey_utf16.push(seg.encode_utf16().collect());
    }
    RegKeyId {
        hive: root.hive,
        sid: root.sid.clone(),
        view: root.view,
        access_view: root.access_view,
        subkey,
        subkey_utf16,
    }
}

pub fn parent_of_key(key: &RegKeyId) -> Option<RegKeyId> {
    let (parent_sub, _) = key.subkey.rsplit_once('\\')?;
    let mut utf16 = key.subkey_utf16.clone();
    utf16.pop();
    Some(RegKeyId {
        hive: key.hive,
        sid: key.sid.clone(),
        view: key.view,
        access_view: key.access_view,
        subkey: parent_sub.to_string(),
        subkey_utf16: utf16,
    })
}

fn map_err_status(e: &RegistryError) -> RegistryItemStatus {
    match e {
        RegistryError::NotFound => RegistryItemStatus::AlreadyMissing,
        RegistryError::AccessDenied(_) => RegistryItemStatus::AccessDenied,
        RegistryError::Locked(_) => RegistryItemStatus::Locked,
        RegistryError::Changed => RegistryItemStatus::Changed,
        RegistryError::Symlink => RegistryItemStatus::Protected,
        RegistryError::Unsupported(_) => RegistryItemStatus::Unsupported,
        RegistryError::Cancelled => RegistryItemStatus::Cancelled,
        _ => RegistryItemStatus::Failed,
    }
}

fn make_err_result(
    entry: &RegistryPlanEntry,
    backup_id: &str,
    stage: RegistryProgressStage,
    status: RegistryItemStatus,
    reason_code: &str,
    win32_code: Option<u32>,
) -> RegistryItemResult {
    RegistryItemResult {
        item_id: entry.item_id.clone(),
        operation: entry.operation,
        stage,
        status,
        win32_code,
        reason_code: reason_code.to_string(),
        backup_id: Some(backup_id.to_string()),
        verified: matches!(status, RegistryItemStatus::AlreadyMissing),
        affected_keys: 0,
        affected_values: 0,
    }
}

fn all_status_report_aborted(
    selected_item_ids: &[String],
    plan: &RegistryPlan,
    stage: RegistryProgressStage,
    status: RegistryItemStatus,
    reason_code: &str,
) -> PlanExecutionReport {
    let mut r = all_status_report(selected_item_ids, plan, stage, status, reason_code);
    r.backup_aborted = true;
    r
}

fn all_status_report(
    selected_item_ids: &[String],
    plan: &RegistryPlan,
    stage: RegistryProgressStage,
    status: RegistryItemStatus,
    reason_code: &str,
) -> PlanExecutionReport {
    let results = selected_item_ids
        .iter()
        .map(|id| RegistryItemResult {
            item_id: id.clone(),
            operation: plan
                .entries
                .get(id)
                .map(|e| e.operation)
                .unwrap_or(RegistryOperation::ReportOnly),
            stage,
            status,
            win32_code: None,
            reason_code: reason_code.to_string(),
            backup_id: None,
            verified: false,
            affected_keys: 0,
            affected_values: 0,
        })
        .collect();
    PlanExecutionReport {
        results,
        backup_id: None,
        backup_aborted: false,
        cancelled: matches!(status, RegistryItemStatus::Cancelled),
        verified_removed_count: 0,
    }
}
