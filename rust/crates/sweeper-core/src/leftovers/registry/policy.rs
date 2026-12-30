//! Unified Registry Write Policy (SPEC §3).
//!
//! Single evaluation function used across discovery, selection, backup, final
//! verification, and restore. Default decision is ALWAYS `ReportOnly`.
//! Raw IPC strings, display text, user approval, or elevation can never bypass a veto.

use super::{RegistryOperation, TreeManifest};
use crate::leftovers::{Hive, LeftoverConfidence, RegKeyId};

#[derive(Debug, Clone)]
pub struct PolicyContext<'a> {
    pub current_user_sid: Option<&'a str>,
    pub pre_uninstall_verified: bool,
    pub pre_uninstall_registration: Option<&'a RegKeyId>,
    pub inventory_complete: bool,
    pub has_active_conflict: bool,
    pub has_shared_client: bool,
    pub is_reinstalled: bool,
    pub is_msi_product: bool,
    pub is_system_component: bool,
    pub is_protected_launcher: bool,
    pub program_publisher: &'a str,
    pub program_name: &'a str,
    pub target_has_direct_65_evidence: bool,
    pub independent_family_count: usize,
    pub score: u8,
    pub confidence: LeftoverConfidence,
    pub ownership_scope_complete: bool,
    /// True if value belongs exclusively to this program (not shared MULTI_SZ/PATH/arg list).
    pub value_is_exclusive_single_owner: bool,
    /// True if value is a Run/RunOnce direct command matching exactly one owned executable.
    pub is_direct_single_program_command: bool,
    /// True only when the target key is a verified dedicated product root (not a shared/vendor/sibling branch).
    pub product_root_verified: bool,
    /// For `DeleteTree`, true only if every child/value/metadata is completely accounted for
    /// and free of unknown children, foreign refs, user docs, secrets, or symlinks.
    pub tree_manifest: Option<&'a TreeManifest>,
    pub tree_has_foreign_or_unknown_child: bool,
    pub tree_has_sensitive_or_user_data: bool,
    /// Independent proof that the app's uninstall registration no longer belongs to an active product.
    pub uninstall_absence_proven: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub operation: RegistryOperation,
    pub selectable: bool,
    pub reason_code: &'static str,
}

impl PolicyDecision {
    fn report_only(reason_code: &'static str) -> Self {
        Self {
            operation: RegistryOperation::ReportOnly,
            selectable: false,
            reason_code,
        }
    }

    fn allow(operation: RegistryOperation, reason_code: &'static str) -> Self {
        Self {
            operation,
            selectable: true,
            reason_code,
        }
    }
}

/// Evaluates whether a target registry key or value may be written.
///
/// Enforces the exact SPEC §3 matrix:
/// - Default is `ReportOnly`.
/// - Other user SIDs are strictly read-only.
/// - Double-WOW (`WOW6432Node` inside `subkey`) or malformed segments are vetoed.
/// - Under `Microsoft`, ONLY the two narrow third-party exceptions are allowed:
///   1. Exact `Software\Microsoft\Windows\CurrentVersion\Run` or `RunOnce` -> named value (`DeleteValue`).
///   2. Exact `Software\Microsoft\Windows\CurrentVersion\Uninstall\<id>` -> matching pre-uninstall
///      non-MSI, non-system-component subtree (`DeleteTree`).
/// - Under `Software\<vendor>\<product>` or `Software\<product>` (never vendor-only or generic single segment):
///   exclusive value (including default `""`) or approved `DeleteTree`.
/// - All other targets are `ReportOnly` regardless of score.
pub fn evaluate_registry_policy(
    key: &RegKeyId,
    value_name: Option<&str>,
    requested_op: RegistryOperation,
    ctx: &PolicyContext<'_>,
) -> PolicyDecision {
    // Never write for unapproved/unknown operations.
    if requested_op == RegistryOperation::ReportOnly {
        return PolicyDecision::report_only("report_only_default");
    }

    // 1. Validate hive & SID ownership (other profiles are strictly read-only).
    match key.hive {
        Hive::Hkcu | Hive::Hklm => {}
        Hive::Hku => {
            let Some(sid) = key.sid.as_deref() else {
                return PolicyDecision::report_only("missing_sid");
            };
            let upper = sid.to_ascii_uppercase();
            if upper.ends_with("_CLASSES")
                || upper == ".DEFAULT"
                || upper == "S-1-5-18"
                || upper == "S-1-5-19"
                || upper == "S-1-5-20"
            {
                return PolicyDecision::report_only("protected_hive_or_classes");
            }
            match ctx.current_user_sid {
                Some(cur) if cur.eq_ignore_ascii_case(sid) => {}
                _ => return PolicyDecision::report_only("other_user_profile_readonly"),
            }
        }
    }

    // 2. Reject empty, double-WOW, or malformed paths.
    let norm = key
        .subkey
        .trim()
        .trim_matches('\\')
        .replace('/', "\\")
        .to_ascii_lowercase();
    if norm.is_empty() || norm.contains('\0') || norm.contains("..") || norm.contains("wow6432node")
    {
        return PolicyDecision::report_only("invalid_or_double_wow_path");
    }

    let segments: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return PolicyDecision::report_only("hive_root_protected");
    }

    // 3. Global write-eligibility gate (SPEC §2 correlation & decision).
    if ctx.is_protected_launcher {
        return PolicyDecision::report_only("protected_launcher");
    }
    let display_for_guard = match value_name {
        Some("") => format!("{}::(Varsayılan)", key.display_path()),
        Some(vn) => format!("{}::{vn}", key.display_path()),
        None => key.display_path(),
    };
    if crate::programs::is_protected_launcher_registry_path(
        &display_for_guard,
        ctx.program_name,
        "",
    ) {
        return PolicyDecision::report_only("protected_launcher_registry");
    }
    if !ctx.pre_uninstall_verified {
        return PolicyDecision::report_only("unverified_identity");
    }
    if !ctx.inventory_complete {
        return PolicyDecision::report_only("incomplete_inventory");
    }
    if ctx.has_active_conflict {
        return PolicyDecision::report_only("active_program_conflict");
    }
    if ctx.has_shared_client {
        return PolicyDecision::report_only("shared_component_client");
    }
    if ctx.is_reinstalled {
        return PolicyDecision::report_only("program_reinstalled");
    }
    if !ctx.ownership_scope_complete {
        return PolicyDecision::report_only("incomplete_ownership_scope");
    }
    if ctx.confidence != LeftoverConfidence::Certain || ctx.score < 90 {
        return PolicyDecision::report_only("insufficient_confidence");
    }
    if ctx.independent_family_count < 2 || !ctx.target_has_direct_65_evidence {
        return PolicyDecision::report_only("insufficient_evidence_families");
    }

    // Never allow deleting Microsoft/Windows publisher objects.
    if is_protected_publisher_name(ctx.program_publisher) {
        return PolicyDecision::report_only("protected_publisher");
    }

    // 4. Hard-protected prefixes outside the two narrow Microsoft exceptions.
    if is_always_protected_prefix(&norm) {
        return PolicyDecision::report_only("protected_system_branch");
    }

    // 5. Evaluate exact SPEC §3 matrix rows:

    // Row A: Exact `Software\Microsoft\Windows\CurrentVersion\Run` or `RunOnce`
    let is_exact_run = norm == "software\\microsoft\\windows\\currentversion\\run"
        || norm == "software\\microsoft\\windows\\currentversion\\runonce";
    if is_exact_run {
        if requested_op != RegistryOperation::DeleteValue {
            return PolicyDecision::report_only("shared_run_key_tree_denied");
        }
        let Some(vname) = value_name else {
            return PolicyDecision::report_only("shared_run_key_requires_value");
        };
        if vname.is_empty() {
            // Default unnamed value on shared Run key is never deletable.
            return PolicyDecision::report_only("shared_key_default_value_denied");
        }
        if !ctx.is_direct_single_program_command || !ctx.value_is_exclusive_single_owner {
            return PolicyDecision::report_only("run_value_not_single_owned");
        }
        return PolicyDecision::allow(RegistryOperation::DeleteValue, "allowed_run_value");
    }

    // Row B: Exact `Software\Microsoft\Windows\CurrentVersion\Uninstall\<id>`
    if let Some(id_seg) =
        norm.strip_prefix("software\\microsoft\\windows\\currentversion\\uninstall\\")
    {
        // Must be a direct single child key under Uninstall.
        if id_seg.is_empty() || id_seg.contains('\\') {
            return PolicyDecision::report_only("uninstall_nested_or_root_denied");
        }
        if ctx.is_msi_product || ctx.is_system_component {
            return PolicyDecision::report_only("msi_or_system_component_denied");
        }
        if !ctx.uninstall_absence_proven {
            return PolicyDecision::report_only("uninstall_absence_not_proven");
        }
        // Must match the exact pre-uninstall registration key.
        let matches_pre = ctx.pre_uninstall_registration.as_ref().is_some_and(|reg| {
            reg.view == key.view
                && reg.subkey.trim_matches('\\').eq_ignore_ascii_case(&norm)
                && match (reg.hive, key.hive) {
                    (Hive::Hklm, Hive::Hklm) => true,
                    (Hive::Hkcu, Hive::Hkcu) => true,
                    (Hive::Hku, Hive::Hku) => reg.sid == key.sid,
                    (Hive::Hkcu, Hive::Hku) | (Hive::Hku, Hive::Hkcu) => true,
                    _ => false,
                }
        });
        if !matches_pre {
            return PolicyDecision::report_only("uninstall_registration_mismatch");
        }
        if requested_op != RegistryOperation::DeleteTree {
            return PolicyDecision::report_only("uninstall_requires_tree_op");
        }
        if let Some(veto) = veto_tree_manifest(ctx) {
            return PolicyDecision::report_only(veto);
        }
        return PolicyDecision::allow(RegistryOperation::DeleteTree, "allowed_uninstall_subtree");
    }

    // Any other path under `Software\Microsoft` or `Software\Classes` is strictly report-only.
    // (Shared cache / general settings allowlist has no entries beyond Run/RunOnce in v1.)
    if norm == "software\\microsoft"
        || norm.starts_with("software\\microsoft\\")
        || norm == "software\\classes"
        || norm.starts_with("software\\classes\\")
    {
        return PolicyDecision::report_only("microsoft_or_classes_protected");
    }

    // Row C: Dedicated product namespace `Software\<vendor>\<product>` or `Software\<product>`
    if segments.first() == Some(&"software") && segments.len() >= 2 {
        let seg1 = segments.get(1).copied().unwrap_or("");
        // Reject bare vendor root or generic single-segment names.
        if is_generic_or_protected_root_segment(seg1) {
            return PolicyDecision::report_only("protected_vendor_or_generic_root");
        }
        let target_leaf = segments.last().copied().unwrap_or("");
        let norm_prog = ctx.program_name.trim().to_ascii_lowercase();
        let norm_pub = ctx.program_publisher.trim().to_ascii_lowercase();

        // Enforce strict vendor+product root ownership for BOTH DeleteValue and DeleteTree.
        if !ctx.product_root_verified {
            return PolicyDecision::report_only("product_root_not_verified");
        }
        // Reject if ANY segment below `Software\` is generic/protected/shared (blocks `Software\Sync\Profiles`).
        for seg in &segments[1..] {
            if is_generic_or_protected_root_segment(seg) || is_shared_branch_segment(seg) {
                return PolicyDecision::report_only("generic_or_shared_branch_denied");
            }
        }
        if segments.len() == 2 {
            // `Software\<product>` — must explicitly match program name, never bare vendor name.
            if (!norm_pub.is_empty() && seg1.eq_ignore_ascii_case(&norm_pub))
                || norm_prog.is_empty()
                || !seg1.eq_ignore_ascii_case(&norm_prog)
            {
                return PolicyDecision::report_only("vendor_or_product_mismatch");
            }
        } else {
            // `Software\<vendor>\<product>...`: require publisher + product match when publisher is known.
            let seg2 = segments.get(2).copied().unwrap_or("");
            let vendor_matches = !norm_pub.is_empty() && seg1.eq_ignore_ascii_case(&norm_pub);
            let direct_product_ns = norm_pub.is_empty()
                && !norm_prog.is_empty()
                && seg1.eq_ignore_ascii_case(&norm_prog);
            if vendor_matches {
                if norm_prog.is_empty() || !seg2.eq_ignore_ascii_case(&norm_prog) {
                    return PolicyDecision::report_only("shared_or_sibling_branch_denied");
                }
            } else if !direct_product_ns {
                return PolicyDecision::report_only("foreign_vendor_denied");
            }
        }

        match requested_op {
            RegistryOperation::DeleteValue => {
                if value_name.is_none() || !ctx.value_is_exclusive_single_owner {
                    return PolicyDecision::report_only("value_not_exclusive");
                }
                return PolicyDecision::allow(
                    RegistryOperation::DeleteValue,
                    "allowed_product_value",
                );
            }
            RegistryOperation::DeleteTree => {
                if value_name.is_some() {
                    return PolicyDecision::report_only("tree_op_with_value_name");
                }
                // Reject generic/shared branch names (App, Sync, Core, Update, Shared, etc.)
                if is_generic_or_protected_root_segment(target_leaf)
                    || is_shared_branch_segment(target_leaf)
                {
                    return PolicyDecision::report_only("generic_or_shared_branch_denied");
                }
                if let Some(veto) = veto_tree_manifest(ctx) {
                    return PolicyDecision::report_only(veto);
                }
                return PolicyDecision::allow(
                    RegistryOperation::DeleteTree,
                    "allowed_product_tree",
                );
            }
            RegistryOperation::ReportOnly => {
                return PolicyDecision::report_only("report_only_default");
            }
        }
    }

    // Row D: Everything else -> ReportOnly
    PolicyDecision::report_only("outside_allowlist")
}

fn veto_tree_manifest(ctx: &PolicyContext<'_>) -> Option<&'static str> {
    let Some(manifest) = ctx.tree_manifest else {
        return Some("missing_tree_manifest");
    };
    if !manifest.complete {
        return Some("incomplete_tree_manifest");
    }
    if manifest.has_symlink {
        return Some("tree_contains_symlink");
    }
    if manifest.has_unknown_type {
        return Some("tree_contains_unknown_type");
    }
    if ctx.tree_has_foreign_or_unknown_child {
        return Some("tree_has_foreign_or_unknown_child");
    }
    if ctx.tree_has_sensitive_or_user_data {
        return Some("tree_has_sensitive_or_user_data");
    }
    None
}

fn is_always_protected_prefix(norm: &str) -> bool {
    const PROTECTED: &[&str] = &[
        "sam",
        "security",
        "hardware",
        "bcd",
        "system",
        "software\\policies",
        "software\\classes",
        "software\\microsoft\\windows nt\\currentversion\\winlogon",
        "software\\microsoft\\windows\\currentversion\\policies",
        "software\\microsoft\\windows\\currentversion\\installer",
        "software\\microsoft\\windows\\currentversion\\shareddlls",
        "software\\microsoft\\windows\\currentversion\\runservices",
        "software\\microsoft\\windows\\currentversion\\app paths",
        "software\\microsoft\\windows\\currentversion\\explorer\\fileexts",
        "software\\microsoft\\windows nt\\currentversion\\appcompatflags",
        "software\\registeredapplications",
        "software\\clients",
        "environment",
    ];
    for p in PROTECTED {
        if norm == *p || norm.starts_with(&format!("{p}\\")) {
            return true;
        }
    }
    norm.contains("\\userchoice") || norm.ends_with("userchoice")
}

fn is_protected_publisher_name(publisher: &str) -> bool {
    let low = publisher.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "microsoft" | "microsoft corporation" | "windows"
    )
}

fn is_generic_or_protected_root_segment(seg: &str) -> bool {
    let low = seg.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "" | "microsoft"
            | "windows"
            | "classes"
            | "policies"
            | "clients"
            | "registeredapplications"
            | "mozilla"
            | "google"
            | "adobe"
            | "apple"
            | "intel"
            | "nvidia"
            | "amd"
            | "valve"
            | "steam"
            | "oracle"
            | "meta"
            | "software"
            | "settings"
            | "config"
            | "data"
            | "cache"
            | "temp"
            | "common"
            | "shared"
            | "app"
            | "apps"
            | "bin"
    )
}

pub fn is_shared_branch_segment(seg: &str) -> bool {
    let low = seg.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "shared"
            | "common"
            | "sync"
            | "core"
            | "update"
            | "updater"
            | "launcher"
            | "runtime"
            | "redist"
            | "sdk"
            | "service"
            | "services"
            | "helper"
            | "client"
            | "components"
            | "plugins"
            | "extensions"
            | "telemetry"
            | "crashreporter"
            | "profiles"
            | "profile"
            | "users"
            | "default"
            | "global"
    )
}
