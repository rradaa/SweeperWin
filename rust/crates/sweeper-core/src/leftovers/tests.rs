//! SPEC §5 deterministic unit tests covering scoring, verdicts, path safety,
//! associations, firewall matching, identity V2 lifecycle, merge invariants,
//! and cancellation/timeout behavior.

#![allow(clippy::expect_used)]

use super::*;
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

#[test]
fn scoring_and_verdict_boundaries_match_spec() {
    // Direct alone = 65
    assert_eq!(policy::compute_score(&[Signal::Direct]), 65);
    // Direct + PreExisting = 95
    assert_eq!(
        policy::compute_score(&[Signal::Direct, Signal::PreExisting]),
        95
    );
    // Direct + PreExisting + ExactName = 100 (capped)
    assert_eq!(
        policy::compute_score(&[Signal::Direct, Signal::PreExisting, Signal::ExactName]),
        100
    );
    // ExactName and Token mutually exclusive (ExactName wins)
    assert_eq!(
        policy::compute_score(&[Signal::ExactName, Signal::Token]),
        12
    );
    // Duplicate signals count once
    assert_eq!(
        policy::compute_score(&[Signal::Direct, Signal::Direct, Signal::Publisher]),
        73
    );

    let empty = BTreeSet::new();
    // Rule 1: protected / excluded / shared / unsafe / conflict -> Suppress
    for risk in [
        Risk::Protected,
        Risk::Excluded,
        Risk::Shared,
        Risk::UnsafePath,
        Risk::Conflict,
    ] {
        let mut r = BTreeSet::new();
        r.insert(risk);
        let v =
            policy::compute_verdict(&[Signal::Direct, Signal::PreExisting], &r, true, true, true);
        assert_eq!(v.action, Action::Suppress);
    }

    // Rule 2: missing proof stamp on allowlisted item caps at 59 (Review)
    let v_no_proof = policy::compute_verdict(
        &[Signal::Direct, Signal::PreExisting],
        &empty,
        true,
        false,
        false,
    );
    assert!(v_no_proof.score <= 59);
    assert_eq!(v_no_proof.confidence, LeftoverConfidence::Review);
    assert_eq!(v_no_proof.action, Action::ReportOnly);

    // Rule 2: missing Direct caps at 59 (Review)
    let v_no_direct = policy::compute_verdict(
        &[Signal::PreExisting, Signal::ExactName],
        &empty,
        true,
        true,
        false,
    );
    assert!(v_no_direct.score <= 59);
    assert_eq!(v_no_direct.confidence, LeftoverConfidence::Review);

    // Rule 3: Direct without PreExisting caps at 94 (Probable, ReportOnly)
    let v_prob = policy::compute_verdict(
        &[Signal::Direct, Signal::ExactName],
        &empty,
        true,
        true,
        false,
    );
    assert!(v_prob.score <= 94);
    assert_eq!(v_prob.confidence, LeftoverConfidence::Probable);
    assert_eq!(v_prob.action, Action::ReportOnly);

    // Rule 4: Direct + PreExisting + riskless + proof + allowlist -> Certain (Manual or Default)
    let v_man = policy::compute_verdict(
        &[Signal::Direct, Signal::PreExisting],
        &empty,
        true,
        true,
        false,
    );
    assert!((95..=100).contains(&v_man.score));
    assert_eq!(v_man.confidence, LeftoverConfidence::Certain);
    assert_eq!(v_man.action, Action::Manual);

    let v_def = policy::compute_verdict(
        &[Signal::Direct, Signal::PreExisting],
        &empty,
        true,
        true,
        true,
    );
    assert_eq!(v_def.action, Action::Default);

    // Publisher-only / token-only suppressed
    assert_eq!(
        policy::compute_verdict(&[Signal::Publisher], &empty, false, false, false).action,
        Action::Suppress
    );
    assert_eq!(
        policy::compute_verdict(&[Signal::Token], &empty, false, false, false).action,
        Action::Suppress
    );
}

#[test]
fn unsafe_paths_and_indirect_commands_are_rejected() {
    use crate::security::{parse_direct_exe_command, validate_safe_target_path, PathRejectReason};
    assert_eq!(validate_safe_target_path(""), Err(PathRejectReason::Empty));
    assert_eq!(
        validate_safe_target_path(r"relative\app.exe"),
        Err(PathRejectReason::Relative)
    );
    assert_eq!(
        validate_safe_target_path(r"\\server\share\app.exe"),
        Err(PathRejectReason::UncOrNetwork)
    );
    assert_eq!(
        validate_safe_target_path(r"\\.\PhysicalDrive0"),
        Err(PathRejectReason::DevicePath)
    );
    assert_eq!(
        validate_safe_target_path(r"C:\Apps\Foo\..\Bar\app.exe"),
        Err(PathRejectReason::Traversal)
    );
    assert_eq!(
        validate_safe_target_path(r"%APPDATA%\Acme\app.exe"),
        Err(PathRejectReason::UnexpandedEnvVar)
    );
    assert_eq!(
        validate_safe_target_path(r"C:\PROGRA~1\Acme\app.exe"),
        Err(PathRejectReason::AmbiguousShortName)
    );
    assert_eq!(
        validate_safe_target_path(r"C:\Apps\Acme\file.txt "),
        Err(PathRejectReason::TrailingDotOrSpace)
    );
    #[cfg(windows)]
    {
        assert_eq!(
            validate_safe_target_path(r"C:relative\app.exe"),
            Err(PathRejectReason::DriveRelative)
        );
        assert_eq!(
            validate_safe_target_path(r"C:\Apps\Acme\file.txt:hidden"),
            Err(PathRejectReason::AlternateDataStream)
        );
    }

    // Indirect / shared / unquoted ambiguous commands
    assert!(parse_direct_exe_command(r#"cmd /c "C:\Apps\Acme\app.exe""#).is_none());
    assert!(parse_direct_exe_command(r#"powershell -File C:\Apps\Acme\run.ps1"#).is_none());
    assert!(parse_direct_exe_command(r#"rundll32.exe C:\Apps\Acme\mod.dll,Entry"#).is_none());
    assert!(parse_direct_exe_command(r#"msiexec /x {GUID}"#).is_none());
    assert!(parse_direct_exe_command(r#"C:\Program Files\Acme\app.exe /silent"#).is_none());
    assert!(parse_direct_exe_command(r#""C:\Program Files\Acme\app.exe" /silent"#).is_some());
}

#[test]
fn component_boundary_prevents_app_matching_app2() {
    use crate::security::paths_share_component_boundary;
    assert!(!paths_share_component_boundary(
        Path::new(r"C:\Apps\Acme"),
        Path::new(r"C:\Apps\Acme2\bin"),
        false
    ));
    assert!(paths_share_component_boundary(
        Path::new(r"C:\Apps\Acme"),
        Path::new(r"C:\Apps\Acme\bin"),
        false
    ));
    assert!(!paths_share_component_boundary(
        Path::new(r"C:\Apps\Acme"),
        Path::new(r"C:\Apps\acme\bin"),
        true
    ));
}

#[test]
fn associations_chain_guards_cycles_missing_and_shared_handlers() {
    let reg_apps = vec![
        ("AcmeApp".into(), r"Software\Acme\Capabilities".into()),
        ("Missing".into(), r"Software\NoCap".into()),
    ];
    let mut caps = HashMap::new();
    caps.insert(
        r"Software\Acme\Capabilities".into(),
        vec![
            (".acm".into(), "Acme.Doc".into()),
            (".acm2".into(), "Acme.Doc".into()), // duplicate ProgID (cycle/repeat guard)
            (".bad".into(), "Missing.ProgId".into()),
            (".shared".into(), "Shared.Cmd".into()),
            (".other".into(), "Other.App".into()),
        ],
    );
    let mut cmds = HashMap::new();
    cmds.insert("Acme.Doc".into(), r#""C:\Apps\Acme\acme.exe" "%1""#.into());
    cmds.insert(
        "Shared.Cmd".into(),
        r#"cmd /c "C:\Apps\Acme\acme.exe""#.into(),
    );
    cmds.insert(
        "Other.App".into(),
        r#""C:\Apps\AcmePro\acme.exe" "%1""#.into(),
    );
    let owned = vec![r"C:\Apps\Acme\acme.exe".into()];
    let resolved = associations::resolve_chain_from_map(&reg_apps, &caps, &cmds, &owned);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].1, ".acm");
    assert_eq!(resolved[0].2, "Acme.Doc");
}

#[test]
fn firewall_matcher_skips_duplicates_and_requires_exact_exe_path() {
    let rules = vec![
        (
            "unique-rule-1".into(),
            r"v2.31|Action=Allow|App=C:\Apps\Acme\acme.exe|Name=Acme|".into(),
        ),
        (
            "dup-rule".into(),
            r"v2.31|Action=Allow|App=C:\Apps\Acme\acme.exe|Name=Acme|".into(),
        ),
        (
            "dup-rule".into(),
            r"v2.31|Action=Allow|App=C:\Apps\Acme\acme.exe|Name=Acme|".into(),
        ),
        (
            "other-exe".into(),
            r"v2.31|Action=Allow|App=C:\Apps\Other\acme.exe|Name=Acme|".into(),
        ),
    ];
    let owned = vec![r"C:\Apps\Acme\acme.exe".into()];
    let matched = firewall::match_firewall_rules("PersistentStore", &rules, &owned);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].1, "unique-rule-1");
}

#[test]
fn conflicts_distinguishes_complete_empty_inventory_from_unavailable() {
    let id = identity::Identity {
        program: InstalledProgram {
            id: "acme-1".into(),
            name: "Acme".into(),
            kind: "desktop".into(),
            ..Default::default()
        },
        snapshot: identity::Snapshot {
            version: 2,
            ..Default::default()
        },
        root: String::new(),
        created: Instant::now(),
        root_inferred: false,
    };
    assert!(!identity::conflicts_with_coverage(
        &id,
        &[],
        Coverage::Complete
    ));
    assert!(identity::conflicts_with_coverage(
        &id,
        &[],
        Coverage::Unavailable
    ));
    assert!(identity::conflicts_with_coverage(
        &id,
        &[],
        Coverage::Partial
    ));
    assert!(identity::conflicts_with_coverage(
        &id,
        &[],
        Coverage::Cancelled
    ));
}

#[test]
fn protected_registry_write_blocks_sensitive_trees() {
    use crate::security::is_protected_registry_write_subkey;
    assert!(is_protected_registry_write_subkey(r"SAM\Domains"));
    assert!(is_protected_registry_write_subkey(r"SECURITY\Policy"));
    assert!(is_protected_registry_write_subkey(
        r"SYSTEM\CurrentControlSet"
    ));
    assert!(is_protected_registry_write_subkey(
        r"SOFTWARE\Policies\Microsoft"
    ));
    assert!(is_protected_registry_write_subkey(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData"
    ));
    assert!(is_protected_registry_write_subkey(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.pdf\UserChoice"
    ));
    assert!(!is_protected_registry_write_subkey(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    ));
}

#[test]
fn job_timeout_and_cancel_are_fast_and_isolated() {
    let j = Job::with_limits(Duration::from_millis(5), 1_000);
    std::thread::sleep(Duration::from_millis(15));
    assert!(!j.step_for(Provider::Registry));
    let cov = j.coverage();
    assert_eq!(cov[0].coverage, Coverage::Partial);
    assert!(cov[0].issues.contains(&Issue::Timeout));

    let a = Job::for_level(LeftoverScanLevel::Safe);
    let b = Job::for_level(LeftoverScanLevel::Safe);
    a.cancel();
    assert!(!a.step_for(Provider::Files));
    assert!(b.step_for(Provider::Files));
}

#[test]
fn lnk_validator_rejects_arguments_and_network_targets() {
    // Plain local target without args
    let target = b"C:\\Apps\\Acme\\acme.exe\0";
    let off = 28 + target.len() as u32;
    let mut ok = vec![0u8; 76];
    ok[0] = 76;
    ok[20] = 2; // HAS_LINK_INFO
    for n in [off + 1, 28, 1, 0, 28, 0, off] {
        ok.extend_from_slice(&n.to_le_bytes());
    }
    ok.extend_from_slice(target);
    ok.push(0);
    assert!(is_plain_local_lnk_bytes(&ok));

    // With HAS_ARGUMENTS flag -> rejected
    let mut with_args = ok.clone();
    with_args[20] |= 0x20;
    assert!(!is_plain_local_lnk_bytes(&with_args));

    // With network flag in LinkInfo -> rejected
    let mut net = ok;
    net[76 + 8] = 0x03; // VolumeIDAndLocalBasePath | CommonNetworkRelativeLink
    assert!(!is_plain_local_lnk_bytes(&net));
}

// REVIEW #1: Post-uninstall LNK and Run value without snapshot.before baseline
// must NOT be selectable or default-selected.
#[cfg(windows)]
#[test]
fn post_uninstall_lnk_and_run_without_baseline_stay_report_only() -> std::io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("AcmeApp");
    let lnk = tmp.path().join("Acme.lnk");
    let exe = root.join("acme.exe");
    let target_bytes = format!("{}\0", exe.display());
    let off = 28 + target_bytes.len() as u32;
    let mut bytes = vec![0u8; 76];
    bytes[0] = 76;
    bytes[20] = 2;
    for n in [off + 1, 28, 1, 0, 28, 0, off] {
        bytes.extend_from_slice(&n.to_le_bytes());
    }
    bytes.extend_from_slice(target_bytes.as_bytes());
    bytes.push(0);
    std::fs::write(&lnk, &bytes)?;

    let id = identity::Identity {
        program: InstalledProgram {
            id: "acme-1".into(),
            name: "AcmeApp".into(),
            kind: "desktop".into(),
            install_location: root.to_string_lossy().into_owned(),
            publisher: "AcmeVendor".into(),
            ..Default::default()
        },
        snapshot: identity::Snapshot {
            version: 2,
            operation: "op-review-1".into(),
            executables: vec![exe.to_string_lossy().to_lowercase()],
            before: Vec::new(), // deliberately NO pre-uninstall baseline
            ..Default::default()
        },
        root: root.to_string_lossy().into_owned(),
        created: Instant::now(),
        root_inferred: false,
    };

    let mut items = vec![
        LeftoverItem {
            decision: Decision::default(),
            id: "lnk-new".into(),
            category: LeftoverCategory::Shortcut,
            kind: "lnk_file".into(),
            path: lnk.to_string_lossy().into_owned(),
            size_bytes: bytes.len() as u64,
            confidence: LeftoverConfidence::Probable,
            score: 80,
            selected_by_default: false,
            reason: "LNK".into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
            registry: None,
        },
        LeftoverItem {
            decision: Decision::from_source(policy::Source::Command(format!(
                r#""{}""#,
                exe.display()
            ))),
            id: "run-new".into(),
            category: LeftoverCategory::Registry,
            kind: "registry_value".into(),
            path: r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run::AcmeNew".into(),
            size_bytes: 0,
            confidence: LeftoverConfidence::Probable,
            score: 80,
            selected_by_default: false,
            reason: "Run".into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
            registry: None,
        },
    ];

    policy::apply(&mut items, Some(&id), &Job::default());
    for it in &items {
        assert!(
            !it.decision.selectable,
            "Expected report-only for {}",
            it.id
        );
        assert!(!it.selected_by_default, "Expected unchecked for {}", it.id);
        assert!(it.score <= 94);
    }
    assert!(lnk.exists());
    Ok(())
}

// REVIEW #2: Force uninstall rejects missing identity, view mismatch, or changed record.
#[test]
fn force_uninstall_verification_rejects_unverified_or_changed_targets() {
    let prog = InstalledProgram {
        id: "AcmeKey".into(),
        name: "Acme".into(),
        kind: "desktop".into(),
        registry_view: "hklm_64".into(),
        registry_path: r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeKey".into(),
        ..Default::default()
    };
    let id = identity::Identity {
        program: prog.clone(),
        snapshot: identity::Snapshot {
            version: 2,
            owner: Some(OwnerKey {
                sid: "S-1-5-21-test".into(),
                kind: "desktop".into(),
                program_id: "AcmeKey".into(),
                registration: RegKeyId::parse(&prog.registry_path),
                ..Default::default()
            }),
            ..Default::default()
        },
        root: String::new(),
        created: Instant::now(),
        root_inferred: false,
    };

    // Missing identity -> rejected
    assert!(crate::programs::verify_force_uninstall_target(
        None,
        Some(std::slice::from_ref(&prog))
    )
    .is_none());
    // Exact unique match -> accepted
    assert!(crate::programs::verify_force_uninstall_target(
        Some(&id),
        Some(std::slice::from_ref(&prog))
    )
    .is_some());
    // View mismatch -> rejected
    let mut wrong_view = prog.clone();
    wrong_view.registry_view = "hklm_32".into();
    assert!(
        crate::programs::verify_force_uninstall_target(Some(&id), Some(&[wrong_view])).is_none()
    );
    // Changed registration path -> rejected
    let mut changed_path = prog.clone();
    changed_path.registry_path =
        r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeKey".into();
    assert!(
        crate::programs::verify_force_uninstall_target(Some(&id), Some(&[changed_path])).is_none()
    );
    // Duplicate entries -> rejected
    assert!(
        crate::programs::verify_force_uninstall_target(Some(&id), Some(&[prog.clone(), prog]))
            .is_none()
    );
}

// REVIEW #3: Same-size + same-mtime content change & new child in directory fail closed.
#[cfg(windows)]
#[test]
fn verified_handle_rejects_content_tamper_and_non_empty_directory() -> std::io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("sample.lnk");
    std::fs::write(&file, b"AAAA")?;
    let (info, digest) = crate::windows_system::read_verified_file_digest(&file).expect("digest");
    // Modify content while keeping the exact same size (4 bytes).
    std::fs::write(&file, b"BBBB")?;
    let res = crate::windows_system::delete_verified_handle(
        &file,
        info.volume,
        info.index,
        false,
        Some(digest),
    );
    assert!(res.is_err());
    assert!(file.exists());

    // Directory with a newly added child file must be rejected atomically.
    let dir = tmp.path().join("EmptyDir");
    std::fs::create_dir(&dir)?;
    let (vol, idx, _) = crate::windows_system::file_identity(&dir).expect("dir id");
    let child = dir.join("late.txt");
    std::fs::write(&child, b"keep")?;
    let dir_res = crate::windows_system::delete_verified_handle(&dir, vol, idx, true, None);
    assert!(dir_res.is_err());
    assert!(dir.exists() && child.exists());
    Ok(())
}

// REVIEW #4: Single-segment PATH removal preserves empty segments, casing, order, and rejects 0/2+ matches or digest mismatch.
#[test]
fn path_segment_removal_is_exact_atomic_and_preserves_format() {
    use sha2::{Digest, Sha256};
    let encode = |s: &str| -> Vec<u8> {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let decode = |b: &[u8]| -> String {
        let u16s: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let trimmed = if u16s.last() == Some(&0) {
            &u16s[..u16s.len().saturating_sub(1)]
        } else {
            &u16s[..]
        };
        String::from_utf16(trimmed).expect("utf16")
    };
    let digest_of = |vtype: &str, bytes: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(vtype.as_bytes());
        h.update(bytes);
        h.finalize().into()
    };

    let raw = encode(r"C:\KeepOne;;C:\Apps\Acme\Bin;C:\KeepTwo");
    let d = digest_of("REG_EXPAND_SZ", &raw);
    let out = remove_single_path_segment_raw(&raw, "REG_EXPAND_SZ", r"c:\apps\acme\bin\", d)
        .expect("single match removed");
    assert_eq!(decode(&out), r"C:\KeepOne;;C:\KeepTwo");

    // Wrong digest / value type -> None
    assert!(remove_single_path_segment_raw(&raw, "REG_SZ", r"C:\Apps\Acme\Bin", d).is_none());
    // Zero matches -> None
    assert!(remove_single_path_segment_raw(&raw, "REG_EXPAND_SZ", r"C:\Missing", d).is_none());
    // Duplicate matches -> None
    let dup = encode(r"C:\Apps\Acme;C:\Keep;c:\apps\acme\");
    let dup_d = digest_of("REG_SZ", &dup);
    assert!(remove_single_path_segment_raw(&dup, "REG_SZ", r"C:\Apps\Acme", dup_d).is_none());
}

fn make_test_item(
    id: &str,
    category: LeftoverCategory,
    kind: &str,
    path: &str,
    size_bytes: u64,
) -> LeftoverItem {
    let mut decision = Decision::default();
    decision.selectable = true;
    LeftoverItem {
        decision,
        id: id.into(),
        category,
        kind: kind.into(),
        path: path.into(),
        size_bytes,
        confidence: LeftoverConfidence::Certain,
        score: 95,
        selected_by_default: true,
        reason: "test".into(),
        match_detail: String::new(),
        risk_flags: Vec::new(),
        registry: None,
    }
}

fn make_reg_result(
    item_id: &str,
    status: registry::RegistryItemStatus,
    verified: bool,
    reason_code: &str,
) -> registry::RegistryItemResult {
    registry::RegistryItemResult {
        item_id: item_id.into(),
        operation: registry::RegistryOperation::DeleteValue,
        stage: registry::RegistryProgressStage::Verify,
        status,
        win32_code: None,
        reason_code: reason_code.into(),
        backup_id: None,
        verified,
        affected_keys: 0,
        affected_values: 1,
    }
}

#[test]
fn file_capabilities_contract_is_pure_and_camelcase() {
    let caps = leftover_file_capabilities();
    assert_eq!(
        caps.recycle_bin_unavailable_reason.as_deref(),
        Some(RECYCLE_BIN_UNAVAILABLE_REASON)
    );
    #[cfg(windows)]
    {
        assert_eq!(caps.supported_modes, vec![LeftoverDeleteMode::Permanent]);
        assert!(caps.supports(LeftoverDeleteMode::Permanent));
        assert!(!caps.supports(LeftoverDeleteMode::RecycleBin));
    }
    #[cfg(not(windows))]
    {
        assert!(caps.supported_modes.is_empty());
        assert!(!caps.supports(LeftoverDeleteMode::Permanent));
        assert!(!caps.supports(LeftoverDeleteMode::RecycleBin));
    }
    let val = serde_json::to_value(&caps).expect("serialize caps");
    assert!(val.get("supportedModes").is_some());
    assert_eq!(
        val.get("recycleBinUnavailableReason")
            .and_then(|v| v.as_str()),
        Some("object_lock_unavailable")
    );
}

#[test]
fn verification_item_serde_handles_legacy_and_already_missing() {
    let legacy: LeftoverVerificationItem =
        serde_json::from_str(r#"{"path":"C:\\Temp\\a.tmp","status":"removed","detail":"ok"}"#)
            .expect("legacy deserialize");
    assert_eq!(legacy.item_id, "");
    assert_eq!(legacy.status, LeftoverVerificationStatus::Removed);

    let item = LeftoverVerificationItem {
        item_id: "id-1".into(),
        path: r"HKCU:\SOFTWARE\Test".into(),
        status: LeftoverVerificationStatus::AlreadyMissing,
        detail: "Zaten yok".into(),
    };
    let val = serde_json::to_value(&item).expect("serialize verification item");
    assert_eq!(val.get("itemId").and_then(|v| v.as_str()), Some("id-1"));
    assert_eq!(
        val.get("status").and_then(|v| v.as_str()),
        Some("already_missing")
    );
}

#[tokio::test]
async fn clean_leftovers_rejects_unsupported_file_mode_before_writes_or_backups() {
    let file_item = make_test_item(
        "f-1",
        LeftoverCategory::FileSystem,
        "file",
        r"C:\Temp\sample.tmp",
        42,
    );
    let shortcut_item = make_test_item(
        "s-1",
        LeftoverCategory::Shortcut,
        "lnk_file",
        r"C:\Temp\sample.lnk",
        10,
    );
    let reg_item = make_test_item(
        "r-1",
        LeftoverCategory::Registry,
        "registry_value",
        r"HKCU:\SOFTWARE\SweeperWinTest::Val",
        0,
    );

    for batch in [
        vec![file_item.clone()],
        vec![shortcut_item],
        vec![file_item, reg_item],
    ] {
        let expected_ids: Vec<String> = batch.iter().map(|i| i.id.clone()).collect();
        let report = clean_leftovers(LeftoverCleanRequest {
            program_name: "UnsupportedModeTest".into(),
            program_id: "unsupported-mode-test".into(),
            kind: "desktop".into(),
            browser: String::new(),
            items: batch,
            delete_mode: LeftoverDeleteMode::RecycleBin,
            schedule_locked_on_reboot: false,
            registry_plan: None,
        })
        .await;

        assert_eq!(report.deleted_count, 0);
        assert_eq!(report.bytes_freed, 0);
        assert!(report.registry_backup_file.is_none());
        assert!(report.registry_results.is_empty());
        assert_eq!(report.verification.len(), expected_ids.len());
        assert_eq!(report.failed_items.len(), expected_ids.len());
        assert!(!report.is_completely_verified(&expected_ids));
        for (v, id) in report.verification.iter().zip(expected_ids.iter()) {
            assert_eq!(&v.item_id, id);
            assert_eq!(v.status, LeftoverVerificationStatus::Kept);
            assert!(!v.detail.contains("kalıcı silme kullanın"));
        }
    }
}

#[test]
fn reconcile_registry_results_matches_by_item_id_and_rejects_unproven() {
    let a = make_test_item(
        "id-A",
        LeftoverCategory::Registry,
        "registry_value",
        r"HKCU:\SOFTWARE\Same::Path",
        0,
    );
    let b = make_test_item(
        "id-B",
        LeftoverCategory::Registry,
        "registry_value",
        r"HKCU:\SOFTWARE\Same::Path",
        0,
    );
    let reg_items = [&a, &b];

    // Reversed B/A order: B is already_missing (verified), A is removed (verified) -> removed count = 1.
    let (removed, ver, failed, _) = reconcile_registry_execution_results(
        &reg_items,
        vec![
            make_reg_result(
                "id-B",
                registry::RegistryItemStatus::AlreadyMissing,
                true,
                "already_missing",
            ),
            make_reg_result(
                "id-A",
                registry::RegistryItemStatus::Removed,
                true,
                "removed",
            ),
        ],
    );
    assert_eq!(removed, 1);
    assert!(failed.is_empty());
    assert_eq!(ver.len(), 2);
    assert_eq!(ver[0].item_id, "id-A");
    assert_eq!(ver[0].status, LeftoverVerificationStatus::Removed);
    assert_eq!(ver[1].item_id, "id-B");
    assert_eq!(ver[1].status, LeftoverVerificationStatus::AlreadyMissing);

    // Duplicate A/A and missing B -> both unresolved with Kept ("Sonuç doğrulanamadı").
    let (removed, ver, failed, _) = reconcile_registry_execution_results(
        &reg_items,
        vec![
            make_reg_result(
                "id-A",
                registry::RegistryItemStatus::Removed,
                true,
                "removed",
            ),
            make_reg_result(
                "id-A",
                registry::RegistryItemStatus::Removed,
                true,
                "removed",
            ),
        ],
    );
    assert_eq!(removed, 0);
    assert_eq!(failed.len(), 2);
    assert!(
        ver.iter()
            .all(|v| v.status == LeftoverVerificationStatus::Kept
                && v.detail == "Sonuç doğrulanamadı")
    );

    // Foreign ID X + unverified Removed -> foreign flagged in failed_items, unproven kept.
    let (removed, ver, failed, _) = reconcile_registry_execution_results(
        &reg_items,
        vec![
            make_reg_result(
                "id-A",
                registry::RegistryItemStatus::Removed,
                false,
                "unverified",
            ),
            make_reg_result(
                "id-B",
                registry::RegistryItemStatus::AlreadyMissing,
                false,
                "unverified",
            ),
            make_reg_result(
                "id-X",
                registry::RegistryItemStatus::Removed,
                true,
                "foreign",
            ),
        ],
    );
    assert_eq!(removed, 0);
    assert_eq!(failed.len(), 3);
    assert!(
        ver.iter()
            .all(|v| v.status == LeftoverVerificationStatus::Kept
                && v.detail == "Sonuç doğrulanamadı")
    );

    // AccessDenied & Cancelled produce Kept with explicit details and failed_items.
    let (removed, ver, failed, _) = reconcile_registry_execution_results(
        &reg_items,
        vec![
            make_reg_result(
                "id-A",
                registry::RegistryItemStatus::AccessDenied,
                false,
                "access_denied",
            ),
            make_reg_result(
                "id-B",
                registry::RegistryItemStatus::Cancelled,
                false,
                "cancelled",
            ),
        ],
    );
    assert_eq!(removed, 0);
    assert_eq!(failed.len(), 2);
    assert_eq!(ver[0].status, LeftoverVerificationStatus::Kept);
    assert_eq!(ver[0].detail, "Erişim reddedildi");
    assert_eq!(ver[1].status, LeftoverVerificationStatus::Kept);
    assert_eq!(ver[1].detail, "İptal edildi");
}

#[test]
fn clean_report_is_completely_verified_enforces_exact_id_set() {
    let base_report = |verification: Vec<LeftoverVerificationItem>| LeftoverCleanReport {
        deleted_count: 1,
        bytes_freed: 0,
        scheduled_for_reboot: Vec::new(),
        failed_items: Vec::new(),
        registry_backup_file: None,
        registry_backup_aborted: false,
        registry_results: Vec::new(),
        registry_backup_id: None,
        cancelled: false,
        verification,
    };
    let expected = vec!["id-A".to_string(), "id-B".to_string()];

    // Empty expected -> false
    assert!(!base_report(Vec::new()).is_completely_verified(&[]));

    // 1 Removed + 1 AlreadyMissing in reversed order -> true
    let ok = base_report(vec![
        LeftoverVerificationItem {
            item_id: "id-B".into(),
            path: "p".into(),
            status: LeftoverVerificationStatus::AlreadyMissing,
            detail: "Zaten yok".into(),
        },
        LeftoverVerificationItem {
            item_id: "id-A".into(),
            path: "p".into(),
            status: LeftoverVerificationStatus::Removed,
            detail: "Doğrulandı".into(),
        },
    ]);
    assert!(ok.is_completely_verified(&expected));

    // Duplicate A/A -> false
    let dup = base_report(vec![
        LeftoverVerificationItem {
            item_id: "id-A".into(),
            path: "p".into(),
            status: LeftoverVerificationStatus::Removed,
            detail: "".into(),
        },
        LeftoverVerificationItem {
            item_id: "id-A".into(),
            path: "p".into(),
            status: LeftoverVerificationStatus::Removed,
            detail: "".into(),
        },
    ]);
    assert!(!dup.is_completely_verified(&expected));

    // Case mismatch, empty id, foreign id, missing id, Kept/StillPresent/AfterRestart -> false
    let case_mismatch = base_report(vec![
        LeftoverVerificationItem {
            item_id: "id-a".into(),
            path: "p".into(),
            status: LeftoverVerificationStatus::Removed,
            detail: "".into(),
        },
        LeftoverVerificationItem {
            item_id: "id-B".into(),
            path: "p".into(),
            status: LeftoverVerificationStatus::Removed,
            detail: "".into(),
        },
    ]);
    assert!(!case_mismatch.is_completely_verified(&expected));

    let mut empty_id = ok.clone();
    empty_id.verification[0].item_id = String::new();
    assert!(!empty_id.is_completely_verified(&expected));

    let mut foreign = ok.clone();
    foreign.verification[0].item_id = "id-X".into();
    assert!(!foreign.is_completely_verified(&expected));

    let mut missing = ok.clone();
    missing.verification.pop();
    assert!(!missing.is_completely_verified(&expected));

    for bad_status in [
        LeftoverVerificationStatus::Kept,
        LeftoverVerificationStatus::StillPresent,
        LeftoverVerificationStatus::AfterRestart,
    ] {
        let mut r = ok.clone();
        r.verification[0].status = bad_status;
        assert!(!r.is_completely_verified(&expected));
    }

    let mut with_failed = ok.clone();
    with_failed.failed_items.push("x".into());
    assert!(!with_failed.is_completely_verified(&expected));

    let mut with_reboot = ok.clone();
    with_reboot.scheduled_for_reboot.push("x".into());
    assert!(!with_reboot.is_completely_verified(&expected));

    let mut with_cancel = ok.clone();
    with_cancel.cancelled = true;
    assert!(!with_cancel.is_completely_verified(&expected));

    let mut with_backup_abort = ok;
    with_backup_abort.registry_backup_aborted = true;
    assert!(!with_backup_abort.is_completely_verified(&expected));
}

#[tokio::test]
async fn excluded_reason_is_preserved_for_unsupported_and_permanent_modes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let excluded_file = tmp.path().join("keep.txt");
    let normal_file = tmp.path().join("other.txt");
    std::fs::write(&excluded_file, b"keep").expect("write excluded");
    std::fs::write(&normal_file, b"other").expect("write normal");

    let excluded_list = vec![excluded_file
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()];
    let f_ex = make_test_item(
        "f-ex",
        LeftoverCategory::FileSystem,
        "file",
        &excluded_file.to_string_lossy(),
        4,
    );
    let f_norm = make_test_item(
        "f-norm",
        LeftoverCategory::FileSystem,
        "file",
        &normal_file.to_string_lossy(),
        5,
    );
    let r_item = make_test_item(
        "r-1",
        LeftoverCategory::Registry,
        "registry_value",
        r"HKCU:\SOFTWARE\SweeperWinTest::ExcludedCheck",
        0,
    );

    // Unsupported RecycleBin mixed batch: whole batch rejected upfront, excluded reason preserved.
    let report = clean_verified_with_excluded(
        LeftoverCleanRequest {
            program_name: "ExcludedCheck".into(),
            program_id: "excluded-check".into(),
            kind: "desktop".into(),
            browser: String::new(),
            items: vec![f_ex.clone(), f_norm, r_item],
            delete_mode: LeftoverDeleteMode::RecycleBin,
            schedule_locked_on_reboot: false,
            registry_plan: None,
        },
        Job::default(),
        Some(excluded_list.clone()),
    )
    .await;
    assert_eq!(report.deleted_count, 0);
    assert_eq!(report.bytes_freed, 0);
    assert!(report.registry_backup_file.is_none());
    assert!(report.registry_results.is_empty());
    assert_eq!(report.verification.len(), 3);
    assert_eq!(report.verification[0].item_id, "f-ex");
    assert_eq!(
        report.verification[0].status,
        LeftoverVerificationStatus::Kept
    );
    assert!(report.verification[0].detail.contains("Hariç"));
    assert_eq!(report.verification[1].item_id, "f-norm");
    assert_eq!(
        report.verification[1].status,
        LeftoverVerificationStatus::Kept
    );
    assert!(report.verification[1].detail.contains("desteklenmiyor"));
    assert_eq!(report.verification[2].item_id, "r-1");
    assert_eq!(
        report.verification[2].status,
        LeftoverVerificationStatus::Kept
    );
    assert!(excluded_file.exists());
    assert!(normal_file.exists());

    // Supported Permanent mode on Windows also protects the excluded file.
    #[cfg(windows)]
    {
        let perm_report = clean_verified_with_excluded(
            LeftoverCleanRequest {
                program_name: "ExcludedCheckPerm".into(),
                program_id: "excluded-check-perm".into(),
                kind: "desktop".into(),
                browser: String::new(),
                items: vec![f_ex],
                delete_mode: LeftoverDeleteMode::Permanent,
                schedule_locked_on_reboot: false,
                registry_plan: None,
            },
            Job::default(),
            Some(excluded_list),
        )
        .await;
        assert_eq!(perm_report.deleted_count, 0);
        assert_eq!(perm_report.bytes_freed, 0);
        assert_eq!(perm_report.verification.len(), 1);
        assert_eq!(perm_report.verification[0].item_id, "f-ex");
        assert_eq!(
            perm_report.verification[0].status,
            LeftoverVerificationStatus::Kept
        );
        assert!(perm_report.verification[0].detail.contains("Hariç"));
        assert!(excluded_file.exists());
    }
}
