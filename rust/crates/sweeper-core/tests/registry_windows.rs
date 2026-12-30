//! Strict isolated Windows Registry + KTM acceptance test.
//!
//! Creates temporary keys strictly under `HKCU\Software\SweeperWinTestVendor\SweeperWinTestApp_<nonce>`
//! and removes them on drop. Asserts all preconditions (never silently skips).
//! Zero `.unwrap()` / `.expect()`.

#[cfg(windows)]
#[test]
fn isolated_win32_acceptance_value_tree_class_and_mid_tx_hook() {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use sweeper_core::leftovers::registry::plan::{
        build_registry_plan, execute_registry_plan, execute_registry_plan_with_hook,
    };
    use sweeper_core::leftovers::registry::recovery::{
        restore_registry_backup_checked, DiskBackupStorage,
    };
    use sweeper_core::leftovers::registry::walk::{
        capture_pre_uninstall_registry_inventory, run_walk_on_roots, WalkConfig,
    };
    use sweeper_core::leftovers::registry::windows::WindowsRegistryBackend;
    use sweeper_core::leftovers::registry::{
        PlanSource, RegistryBackend, RegistryError, RegistryItemStatus, RegistryOperation,
        RegistryProgressTracker,
    };
    use sweeper_core::leftovers::{AccessView, Hive, RegKeyId, Target, View};
    use winreg::enums::{HKEY_CURRENT_USER, KEY_ALL_ACCESS};
    use winreg::RegKey;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hkey: *mut c_void,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *mut u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut *mut c_void,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: *mut c_void) -> i32;
    }

    let nonce = format!("{:x}", rand::random::<u64>());
    let vendor_sub = r"Software\SweeperWinTestVendor".to_string();
    let app_name = format!("SweeperWinTestApp_{nonce}");
    let root_sub = format!(r"{vendor_sub}\{app_name}");

    struct CleanupGuard(String);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let _ = hkcu.delete_subkey_all(&self.0);
        }
    }
    let _cleanup = CleanupGuard(root_sub.clone());

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok((root_k, _)) = hkcu.create_subkey_with_flags(&root_sub, KEY_ALL_ACCESS) else {
        panic!("failed to create isolated HKCU test key");
    };
    let fake_install = format!(r"C:\Program Files\SweeperWinTestNonExistent_{nonce}");
    let fake_exe = format!(r"{fake_install}\testapp.exe");
    let val_name = format!(r"{fake_install}\launcher");
    assert!(root_k
        .set_value(&val_name, &format!(r#""{fake_exe}""#))
        .is_ok());
    assert!(root_k
        .set_value("ExePath", &format!(r#""{fake_exe}""#))
        .is_ok());
    assert!(root_k.set_value("InstallDir", &fake_install).is_ok());
    assert!(root_k.set_value("SiblingKeep", &"preserve-me").is_ok());
    drop(root_k);

    let child_sub = format!(r"{root_sub}\ClassedChild");
    let child_w: Vec<u16> = child_sub.encode_utf16().chain(std::iter::once(0)).collect();
    let class_w: Vec<u16> = "SweeperClass"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut h_child: *mut c_void = null_mut();
    let mut disp: u32 = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            child_w.as_ptr(),
            0,
            class_w.as_ptr() as *mut u16,
            0,
            KEY_ALL_ACCESS,
            null(),
            &mut h_child,
            &mut disp,
        )
    };
    assert_eq!(rc, 0, "RegCreateKeyExW for ClassedChild failed");
    unsafe {
        RegCloseKey(h_child);
    }

    let backend = WindowsRegistryBackend::new();
    assert!(
        backend.supports_transactions(),
        "KTM transactions required for Windows acceptance test"
    );

    let Ok(tmp_dir) = tempfile::tempdir() else {
        panic!("failed to create tempdir for backup storage");
    };
    let storage = DiskBackupStorage::new(tmp_dir.path().to_path_buf());
    let root_id = RegKeyId {
        hive: Hive::Hkcu,
        sid: None,
        view: View::Shared,
        access_view: AccessView::Native,
        subkey: root_sub.clone(),
        subkey_utf16: root_sub
            .split('\\')
            .map(|s| s.encode_utf16().collect())
            .collect(),
    };
    let child_id = RegKeyId {
        hive: Hive::Hkcu,
        sid: None,
        view: View::Shared,
        access_view: AccessView::Native,
        subkey: child_sub.clone(),
        subkey_utf16: child_sub
            .split('\\')
            .map(|s| s.encode_utf16().collect())
            .collect(),
    };
    assert_eq!(
        backend.read_key_class(&child_id).ok().flatten().as_deref(),
        Some("SweeperClass")
    );

    // Use PRODUCTION pre-uninstall inventory capture!
    let cancel = AtomicBool::new(false);
    let pre_trees =
        capture_pre_uninstall_registry_inventory(&backend, std::slice::from_ref(&root_id), &cancel);
    assert_eq!(pre_trees.len(), 1);
    let mut known_tree_keys: HashMap<String, HashSet<String>> = HashMap::new();
    let mut known_values: HashMap<String, HashSet<String>> = HashMap::new();
    for t in &pre_trees {
        let k = t.root_subkey.trim_matches('\\').to_ascii_lowercase();
        known_tree_keys.insert(k.clone(), t.known_rel_paths.iter().cloned().collect());
        known_values.insert(k, t.known_value_names.iter().cloned().collect());
    }

    let cfg = WalkConfig {
        program_name: app_name.clone(),
        program_id: app_name.clone(),
        publisher: "SweeperWinTestVendor".into(),
        install_location: fake_install.clone(),
        executables: vec![fake_exe.clone()],
        msi_product_code: None,
        pre_uninstall_verified: true,
        uninstall_succeeded: true,
        uninstall_absence_proven: true,
        pre_uninstall_registration: None,
        pre_uninstall_known_tree_keys: known_tree_keys,
        pre_uninstall_known_values: known_values,
        inventory_complete: true,
        is_msi_product: false,
        is_system_component: false,
        is_protected_launcher: false,
        has_active_conflict: false,
        tokens: vec![app_name.to_ascii_lowercase()],
        spill_threshold_entries: 1000,
    };

    let tracker = RegistryProgressTracker::new("win-acc", Arc::new(AtomicBool::new(false)));

    // 1. REAL single-value delete -> verify absent & siblings preserved -> restore -> AlreadyRestored!
    let val_walk = run_walk_on_roots(
        &backend,
        std::slice::from_ref(&root_id),
        &cfg,
        &tracker,
        &cancel,
    );
    let Some(val_finding) = val_walk
        .findings
        .into_iter()
        .find(|f| matches!(&f.target, Target::Reg { value: Some(v), .. } if v == &val_name))
    else {
        panic!("expected walk to discover single launcher value");
    };
    assert!(
        val_finding.score >= 90,
        "expected natural single-value score >= 90, got {}",
        val_finding.score
    );
    assert!(
        val_finding.selectable,
        "expected single value finding to be selectable"
    );
    assert_eq!(val_finding.operation, RegistryOperation::DeleteValue);

    let val_plan = build_registry_plan(
        "win-acc-v1".into(),
        backend.current_user_sid().unwrap_or_default(),
        PlanSource::Leftovers,
        app_name.clone(),
        app_name.clone(),
        "SweeperWinTestVendor".into(),
        fake_install.clone(),
        vec![fake_exe.clone()],
        None,
        false,
        true,
        None,
        true,
        vec![("real-val-1".into(), val_finding)],
    );
    let val_del = execute_registry_plan(
        &backend,
        &storage,
        &val_plan,
        &["real-val-1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(
        val_del.verified_removed_count, 1,
        "expected single value delete to succeed: {:?}",
        val_del.results
    );
    let Some(val_bkp_id) = val_del.backup_id else {
        panic!("expected mandatory backup_id for single value delete");
    };
    assert!(matches!(
        backend.read_value(&root_id, &val_name),
        Err(RegistryError::NotFound)
    ));
    assert!(backend.read_value(&root_id, "SiblingKeep").is_ok());
    assert!(backend.read_value(&root_id, "InstallDir").is_ok());
    assert!(matches!(backend.key_exists(&child_id), Ok(true)));

    let vr1 = restore_registry_backup_checked(
        &backend,
        &storage,
        &val_bkp_id,
        &[],
        true,
        &tracker,
        &cancel,
    );
    assert_eq!(vr1.len(), 1);
    assert_eq!(vr1[0].status, RegistryItemStatus::Restored);
    assert!(backend.read_value(&root_id, &val_name).is_ok());

    let vr2 = restore_registry_backup_checked(
        &backend,
        &storage,
        &val_bkp_id,
        &[],
        true,
        &tracker,
        &cancel,
    );
    assert_eq!(vr2.len(), 1);
    assert_eq!(vr2[0].status, RegistryItemStatus::AlreadyRestored);

    // 2. REAL tree delete -> verify absent -> restore -> verify class name & siblings -> AlreadyRestored!
    let walk_out = run_walk_on_roots(
        &backend,
        std::slice::from_ref(&root_id),
        &cfg,
        &tracker,
        &cancel,
    );
    let Some(tree_finding) = walk_out
        .findings
        .into_iter()
        .find(|f| matches!(&f.target, Target::Reg { key, value: None } if key.subkey.eq_ignore_ascii_case(&root_sub)))
    else {
        panic!("expected walk to discover root tree finding");
    };
    assert!(
        tree_finding.score >= 90,
        "expected natural score >= 90, got {}",
        tree_finding.score
    );
    assert!(
        tree_finding.selectable,
        "expected dedicated tree finding to be selectable"
    );
    assert_eq!(tree_finding.operation, RegistryOperation::DeleteTree);

    let plan = build_registry_plan(
        "win-acc-s1".into(),
        backend.current_user_sid().unwrap_or_default(),
        PlanSource::Leftovers,
        app_name.clone(),
        app_name.clone(),
        "SweeperWinTestVendor".into(),
        fake_install.clone(),
        vec![fake_exe.clone()],
        None,
        false,
        true,
        None,
        true,
        vec![("real-tree-1".into(), tree_finding)],
    );
    let exec = execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["real-tree-1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(exec.verified_removed_count, 1);
    let Some(bkp_id) = exec.backup_id else {
        panic!("expected mandatory backup_id");
    };
    assert!(matches!(backend.key_exists(&root_id), Ok(false)));

    let r1 =
        restore_registry_backup_checked(&backend, &storage, &bkp_id, &[], true, &tracker, &cancel);
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].status, RegistryItemStatus::Restored);
    assert!(matches!(backend.key_exists(&child_id), Ok(true)));
    assert_eq!(
        backend.read_key_class(&child_id).ok().flatten().as_deref(),
        Some("SweeperClass")
    );
    assert!(backend.read_value(&root_id, "SiblingKeep").is_ok());
    assert!(backend.read_value(&root_id, &val_name).is_ok());

    let r2 =
        restore_registry_backup_checked(&backend, &storage, &bkp_id, &[], true, &tracker, &cancel);
    assert_eq!(r2[0].status, RegistryItemStatus::AlreadyRestored);

    // 3. REAL mid-transaction concurrent write conflict strictly between last in-tx read and mutations/commit!
    let conflict_walk = run_walk_on_roots(
        &backend,
        std::slice::from_ref(&root_id),
        &cfg,
        &tracker,
        &cancel,
    );
    let Some(conflict_tree_finding) = conflict_walk
        .findings
        .into_iter()
        .find(|f| matches!(&f.target, Target::Reg { key, value: None } if key.subkey.eq_ignore_ascii_case(&root_sub)))
    else {
        panic!("expected walk to rediscover root tree finding for conflict test");
    };
    let conflict_plan = build_registry_plan(
        "win-acc-s3".into(),
        backend.current_user_sid().unwrap_or_default(),
        PlanSource::Leftovers,
        app_name.clone(),
        app_name,
        "SweeperWinTestVendor".into(),
        fake_install,
        vec![fake_exe],
        None,
        false,
        true,
        None,
        true,
        vec![("real-tree-conflict".into(), conflict_tree_finding)],
    );
    let root_for_hook = root_sub;
    let hook_err = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let hook_err_c = hook_err.clone();
    let hook = move |_id: &str| match RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(&root_for_hook, KEY_ALL_ACCESS)
    {
        Ok(rk) => {
            if let Err(e) = rk.set_value("MidTxConcurrent", &"must-survive") {
                if let Ok(mut g) = hook_err_c.lock() {
                    *g = Some(format!("set_value err: {e} (raw={:?})", e.raw_os_error()));
                }
            }
        }
        Err(e) => {
            if let Ok(mut g) = hook_err_c.lock() {
                *g = Some(format!("open err: {e} (raw={:?})", e.raw_os_error()));
            }
        }
    };
    let conflict_exec = execute_registry_plan_with_hook(
        &backend,
        &storage,
        &conflict_plan,
        &["real-tree-conflict".into()],
        false,
        &tracker,
        &cancel,
        Some(&hook),
    );
    let herr = hook_err.lock().ok().and_then(|g| g.clone());
    assert!(
        herr.is_none(),
        "concurrent writer hook must succeed: {herr:?}"
    );
    assert_eq!(
        conflict_exec.verified_removed_count, 0,
        "conflict must delete nothing: {:?}",
        conflict_exec.results
    );
    assert_eq!(conflict_exec.results.len(), 1);
    assert_eq!(
        conflict_exec.results[0].status,
        RegistryItemStatus::Changed,
        "expected Changed on mid-tx conflict, got {:?}",
        conflict_exec.results[0]
    );
    assert!(
        backend.read_value(&root_id, "MidTxConcurrent").is_ok(),
        "concurrent value must survive"
    );
    assert!(
        matches!(backend.key_exists(&child_id), Ok(true)),
        "rollback must preserve child key"
    );
    assert_eq!(
        backend.read_key_class(&child_id).ok().flatten().as_deref(),
        Some("SweeperClass")
    );
    assert!(backend.read_value(&root_id, "SiblingKeep").is_ok());
}
