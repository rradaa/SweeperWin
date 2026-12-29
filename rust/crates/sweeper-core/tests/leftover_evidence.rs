#![cfg(windows)]
#![allow(clippy::unwrap_used)]
use std::fs;
use sweeper_core::leftovers::{scan_leftovers, LeftoverScanLevel, LeftoverScanRequest};

#[test]
fn identical_names_are_hints_but_app_path_is_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for var in [
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "PROGRAMDATA",
        "TEMP",
        "PUBLIC",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "SWEEPER_DATA_DIR",
    ] {
        std::env::set_var(var, root.join(var));
    }
    // Same package name, different publishers. Deliberately use all three depths.
    for family in ["Studio_pubA", "Studio_pubB"] {
        fs::create_dir_all(root.join("LOCALAPPDATA/Packages").join(family)).unwrap();
    }
    for level in [
        LeftoverScanLevel::Safe,
        LeftoverScanLevel::Moderate,
        LeftoverScanLevel::Advanced,
    ] {
        let request = LeftoverScanRequest {
            kind: "uwp".into(),
            program_id: "Studio_1.0_x64__pubA".into(),
            program_name: "Studio".into(),
            level,
            ..Default::default()
        };
        let found = sweeper_core::leftovers::scan_special_kind_leftovers(&request);
        assert_eq!(found.len(), 1);
        assert!(found[0].path.ends_with("Studio_pubA") && !found[0].selected_by_default);
        assert!(
            sweeper_core::leftovers::scan_special_kind_leftovers(&LeftoverScanRequest {
                program_id: r"..\Studio_bad".into(),
                ..request
            })
            .is_empty()
        );
    }
    let name = "ExampleEvidenceTester";
    let collision = root.join("APPDATA").join(name);
    let personal = root.join("USERPROFILE").join("Documents").join(name);
    let report = root.join(r"LOCALAPPDATA\Microsoft\Windows\WER\ReportArchive\random");
    for p in [&collision, &personal, &report] {
        fs::create_dir_all(p).unwrap();
    }
    let install = root.join("ProgramFiles").join("bin42");
    let local = root.join("LOCALAPPDATA");
    let mirror = local.join("VirtualStore").join(
        install
            .strip_prefix(root.ancestors().last().unwrap())
            .unwrap(),
    );
    let nested = root
        .join("APPDATA")
        .join(r"ExampleVendor\Suite\v3\Settings")
        .join(name);
    let unrelated = root
        .join("APPDATA")
        .join(r"OtherVendor\Suite\v3\Settings")
        .join(name);
    let dumps = local.join("CrashDumps");
    for dir in [&mirror, &nested, &unrelated, &dumps] {
        fs::create_dir_all(dir).unwrap();
    }
    let dump = dumps.join("WORKER.exe.42.dmp");
    let invalid = dumps.join("worker.exe.backup.dmp");
    let other = dumps.join("otherworker.exe.42.dmp");
    let mini = dumps.join("worker.exe.13.mdmp");
    let attachment = report.join("WER-42.hdmp");
    let unrelated_report = report.with_file_name("other");
    fs::create_dir_all(&unrelated_report).unwrap();
    fs::write(
        unrelated_report.join("Report.wer"),
        format!("AppPath={}Pro\\worker.exe", install.display()),
    )
    .unwrap();
    let unrelated_dump = unrelated_report.join("WER-42.hdmp");
    let updater = local.join("Example-Evidence-Tester-updater");
    let dotnet = local.join(r"ExampleVendor\ExampleEvidenceTester.exe_Url_abcd01234");
    let cache = root.join(r"USERPROFILE\.cache").join(name);
    let similar = local.join("ExampleEvidenceTesterPro-updater");
    let bad_hash = local.join("ExampleEvidenceTester.exe_Url_bad");
    for dir in [&updater, &dotnet, &cache, &similar, &bad_hash] {
        fs::create_dir_all(dir).unwrap();
    }
    let config = root.join(r"USERPROFILE\.config\ExampleEvidenceTester.ini");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let log = local.join("ExampleEvidenceTester.log.3");
    let other_config = local.join("ExampleEvidenceTesterWork.json");
    for file in [
        &dump,
        &invalid,
        &other,
        &mini,
        &attachment,
        &unrelated_dump,
        &config,
        &other_config,
        &log,
    ] {
        fs::write(file, b"test").unwrap();
    }
    fs::write(
        report.join("Report.wer"),
        format!("AppPath={}\\worker.exe", install.display()),
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for level in [
        LeftoverScanLevel::Safe,
        LeftoverScanLevel::Moderate,
        LeftoverScanLevel::Advanced,
    ] {
        let req: LeftoverScanRequest = serde_json::from_value(serde_json::json!({
            "programName": name, "installLocation": install, "level": level,
            "publisher": "ExampleVendor"
        }))
        .unwrap();
        let result = runtime.block_on(scan_leftovers(req.clone(), &[]));
        let find = |path: &std::path::Path| {
            result
                .items
                .iter()
                .find(|it| it.path.eq_ignore_ascii_case(&path.to_string_lossy()))
        };
        assert!(find(&personal).is_none());
        for path in [
            &invalid,
            &other,
            &unrelated,
            &unrelated_dump,
            &similar,
            &bad_hash,
            &other_config,
        ] {
            assert!(find(path).is_none(), "{}", path.display());
        }
        for path in [
            &mirror,
            &nested,
            &dump,
            &attachment,
            &mini,
            &cache,
            &config,
            &log,
            &updater,
            &dotnet,
        ] {
            let item = find(path);
            assert!(
                result
                    .items
                    .iter()
                    .filter(|it| it.path.eq_ignore_ascii_case(&path.to_string_lossy()))
                    .count()
                    <= 1
            );
            assert_eq!(
                item.is_some(),
                level == LeftoverScanLevel::Advanced,
                "{}",
                path.display()
            );
            if let Some(item) = item {
                assert!(!item.selected_by_default && !item.risk_flags.is_empty());
            }
        }
        assert_eq!(
            find(&report.join("Report.wer")).is_some(),
            level != LeftoverScanLevel::Safe
        );
        let hint = find(&collision);
        assert_eq!(hint.is_some(), level == LeftoverScanLevel::Advanced);
        if let Some(item) = hint {
            assert!(!item.selected_by_default && !item.risk_flags.is_empty());
            let keep = collision.join("keep.txt");
            fs::write(&keep, b"keep").unwrap();
            sweeper_core::settings::update_settings_sync(|s| {
                s.excluded_paths.push(keep.to_string_lossy().into_owned());
            })
            .unwrap();
            let clean = serde_json::from_value(serde_json::json!({
                "programName": name, "items": [item], "scheduleLockedOnReboot": false
            }))
            .unwrap();
            let outcome = runtime.block_on(sweeper_core::leftovers::clean_leftovers(clean));
            assert_eq!(outcome.deleted_count, 0);
            assert!(outcome.verification[0].detail.contains("Hariç"));
            assert!(keep.is_file());
            let rescan = runtime.block_on(scan_leftovers(req, &[]));
            assert!(!rescan
                .items
                .iter()
                .any(|candidate| candidate.path == item.path));
        }
    }

    let product = root.join("ProgramFiles").join(name);
    fs::create_dir_all(&product).unwrap();
    let evidence = report.join("Report.wer");
    fs::write(
        &evidence,
        format!("AppPath={}\\bin\\worker.exe", product.display()),
    )
    .unwrap();
    let scan_command = |cmd: String, level: &str| {
        let req = serde_json::from_value(serde_json::json!({
            "programName": name, "uninstallString": cmd, "level": level
        }))
        .unwrap();
        runtime.block_on(scan_leftovers(req, &[]))
    };
    let cmd = format!(r#""{}\unins000.exe" /silent"#, product.display());
    let has_report = |result: &sweeper_core::leftovers::LeftoverScanReport| {
        result
            .items
            .iter()
            .any(|it| it.path.eq_ignore_ascii_case(&evidence.to_string_lossy()))
    };
    assert!(!has_report(&scan_command(cmd.clone(), "moderate")));
    assert!(!has_report(&scan_command(
        format!("cmd /c {cmd}"),
        "advanced"
    )));
    let result = scan_command(cmd, "advanced");
    assert!(has_report(&result));
    assert!(result.items.iter().all(|it| !it.selected_by_default));
}
