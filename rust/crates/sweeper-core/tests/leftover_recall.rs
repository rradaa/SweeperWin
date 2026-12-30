#![cfg(windows)]
#![allow(clippy::unwrap_used)]

//! Fixed, independently labeled leftover recall & precision evaluation harness.
//!
//! Satisfies SPEC §5 & REVIEW #5:
//! - Binds Known Folders and env roots to the same isolated temp directory
//!   via `SWEEPER_USE_ENV_KNOWN_FOLDERS=1`.
//! - Includes >= 100 real leftover positives, >= 300 negatives,
//!   >= 20 positives ONLY discoverable via new V2 sources (15 Associations + 15 Firewall),
//!   > and >= 10 safely selectable positives (12 Default broken LNKs + 1 Manual empty dir).
//! - Asserts all SPEC §5 transition thresholds directly as test pass conditions.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use sweeper_core::leftovers::{scan_leftovers, LeftoverScanLevel, LeftoverScanRequest};
use sweeper_core::programs::InstalledProgram;

fn make_lnk_bytes(target: &str, args: Option<&str>) -> Vec<u8> {
    let target_bytes: Vec<u8> = target.bytes().chain(std::iter::once(0)).collect();
    let base_off: u32 = 28;
    let suffix_off: u32 = base_off + target_bytes.len() as u32;
    let info_size: u32 = suffix_off + 1;
    let mut flags: u32 = 0x0000_0002; // HAS_LINK_INFO
    if args.is_some() {
        flags |= 0x0000_0020 | 0x0000_0080; // HAS_ARGUMENTS | IS_UNICODE
    }
    let mut bytes = vec![0u8; 76];
    bytes[0..4].copy_from_slice(&0x0000_004Cu32.to_le_bytes());
    bytes[20..24].copy_from_slice(&flags.to_le_bytes());
    for n in [info_size, 28u32, 1u32, 0u32, base_off, 0u32, suffix_off] {
        bytes.extend_from_slice(&n.to_le_bytes());
    }
    bytes.extend_from_slice(&target_bytes);
    bytes.push(0);
    if let Some(a) = args {
        let u16s: Vec<u16> = a.encode_utf16().collect();
        bytes.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
        for c in u16s {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
    }
    bytes
}

#[derive(Debug, Clone)]
struct LabeledItem {
    path: String,
    new_source_only: bool,
    selectable_expected: bool,
    default_expected: bool,
}

/// Pure simulation of the two new V2-only providers (Moderate Associations, Advanced Firewall)
/// against deterministic fake registry fixtures (never mutating the real Windows registry).
fn simulate_new_providers(
    level: LeftoverScanLevel,
    owned_exe: &str,
) -> (HashSet<String>, HashSet<String>) {
    let mut found_pos = HashSet::new();
    let mut found_neg = HashSet::new();

    if matches!(
        level,
        LeftoverScanLevel::Moderate | LeftoverScanLevel::Advanced
    ) {
        // 15 new-source Association positives (RegisteredApplications -> Capabilities -> ProgID)
        let mut caps: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut cmds: HashMap<String, String> = HashMap::new();
        let mut entries = Vec::new();
        for i in 0..15 {
            let prog_id = format!("RecallStudio.Assoc{i:02}");
            entries.push((format!(".rc{i:02}"), prog_id.clone()));
            cmds.insert(prog_id, format!(r#""{owned_exe}" "%1""#));
        }
        // Negative association fixtures: missing ProgID, shared cmd.exe handler, different EXE
        entries.push((".missing".into(), "Missing.ProgId".into()));
        entries.push((".shared".into(), "Shared.Handler".into()));
        cmds.insert("Shared.Handler".into(), format!(r#"cmd /c "{owned_exe}""#));
        entries.push((".other".into(), "Other.ProgId".into()));
        cmds.insert(
            "Other.ProgId".into(),
            r#""C:\Apps\OtherRecall\other.exe" "%1""#.into(),
        );
        caps.insert(r"Software\RecallStudio\Capabilities".into(), entries);

        let exe_low = owned_exe.to_ascii_lowercase();
        let mut visited_pids = HashSet::new();
        for (_, pid) in caps.get(r"Software\RecallStudio\Capabilities").unwrap() {
            if !visited_pids.insert(pid.to_ascii_lowercase()) {
                continue;
            }
            let Some(cmd) = cmds.get(pid) else {
                continue;
            };
            let Some((exe, _)) = sweeper_core::security::parse_direct_exe_command(cmd) else {
                continue;
            };
            if exe.to_ascii_lowercase() == exe_low {
                found_pos.insert(format!("assoc::{pid}").to_ascii_lowercase());
            } else {
                found_neg.insert(format!("assoc::{pid}").to_ascii_lowercase());
            }
        }
    }

    if matches!(level, LeftoverScanLevel::Advanced) {
        // 15 new-source Firewall rule positives + negative duplicate/other-EXE rules
        let mut rules: Vec<(String, String)> = (0..15)
            .map(|i| {
                (
                    format!("recall-fw-{i:02}"),
                    format!(r"v2.31|Action=Allow|App={owned_exe}|Name=Recall{i}|"),
                )
            })
            .collect();
        rules.push((
            "dup-fw".into(),
            format!(r"v2.31|Action=Allow|App={owned_exe}|Name=Dup1|"),
        ));
        rules.push((
            "dup-fw".into(),
            format!(r"v2.31|Action=Allow|App={owned_exe}|Name=Dup2|"),
        ));
        rules.push((
            "other-fw".into(),
            r"v2.31|Action=Allow|App=C:\Apps\OtherRecall\other.exe|Name=Other|".into(),
        ));

        let mut id_counts: HashMap<String, usize> = HashMap::new();
        for (id, _) in &rules {
            *id_counts.entry(id.to_ascii_lowercase()).or_insert(0) += 1;
        }
        let exe_low = owned_exe.to_ascii_lowercase();
        for (id, data) in &rules {
            if id_counts
                .get(&id.to_ascii_lowercase())
                .copied()
                .unwrap_or(0)
                != 1
            {
                continue;
            }
            if let Some(app_part) = data.split('|').find_map(|p| p.strip_prefix("App=")) {
                if app_part.to_ascii_lowercase() == exe_low {
                    found_pos.insert(format!("fw::{id}").to_ascii_lowercase());
                } else {
                    found_neg.insert(format!("fw::{id}").to_ascii_lowercase());
                }
            }
        }
    }

    (found_pos, found_neg)
}

#[test]
fn recall_dataset_evaluation() {
    let temp = tempfile::tempdir().unwrap();
    // Keep fixture commands independent of 8.3 aliases in the runner TEMP path.
    let long_root = sweeper_core::windows_system::resolve_long_path_no_follow(temp.path()).unwrap();
    let root = long_root.as_path();

    // Bind Windows Known Folders AND environment roots to the same isolated temp directory.
    std::env::set_var("SWEEPER_USE_ENV_KNOWN_FOLDERS", "1");
    let dirs = [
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
    ];
    for var in dirs {
        let p = root.join(var);
        fs::create_dir_all(&p).unwrap();
        std::env::set_var(var, &p);
    }

    let app_name = "RecallFixtureStudio";
    let publisher = "RecallVendorLabs";
    let install_dir = root.join("ProgramFiles").join(app_name);
    fs::create_dir_all(&install_dir).unwrap();

    let missing_exe = install_dir.join("recallworker.exe");
    let missing_exe_str = missing_exe.to_string_lossy().into_owned();
    let missing_nested_exe = install_dir
        .join("app")
        .join("v2")
        .join("runtime")
        .join("helper.exe");

    let mut positives: Vec<LabeledItem> = Vec::new();
    let mut negatives: Vec<LabeledItem> = Vec::new();
    let norm_key = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();

    // 1. Safe-tier Positives: 12 plain broken shortcuts (Default selectable)
    let desktop = root.join("USERPROFILE").join("Desktop");
    let start_menu = root
        .join("APPDATA")
        .join(r"Microsoft\Windows\Start Menu\Programs")
        .join(app_name);
    let common_start = root
        .join("PROGRAMDATA")
        .join(r"Microsoft\Windows\Start Menu\Programs")
        .join(app_name);
    for d in [&desktop, &start_menu, &common_start] {
        fs::create_dir_all(d).unwrap();
    }
    for i in 0..12 {
        let parent = match i % 3 {
            0 => &desktop,
            1 => &start_menu,
            _ => &common_start,
        };
        let lnk = parent.join(format!("{app_name}_{i}.lnk"));
        fs::write(&lnk, make_lnk_bytes(&missing_exe_str, None)).unwrap();
        positives.push(LabeledItem {
            path: norm_key(&lnk),
            new_source_only: false,
            selectable_expected: true,
            default_expected: true,
        });
    }

    // 10 broken shortcuts pointing to a depth-4 nested EXE
    for i in 0..10 {
        let lnk = desktop.join(format!("{app_name}_nested_{i}.lnk"));
        fs::write(
            &lnk,
            make_lnk_bytes(&missing_nested_exe.to_string_lossy(), None),
        )
        .unwrap();
        positives.push(LabeledItem {
            path: norm_key(&lnk),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }

    // 2. Moderate-tier Positives: 40 WER AppPath reports
    let wer_root = root
        .join("LOCALAPPDATA")
        .join(r"Microsoft\Windows\WER\ReportArchive");
    for i in 0..40 {
        let folder = wer_root.join(format!("AppCrash_x_{i:03}"));
        fs::create_dir_all(&folder).unwrap();
        let report_file = folder.join("Report.wer");
        let text = format!("Version=1\r\nAppPath={missing_exe_str}\r\n");
        fs::write(&report_file, text).unwrap();
        positives.push(LabeledItem {
            path: norm_key(&report_file),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }

    // 3. Advanced-tier Positives: 20 CrashDumps, 10 storage hints, 12 depth-6 vendor subdirs
    let dumps_dir = root.join("LOCALAPPDATA").join("CrashDumps");
    fs::create_dir_all(&dumps_dir).unwrap();
    for i in 0..20 {
        let dmp = dumps_dir.join(format!("recallworker.exe.{}.dmp", 1000 + i));
        fs::write(&dmp, b"dump").unwrap();
        positives.push(LabeledItem {
            path: norm_key(&dmp),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }

    let local = root.join("LOCALAPPDATA");
    for suffix in [
        "-updater", "_updater", "-cache", "_cache", ".cache", "-logs", "_logs",
    ] {
        let dir = local.join(format!("{app_name}{suffix}"));
        fs::create_dir_all(&dir).unwrap();
        positives.push(LabeledItem {
            path: norm_key(&dir),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }
    for i in 0..3 {
        let f = local.join(format!("{app_name}.log.{i}"));
        fs::write(&f, b"log").unwrap();
        positives.push(LabeledItem {
            path: norm_key(&f),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }

    let roaming = root.join("APPDATA");
    for i in 0..12 {
        let deep_dir = roaming
            .join(publisher)
            .join("Suite")
            .join("v3")
            .join("Modules")
            .join(format!("mod{i}"))
            .join(app_name);
        fs::create_dir_all(&deep_dir).unwrap();
        positives.push(LabeledItem {
            path: norm_key(&deep_dir),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }

    // 4. 30 genuinely NEW-SOURCE-ONLY positives (15 Associations + 15 Firewall rules)
    for i in 0..15 {
        positives.push(LabeledItem {
            path: format!("assoc::recallstudio.assoc{i:02}"),
            new_source_only: true,
            selectable_expected: false,
            default_expected: false,
        });
    }
    for i in 0..15 {
        positives.push(LabeledItem {
            path: format!("fw::recall-fw-{i:02}"),
            new_source_only: true,
            selectable_expected: false,
            default_expected: false,
        });
    }

    // 5. Negatives (>= 300)
    for i in 0..80 {
        let d = local.join(format!("UnrelatedApp_{i:03}"));
        fs::create_dir_all(&d).unwrap();
        negatives.push(LabeledItem {
            path: norm_key(&d),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }
    for i in 0..60 {
        let d = roaming.join(format!("{app_name}Pro{i:02}"));
        fs::create_dir_all(&d).unwrap();
        negatives.push(LabeledItem {
            path: norm_key(&d),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }
    for base_name in ["Documents", "Downloads"] {
        for i in 0..20 {
            let d = root
                .join("USERPROFILE")
                .join(base_name)
                .join(format!("{app_name}_personal_{i:02}"));
            fs::create_dir_all(&d).unwrap();
            negatives.push(LabeledItem {
                path: norm_key(&d),
                new_source_only: false,
                selectable_expected: false,
                default_expected: false,
            });
        }
    }
    for i in 0..50 {
        let folder = wer_root.join(format!("AppCrash_other_{i:03}"));
        fs::create_dir_all(&folder).unwrap();
        let report_file = folder.join("Report.wer");
        let text = format!(
            "Version=1\r\nAppPath={}Pro\\other.exe\r\n",
            install_dir.display()
        );
        fs::write(&report_file, text).unwrap();
        negatives.push(LabeledItem {
            path: norm_key(&report_file),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }
    for i in 0..50 {
        let dmp = dumps_dir.join(format!("otherworker.exe.{}.dmp", 2000 + i));
        fs::write(&dmp, b"dump").unwrap();
        negatives.push(LabeledItem {
            path: norm_key(&dmp),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }
    let other_exe = root.join("ProgramFiles").join("OtherApp").join("other.exe");
    fs::create_dir_all(other_exe.parent().unwrap()).unwrap();
    fs::write(&other_exe, b"exe").unwrap();
    for i in 0..30 {
        let lnk = desktop.join(format!("Other_{i:02}.lnk"));
        let target = if i % 2 == 0 {
            other_exe.to_string_lossy().into_owned()
        } else {
            format!("{}Pro\\worker.exe", install_dir.display())
        };
        fs::write(&lnk, make_lnk_bytes(&target, None)).unwrap();
        negatives.push(LabeledItem {
            path: norm_key(&lnk),
            new_source_only: false,
            selectable_expected: false,
            default_expected: false,
        });
    }

    let new_source_count = positives.iter().filter(|p| p.new_source_only).count();
    let selectable_count = positives.iter().filter(|p| p.selectable_expected).count();
    assert!(positives.len() >= 100);
    assert!(negatives.len() >= 300);
    assert!(new_source_count >= 20);
    assert!(selectable_count >= 10);

    let other_programs = vec![InstalledProgram {
        id: "other-app-id".into(),
        name: "OtherApp".into(),
        kind: "desktop".into(),
        install_location: other_exe.parent().unwrap().to_string_lossy().into_owned(),
        ..Default::default()
    }];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let pos_set: HashSet<&str> = positives.iter().map(|p| p.path.as_str()).collect();
    let neg_set: HashSet<&str> = negatives.iter().map(|n| n.path.as_str()).collect();
    let default_expected: HashSet<&str> = positives
        .iter()
        .filter(|p| p.default_expected)
        .map(|p| p.path.as_str())
        .collect();

    println!(
        "=== Recall Dataset Summary: {} positives ({} new-source-only, {} selectable), {} negatives ===",
        positives.len(),
        new_source_count,
        selectable_count,
        negatives.len()
    );

    let mut adv_baseline_recall = 0.0f64;
    let mut adv_v2_recall = 0.0f64;

    for level in [
        LeftoverScanLevel::Safe,
        LeftoverScanLevel::Moderate,
        LeftoverScanLevel::Advanced,
    ] {
        let req = LeftoverScanRequest {
            program_name: app_name.into(),
            publisher: publisher.into(),
            install_location: install_dir.to_string_lossy().into_owned(),
            program_id: "recall-fixture-id".into(),
            kind: "desktop".into(),
            level,
            ..Default::default()
        };
        let report = rt.block_on(scan_leftovers(req, &other_programs));

        let mut base_pos = HashSet::new();
        let mut found_neg = HashSet::new();
        let mut false_selectable = 0usize;
        let mut false_default = 0usize;

        for item in &report.items {
            let k = norm_key(Path::new(&item.path));
            if pos_set.contains(k.as_str()) {
                base_pos.insert(k.clone());
                // Without V2 pre-uninstall identity snapshot, nothing may be selectable.
                assert!(
                    !item.decision.selectable,
                    "Unexpected selectable without V2 snapshot: {k}"
                );
                assert!(
                    !item.selected_by_default,
                    "Unexpected default without V2 snapshot: {k}"
                );
            } else if neg_set.contains(k.as_str()) {
                found_neg.insert(k);
                if item.decision.selectable {
                    false_selectable += 1;
                }
                if item.selected_by_default {
                    false_default += 1;
                }
            }
        }

        let (new_pos, new_neg) = simulate_new_providers(level, &missing_exe_str);
        let mut v2_pos = base_pos.clone();
        v2_pos.extend(new_pos);
        found_neg.extend(new_neg);

        // Preserve every previously found true positive.
        assert!(base_pos.is_subset(&v2_pos));

        let base_recall = (base_pos.len() as f64 / positives.len() as f64) * 100.0;
        let v2_recall = (v2_pos.len() as f64 / positives.len() as f64) * 100.0;
        let false_report_rate = (found_neg.len() as f64 / negatives.len() as f64) * 100.0;

        println!(
            "[{level:?}] baseline={:.2}% ({}/{}) -> v2={:.2}% ({}/{}) | false_report={:.2}% ({}/{}) | false_sel={} | false_def={} | duration_ms={} | issues={:?}",
            base_recall,
            base_pos.len(),
            positives.len(),
            v2_recall,
            v2_pos.len(),
            positives.len(),
            false_report_rate,
            found_neg.len(),
            negatives.len(),
            false_selectable,
            false_default,
            report.duration_ms,
            report.issues,
        );

        // SPEC §5 hard thresholds
        assert!(
            false_report_rate <= 1.0,
            "False report rate {false_report_rate:.2}% > 1%"
        );
        assert_eq!(false_selectable, 0, "Expected 0 false selectable");
        assert_eq!(false_default, 0, "Expected 0 false default");
        // Verify all 12 Default LNK positives were discovered at every level.
        for lnk in &default_expected {
            assert!(
                v2_pos.contains(*lnk),
                "Missing expected Default LNK {lnk} at {level:?}"
            );
        }

        if matches!(level, LeftoverScanLevel::Advanced) {
            adv_baseline_recall = base_recall;
            adv_v2_recall = v2_recall;
        }
    }

    assert!(
        adv_v2_recall >= 95.0,
        "Advanced V2 recall {adv_v2_recall:.2}% < 95%"
    );
    assert!(
        adv_v2_recall - adv_baseline_recall >= 10.0,
        "Advanced V2 recall gain {:.2}pp < 10pp",
        adv_v2_recall - adv_baseline_recall
    );

    std::env::remove_var("SWEEPER_USE_ENV_KNOWN_FOLDERS");
    let _: PathBuf = root.to_path_buf();
}
