#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Datelike, TimeZone, Utc};
use sweeper_core::cli_parser::{
    parse_cli_line, tokenize_cli_line, wildcard_to_regex, BrowserId, CliBinaryName, ExportFormat,
    ParsedCliCommand, ScanLevel,
};
use sweeper_core::sandbox::{
    resolve_native_windows_targets, to_windows_display_path, SCAN_TARGETS,
};
use sweeper_core::scanner::{scan_directory_stream, StreamScanOptions};
use sweeper_core::schedule::{compare_semver, compute_next_run, resolve_locale, ScheduleTimeInput};
use sweeper_core::security::{
    is_path_confined, is_protected_browser_data_path, is_valid_github_segment,
    sanitize_github_release_url, sanitize_single_file_name,
};
use sweeper_core::shredder::shred_file_secure;
use sweeper_core::store::{
    AppStore, OnboardingPatch, PreferencesPatch, OFFICIAL_GITHUB_OWNER, OFFICIAL_GITHUB_REPO,
};
use sweeper_core::types::{
    EngineProfileTier, EnvironmentMode, JunkCategoryId, LanguagePreference, ResolvedLanguage,
    ScheduleCadence, ShredAlgorithm, ThemeMode,
};
use sweeper_core::updater::{select_best_windows_asset, GitHubAssetPayload};
use sweeper_core::windows_system::{
    compute_auto_engine_profile, is_loopback_host_header, resolve_environment_mode,
};

#[test]
fn security_path_confinement_rejects_traversal_and_sibling_prefixes() {
    let base = Path::new(r"C:\tmp\sweeper-sandbox");
    assert!(is_path_confined(
        base,
        Path::new(r"C:\tmp\sweeper-sandbox\C\Windows\Temp\a.tmp")
    ));
    assert!(!is_path_confined(
        base,
        Path::new(r"C:\tmp\sweeper-sandbox-evil\a.tmp")
    ));
    assert!(!is_path_confined(
        base,
        Path::new(r"C:\tmp\sweeper-sandbox\..\etc\passwd")
    ));
    assert!(!is_path_confined(base, base));
}

#[test]
fn security_sanitize_single_file_name_blocks_traversal_and_hidden() {
    assert_eq!(
        sanitize_single_file_name("sample_secret.txt", "fallback.txt"),
        "sample_secret.txt"
    );
    assert_eq!(
        sanitize_single_file_name("..", "fallback.txt"),
        "fallback.txt"
    );
    assert_eq!(
        sanitize_single_file_name(".", "fallback.txt"),
        "fallback.txt"
    );
    assert_eq!(
        sanitize_single_file_name("...", "fallback.txt"),
        "fallback.txt"
    );
    assert_eq!(
        sanitize_single_file_name(".hidden", "fallback.txt"),
        "hidden"
    );
    assert_eq!(
        sanitize_single_file_name("..hidden", "fallback.txt"),
        "hidden"
    );
    assert_eq!(
        sanitize_single_file_name("../../etc/passwd", "fallback.txt"),
        "passwd"
    );
    assert_eq!(
        sanitize_single_file_name("foo/bar/baz.log", "fallback.txt"),
        "baz.log"
    );
}

#[test]
fn security_github_segment_and_url_validation() {
    assert!(is_valid_github_segment("rradaa"));
    assert!(is_valid_github_segment("sweeperwin"));
    assert!(!is_valid_github_segment("../evil"));
    assert!(!is_valid_github_segment("repo?foo=bar"));

    assert_eq!(
        sanitize_github_release_url("https://github.com/rradaa/sweeperwin/releases/tag/v1.0.0")
            .as_deref(),
        Some("https://github.com/rradaa/sweeperwin/releases/tag/v1.0.0")
    );
    assert_eq!(
        sanitize_github_release_url(
            "https://objects.githubusercontent.com/release/SweeperWin-Setup.exe"
        )
        .as_deref(),
        Some("https://objects.githubusercontent.com/release/SweeperWin-Setup.exe")
    );
    assert!(
        sanitize_github_release_url("https://user:pass@github.com/rradaa/sweeperwin").is_none()
    );
    assert!(sanitize_github_release_url("javascript:alert(1)").is_none());
    assert!(sanitize_github_release_url("http://127.0.0.1:8080/release").is_none());
    assert!(sanitize_github_release_url("https://evil.com/SweeperWin-Setup.exe").is_none());
}

#[test]
fn schedule_compare_semver_follows_semver_2() {
    assert_eq!(compare_semver("1.3.0", "1.2.0"), Ordering::Greater);
    assert_eq!(compare_semver("v2.0.0", "1.9.9"), Ordering::Greater);
    assert_eq!(compare_semver("1.2.0", "1.2.0"), Ordering::Equal);
    assert_eq!(compare_semver("1.1.9", "1.2.0"), Ordering::Less);
    assert_eq!(compare_semver("1.2.0", "1.2.0-beta.1"), Ordering::Greater);
    assert_eq!(compare_semver("1.2.0-alpha.1", "1.2.0"), Ordering::Less);
    assert_eq!(
        compare_semver("1.0.0-beta.10", "1.0.0-beta.2"),
        Ordering::Greater
    );
    assert_eq!(
        compare_semver("1.0.0-beta.2", "1.0.0-beta.10"),
        Ordering::Less
    );
}

#[test]
fn schedule_compute_next_run_daily_weekly_monthly_and_idle() {
    let ref_dt = Utc.with_ymd_and_hms(2026, 12, 25, 10, 0, 0).unwrap();

    let daily_iso = compute_next_run(
        ScheduleTimeInput {
            cadence: ScheduleCadence::Daily,
            time_of_day: "23:30",
            day_of_week: 0,
            day_of_month: 1,
        },
        ref_dt,
    );
    let daily_dt = DateTime::parse_from_rfc3339(&daily_iso)
        .unwrap()
        .with_timezone(&Utc);
    assert!(daily_dt > ref_dt);

    let weekly_iso = compute_next_run(
        ScheduleTimeInput {
            cadence: ScheduleCadence::Weekly,
            time_of_day: "03:00",
            day_of_week: 0,
            day_of_month: 1,
        },
        ref_dt,
    );
    let weekly_local = DateTime::parse_from_rfc3339(&weekly_iso)
        .unwrap()
        .with_timezone(&chrono::Local);
    assert_eq!(weekly_local.weekday().num_days_from_sunday(), 0);
    assert!(weekly_local.with_timezone(&Utc) > ref_dt);

    let monthly_iso = compute_next_run(
        ScheduleTimeInput {
            cadence: ScheduleCadence::Monthly,
            time_of_day: "04:00",
            day_of_week: 0,
            day_of_month: 15,
        },
        ref_dt,
    );
    let monthly_local = DateTime::parse_from_rfc3339(&monthly_iso)
        .unwrap()
        .with_timezone(&chrono::Local);
    assert_eq!(monthly_local.day(), 15);
    assert!(monthly_local.with_timezone(&Utc) > ref_dt);

    let idle_iso = compute_next_run(
        ScheduleTimeInput {
            cadence: ScheduleCadence::OnIdle,
            time_of_day: "00:00",
            day_of_week: 0,
            day_of_month: 1,
        },
        ref_dt,
    );
    let idle_dt = DateTime::parse_from_rfc3339(&idle_iso)
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!((idle_dt - ref_dt).num_minutes(), 15);
}

#[test]
fn schedule_resolve_locale_auto_detects_tr_and_en() {
    assert_eq!(
        resolve_locale(LanguagePreference::Auto, &["tr-TR", "en-US"]),
        ResolvedLanguage::Tr
    );
    assert_eq!(
        resolve_locale(LanguagePreference::Auto, &["tr_TR.UTF-8"]),
        ResolvedLanguage::Tr
    );
    assert_eq!(
        resolve_locale(LanguagePreference::Auto, &["en-GB", "tr-TR"]),
        ResolvedLanguage::En
    );
    assert_eq!(
        resolve_locale(LanguagePreference::Auto, &["de-DE"]),
        ResolvedLanguage::En
    );
    assert_eq!(
        resolve_locale(LanguagePreference::Tr, &["en-US"]),
        ResolvedLanguage::Tr
    );
    assert_eq!(
        resolve_locale(LanguagePreference::En, &["tr-TR"]),
        ResolvedLanguage::En
    );
}

#[test]
fn updater_select_best_windows_asset_prioritizes_setup_and_blocks_evil() {
    let selected = select_best_windows_asset(&[
        GitHubAssetPayload {
            name: Some("SweeperWin-1.1.0-portable.zip".into()),
            size: Some(15_000_000),
            content_type: None,
            browser_download_url: Some(
                "https://github.com/rradaa/sweeperwin/releases/download/v1.1.0/SweeperWin-1.1.0-portable.zip".into(),
            ),
        },
        GitHubAssetPayload {
            name: Some("SweeperWin-1.1.0-win-x64-Setup.exe".into()),
            size: Some(22_000_000),
            content_type: None,
            browser_download_url: Some(
                "https://github.com/rradaa/sweeperwin/releases/download/v1.1.0/SweeperWin-1.1.0-win-x64-Setup.exe".into(),
            ),
        },
        GitHubAssetPayload {
            name: Some("Evil-Setup.exe".into()),
            size: Some(1000),
            content_type: None,
            browser_download_url: Some("https://evil.example.com/Evil-Setup.exe".into()),
        },
    ])
    .unwrap();
    assert_eq!(selected.name, "SweeperWin-1.1.0-win-x64-Setup.exe");

    let setup_over_portable = select_best_windows_asset(&[
        GitHubAssetPayload {
            name: Some("SweeperWin-Portable-1.1.0.exe".into()),
            size: Some(68_000_000),
            content_type: None,
            browser_download_url: Some(
                "https://github.com/rradaa/sweeperwin/releases/download/v1.1.0/SweeperWin-Portable-1.1.0.exe".into(),
            ),
        },
        GitHubAssetPayload {
            name: Some("SweeperWin-Setup-1.1.0.exe".into()),
            size: Some(70_000_000),
            content_type: None,
            browser_download_url: Some(
                "https://github.com/rradaa/sweeperwin/releases/download/v1.1.0/SweeperWin-Setup-1.1.0.exe".into(),
            ),
        },
    ])
    .unwrap();
    assert_eq!(setup_over_portable.name, "SweeperWin-Setup-1.1.0.exe");

    assert!(select_best_windows_asset(&[GitHubAssetPayload {
        name: Some("SweeperWin-Setup.exe".into()),
        size: Some(1000),
        content_type: None,
        browser_download_url: Some("https://evil.example.com/SweeperWin-Setup.exe".into()),
    }])
    .is_none());
}

#[tokio::test]
async fn scanner_and_shredder_stream_filter_and_3pass_dod() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let sub_dir = root.join("C").join("Windows").join("Temp");
    tokio::fs::create_dir_all(&sub_dir).await.unwrap();

    let file_a = sub_dir.join("old_junk.tmp");
    let file_b = sub_dir.join("fresh_junk.tmp");
    let file_no_ext = sub_dir.join("README_NO_EXT");
    tokio::fs::write(&file_a, vec![0x61u8; 4096]).await.unwrap();
    tokio::fs::write(&file_b, vec![0x62u8; 2048]).await.unwrap();
    tokio::fs::write(&file_no_ext, vec![0x63u8; 1024])
        .await
        .unwrap();

    let ten_days_ago = SystemTime::now() - Duration::from_secs(10 * 86_400);
    std::fs::File::options()
        .write(true)
        .open(&file_a)
        .unwrap()
        .set_modified(ten_days_ago)
        .unwrap();

    let full_scan = scan_directory_stream(
        &sub_dir,
        Some(root),
        JunkCategoryId::WindowsTemp,
        StreamScanOptions {
            min_file_age_days: 0,
            low_priority_yield: false,
            extensions: Some(&[".tmp"]),
            max_collected_files: 250,
        },
    )
    .await;
    assert_eq!(full_scan.file_count, 2);
    assert_eq!(full_scan.total_bytes, 6144);
    assert!(!full_scan
        .files
        .iter()
        .any(|f| f.file_name == "README_NO_EXT"));

    let aged_scan = scan_directory_stream(
        &sub_dir,
        Some(root),
        JunkCategoryId::WindowsTemp,
        StreamScanOptions {
            min_file_age_days: 5,
            low_priority_yield: false,
            extensions: Some(&[".tmp"]),
            max_collected_files: 250,
        },
    )
    .await;
    assert_eq!(aged_scan.file_count, 1);
    assert_eq!(aged_scan.files[0].file_name, "old_junk.tmp");

    let shred_res = shred_file_secure(
        root,
        "C/Windows/Temp/old_junk.tmp",
        ShredAlgorithm::Dod3Pass,
        32,
        None,
        None,
    )
    .await;
    assert!(shred_res.success, "shred failed: {:?}", shred_res.error);
    assert_eq!(shred_res.passes.len(), 3);
    assert!(shred_res
        .passes
        .iter()
        .all(|p| p.verified && p.bytes_written == 4096));
    assert!(!file_a.exists());
}

#[tokio::test]
async fn store_migrates_legacy_repo_and_handles_concurrent_writes() {
    let temp = tempfile::tempdir().unwrap();
    let cfg_path = temp.path().join("config.json");

    tokio::fs::write(
        &cfg_path,
        serde_json::json!({
            "updater": {
                "githubOwner": "microsoft",
                "githubRepo": "PowerToys",
                "autoCheckOnStartup": true
            },
            "preferences": {
                "theme": "monochrome",
                "language": "tr"
            }
        })
        .to_string(),
    )
    .await
    .unwrap();

    let store = Arc::new(AppStore::new(cfg_path.clone()));
    let migrated = store.load_state().await.unwrap();
    assert_eq!(migrated.updater.github_owner, OFFICIAL_GITHUB_OWNER);
    assert_eq!(migrated.updater.github_repo, OFFICIAL_GITHUB_REPO);
    assert_eq!(migrated.preferences.theme, ThemeMode::Siyah);
    assert_eq!(migrated.preferences.language, LanguagePreference::Tr);

    let s1 = Arc::clone(&store);
    let s2 = Arc::clone(&store);
    let (r1, r2) = tokio::join!(
        s1.update_preferences(PreferencesPatch {
            theme: Some(ThemeMode::Mavi),
            ..Default::default()
        }),
        s2.update_onboarding(OnboardingPatch {
            completed: Some(true),
            completed_at: Some(Some("2026-12-25T10:00:00.000Z".into())),
            legal_accepted: Some(true),
            legal_accepted_at: Some(Some("2026-12-25T10:00:00.000Z".into())),
            legal_version: Some("1.0".into()),
        })
    );
    assert!(r1.is_ok());
    assert!(r2.is_ok());

    let reloaded = AppStore::new(cfg_path.clone()).load_state().await.unwrap();
    assert!(reloaded.onboarding.completed);
    assert!(reloaded.onboarding.legal_accepted);
    assert_eq!(reloaded.preferences.theme, ThemeMode::Mavi);

    tokio::fs::write(
        &cfg_path,
        serde_json::json!({
            "updater": { "githubOwner": "rradaa", "githubRepo": "sweeperwin" }
        })
        .to_string(),
    )
    .await
    .unwrap();
    let migrated_case = AppStore::new(cfg_path).load_state().await.unwrap();
    assert_eq!(migrated_case.updater.github_owner, "rradaa");
    assert_eq!(migrated_case.updater.github_repo, "SweeperWin");
}

#[test]
fn windows_system_env_mode_and_loopback_guard() {
    assert_eq!(
        resolve_environment_mode("win32", None),
        EnvironmentMode::WindowsNative
    );
    assert_eq!(
        resolve_environment_mode("windows", Some("true")),
        EnvironmentMode::WindowsNative
    );
    assert_eq!(
        resolve_environment_mode("win32", Some("false")),
        EnvironmentMode::WindowsSandbox
    );
    assert_eq!(
        resolve_environment_mode("linux", Some("true")),
        EnvironmentMode::WindowsSandbox
    );
    assert_eq!(
        resolve_environment_mode("darwin", None),
        EnvironmentMode::WindowsSandbox
    );

    assert!(is_loopback_host_header(Some("127.0.0.1:3000")));
    assert!(is_loopback_host_header(Some("localhost:51234")));
    assert!(is_loopback_host_header(Some("[::1]:3000")));
    assert!(!is_loopback_host_header(Some("evil.example.com:3000")));
    assert!(!is_loopback_host_header(Some("192.168.1.50:3000")));
}

#[test]
fn sandbox_native_windows_target_resolution() {
    let browser = SCAN_TARGETS
        .iter()
        .find(|t| t.id == JunkCategoryId::BrowserCache)
        .unwrap();
    let dumps = SCAN_TARGETS
        .iter()
        .find(|t| t.id == JunkCategoryId::CrashDumps)
        .unwrap();

    let mut env = HashMap::new();
    env.insert(
        "LOCALAPPDATA".into(),
        r"C:\Users\Alice\AppData\Local".into(),
    );
    env.insert("WINDIR".into(), r"C:\Windows".into());
    env.insert("TEMP".into(), r"C:\Users\Alice\AppData\Local\Temp".into());

    let browser_dirs = resolve_native_windows_targets(browser, &env, r"C:\Users\Alice");
    assert!(browser_dirs
        .iter()
        .any(|d| d.contains("Edge") && d.contains("Cache")));
    assert!(browser_dirs
        .iter()
        .any(|d| d.contains("Chrome") && d.contains("Cache")));
    assert!(browser_dirs.iter().any(|d| d.contains("Brave")));
    assert!(browser.allow_extensionless_in_native);

    let dump_dirs = resolve_native_windows_targets(dumps, &env, r"C:\Users\Alice");
    assert_eq!(dump_dirs.len(), 2);
    assert!(dump_dirs.iter().any(|d| d.contains("Minidump")));

    assert_eq!(
        to_windows_display_path(r"D:\Logs\trace.tmp"),
        r"D:\Logs\trace.tmp"
    );
    assert_eq!(
        to_windows_display_path("C:/Users/Alice/test.log"),
        r"C:\Users\Alice\test.log"
    );
}

#[test]
fn security_browser_login_and_session_data_strictly_protected() {
    let must_protect = [
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data-journal",
        r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies",
        r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Web Data",
        r"C:\Users\Alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\History",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Bookmarks",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Local Storage\leveldb\000003.log",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\IndexedDB\https_example.com.indexeddb.leveldb\000005.ldb",
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Sessions\Session_1337",
        r"C:\Users\Alice\AppData\Roaming\Opera Software\Opera Stable\Preferences",
        r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\logins.json",
        r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db",
    ];
    for p in must_protect {
        assert!(
            is_protected_browser_data_path(p),
            "Expected protected path to be blocked: {p}"
        );
    }

    let safe_caches = [
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_0001ab",
        r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Code Cache\js\a1b2c3d4",
        r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\GPUCache\data_1",
        r"C:\Users\Alice\AppData\Roaming\Opera Software\Opera Stable\Cache\Cache_Data\data_2",
        r"C:\Users\Alice\AppData\Local\Temp\setup_temp_file.tmp",
    ];
    for p in safe_caches {
        assert!(
            !is_protected_browser_data_path(p),
            "Expected safe cache path to be allowed: {p}"
        );
    }
}

#[test]
fn windows_system_auto_engine_profile_tiers() {
    let eco = compute_auto_engine_profile(2, 4 * 1024u64.pow(3));
    assert_eq!(eco.profile_tier, EngineProfileTier::Eco);
    assert_eq!(eco.concurrency_limit, 2);
    assert_eq!(eco.shred_chunk_size_kb, 32);

    let balanced = compute_auto_engine_profile(4, 8 * 1024u64.pow(3));
    assert_eq!(balanced.profile_tier, EngineProfileTier::Balanced);
    assert_eq!(balanced.concurrency_limit, 4);
    assert_eq!(balanced.shred_chunk_size_kb, 64);

    let perf = compute_auto_engine_profile(12, 32 * 1024u64.pow(3));
    assert_eq!(perf.profile_tier, EngineProfileTier::Performance);
    assert_eq!(perf.concurrency_limit, 6);
    assert_eq!(perf.shred_chunk_size_kb, 128);
}

#[test]
fn cli_parser_supports_xcmd_and_xuninpro_commands() {
    let tokens = tokenize_cli_line(r#"XCmd /m "*Adobe*" /i /u"#);
    assert_eq!(tokens, vec!["XCmd", "/m", "*Adobe*", "/i", "/u"]);

    let re = wildcard_to_regex("*Adobe*").unwrap();
    assert!(re.is_match("Adobe Acrobat Reader"));
    assert!(!re.is_match("7-Zip"));

    assert_eq!(
        parse_cli_line(r#"XCmd /m "*Zip*" /i"#).unwrap(),
        ParsedCliCommand::XCmdList {
            match_pattern: "*Zip*".into(),
            show_install_path: true,
            show_uninstall_command: false,
            page_pause: false,
        }
    );

    assert_eq!(
        parse_cli_line(
            r#"XUninPro /mu "7-Zip 24.08" /path "C:\Program Files\7-Zip" /mode Advanced /64"#
        )
        .unwrap(),
        ParsedCliCommand::StandardUninstall {
            binary: CliBinaryName::XUninPro,
            program_name: "7-Zip 24.08".into(),
            install_path: Some(r"C:\Program Files\7-Zip".into()),
            mode: ScanLevel::Advanced,
            architecture: Some("x64"),
        }
    );

    let trailing_slash_err =
        parse_cli_line(r#"XUninPro /mu "7-Zip" /path "C:\Program Files\7-Zip\""#).unwrap_err();
    assert_eq!(trailing_slash_err.error_code, 87);
    assert!(trailing_slash_err.warning_hint.is_some());

    assert_eq!(
        parse_cli_line(r#"XUnPro /export "C:\Exports\apps.html" /all"#).unwrap(),
        ParsedCliCommand::ExportList {
            binary: CliBinaryName::XUnPro,
            file_path: r"C:\Exports\apps.html".into(),
            include_all: true,
            include_traced: false,
            format: ExportFormat::Html,
        }
    );

    assert_eq!(
        parse_cli_line(r#"XUninPro /be "uBlock;Dark" /chrome /edge "Default""#).unwrap(),
        ParsedCliCommand::BrowserExtensions {
            binary: CliBinaryName::XUninPro,
            extension_names: vec!["uBlock".into(), "Dark".into()],
            browsers: vec![BrowserId::Chrome, BrowserId::Edge],
            profile_name: Some("Default".into()),
        }
    );

    let empty_be_err = parse_cli_line(r#"XUninPro /be ";;;""#).unwrap_err();
    assert_eq!(empty_be_err.error_code, 87);
}

#[tokio::test]
async fn store_backs_up_corrupt_config_and_updates_schedules_atomically() {
    let dir = tempfile::TempDir::new().unwrap();
    let cfg = dir.path().join("config.json");
    tokio::fs::write(&cfg, "{invalid-json").await.unwrap();

    let store = AppStore::new(cfg.clone());
    let loaded = store.load_state().await.unwrap();
    assert_eq!(loaded.schema_version, 3);

    // Corrupt file must have been backed up before replacement
    let mut found_backup = false;
    let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("config.json.corrupt.") && name.ends_with(".bak") {
            found_backup = true;
            break;
        }
    }
    assert!(found_backup, "expected corrupt config backup file to exist");

    // Atomic update_schedules preserves concurrent changes
    let (added, schedules) = store
        .update_schedules(|list| {
            let id = "sched_atomic_test".to_string();
            list.push(sweeper_core::types::CleanupSchedule {
                id: id.clone(),
                name: "Atomic Test".into(),
                enabled: true,
                cadence: sweeper_core::types::ScheduleCadence::Daily,
                time_of_day: "04:00".into(),
                day_of_week: 0,
                day_of_month: 1,
                categories: vec![sweeper_core::types::JunkCategoryId::UserTemp],
                min_file_age_days: 0,
                use_secure_shred: false,
                shred_algorithm: ShredAlgorithm::Zero1Pass,
                last_run_at: None,
                next_run_at: "2026-12-27T04:00:00.000Z".into(),
                created_at: "2026-12-26T00:00:00.000Z".into(),
            });
            id
        })
        .await
        .unwrap();
    assert!(schedules.iter().any(|s| s.id == added));

    // Combined snapshot + background update writes cleanly in one call
    let bg = store
        .save_scan_snapshot_and_background(
            None,
            sweeper_core::store::BackgroundScanPatch {
                last_files_found: Some(42),
                last_reclaimable_bytes: Some(12345),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(bg.last_files_found, 42);
    assert_eq!(bg.last_reclaimable_bytes, 12345);
}

static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn shred_batch_dedupes_normalized_paths_and_preserves_display_path() {
    let _env_guard = ENV_LOCK.lock().await;
    let prev = std::env::var("SWEEPER_NATIVE_WINDOWS").ok();
    std::env::set_var("SWEEPER_NATIVE_WINDOWS", "false");

    let sandbox = sweeper_core::sandbox::sandbox_root();
    let rel_fwd = "C/Windows/Temp/dedupe_test_file.tmp";
    let rel_bs = r"C\Windows\Temp\dedupe_test_file.tmp";
    let abs = sandbox.join(rel_fwd);
    if let Some(parent) = abs.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    tokio::fs::write(&abs, vec![0xab; 1024]).await.unwrap();

    let approved = sweeper_core::scanner::UserApprovedFiles::new();
    let job = sweeper_core::shredder::execute_shred_batch(
        &[rel_fwd.to_string(), rel_bs.to_string()],
        ShredAlgorithm::Zero1Pass,
        32,
        &approved,
    )
    .await;

    match prev {
        Some(v) => std::env::set_var("SWEEPER_NATIVE_WINDOWS", v),
        None => std::env::remove_var("SWEEPER_NATIVE_WINDOWS"),
    }

    assert_eq!(
        job.results.len(),
        1,
        "normalized duplicate path should be deduplicated"
    );
    assert!(job.results[0].success);
    assert_eq!(
        job.results[0].display_path,
        r"C:\Windows\Temp\dedupe_test_file.tmp"
    );
}

#[tokio::test]
async fn tools_duplicate_two_phase_scan_and_confined_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Downloads");
    let outside = tmp.path().join("Outside");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Two identical 20 KB files (true duplicates)
    let mut payload_a = vec![0x42u8; 20_480];
    let dup1 = root.join("alpha.bin");
    let dup2 = root.join("sub").join("alpha_copy.bin");
    std::fs::write(&dup1, &payload_a).unwrap();
    std::fs::write(&dup2, &payload_a).unwrap();

    // Same size (20 KB), same first/last 4 KB, different middle byte -> must NOT be duplicate!
    payload_a[10_000] = 0x99;
    let same_edges_diff_mid = root.join("beta.bin");
    std::fs::write(&same_edges_diff_mid, &payload_a).unwrap();

    // Same size (20 KB), different first byte -> rejected by partial hash phase
    let mut payload_c = vec![0x42u8; 20_480];
    payload_c[0] = 0x11;
    let diff_head = root.join("gamma.bin");
    std::fs::write(&diff_head, &payload_c).unwrap();

    // Small file (< 4 KB) duplicated -> ignored by size threshold
    std::fs::write(root.join("tiny1.txt"), vec![0x55u8; 1024]).unwrap();
    std::fs::write(root.join("tiny2.txt"), vec![0x55u8; 1024]).unwrap();

    // File outside allowed root
    let outside_file = outside.join("secret.txt");
    std::fs::write(&outside_file, vec![0x77u8; 8192]).unwrap();

    let scan = sweeper_core::tools::scan_duplicates_in_roots(std::slice::from_ref(&root));
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.duplicate_count, 1);
    assert_eq!(scan.reclaimable_bytes, 20_480);

    // Explicit cleanup must refuse files outside allowed root
    let (removed_out, freed_out) = sweeper_core::tools::clean_duplicates_in_roots(
        vec![outside_file.to_string_lossy().into_owned()],
        std::slice::from_ref(&root),
    )
    .await;
    assert_eq!(removed_out, 0);
    assert_eq!(freed_out, 0);
    assert!(outside_file.exists());

    // Auto cleanup deletes exactly 1 duplicate and keeps the other + non-duplicates
    let (removed, freed) =
        sweeper_core::tools::clean_duplicates_in_roots(Vec::new(), std::slice::from_ref(&root))
            .await;
    assert_eq!(removed, 1);
    assert_eq!(freed, 20_480);
    assert!(same_edges_diff_mid.exists());
    assert!(diff_head.exists());
}

#[tokio::test]
async fn programs_extension_removal_blocks_traversal_and_outside_paths() {
    let err = sweeper_core::programs::remove_browser_extension(
        r"C:\Windows\System32\Extensions\..\..\notepad.exe",
        "Evil",
        "Chrome",
        false,
        false,
    )
    .await;
    assert!(err.is_err());

    let err_empty =
        sweeper_core::programs::remove_browser_extension("", "Empty", "Chrome", false, false).await;
    assert!(err_empty.is_err());
}

#[tokio::test]
async fn tools_toggle_autorun_rejects_unsafe_names() {
    let err_empty = sweeper_core::tools::toggle_autorun_item("HKCU\\Run::x", "", false).await;
    assert!(err_empty.is_err());

    let err_null =
        sweeper_core::tools::toggle_autorun_item("HKCU\\Run::x", "bad\0name", false).await;
    assert!(err_null.is_err());

    let err_newline =
        sweeper_core::tools::toggle_autorun_item("HKCU\\Run::x", "bad\nname", false).await;
    assert!(err_newline.is_err());

    #[cfg(windows)]
    {
        let err_trav =
            sweeper_core::tools::toggle_autorun_item("startup::x", r"..\evil.lnk", false).await;
        assert!(err_trav.is_err());

        // Nonexistent startup item and nonexistent registry value must return Ok(false), not Ok(true)
        let missing_startup = sweeper_core::tools::toggle_autorun_item(
            "startup::nonexistent_sweeper_test.lnk",
            "nonexistent_sweeper_test_99999.lnk",
            false,
        )
        .await
        .unwrap();
        assert!(!missing_startup);

        let missing_reg = sweeper_core::tools::toggle_autorun_item(
            "HKCU\\Run::NonExistentSweeperTestKey99999",
            "NonExistentSweeperTestKey99999",
            false,
        )
        .await
        .unwrap();
        assert!(!missing_reg);
    }
}

#[test]
fn programs_force_uninstall_dir_guard_blocks_system_and_traversal_paths() {
    use std::path::Path;
    use sweeper_core::programs::is_safe_force_uninstall_dir;

    let blocked = [
        r"C:\",
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Program Files\Common Files",
        r"C:\Program Files\..\Windows",
        r"C:\Program Files\..\Windows\System32",
        r"C:\ProgramData",
        r"C:\Users",
        r"relative\path",
    ];
    for p in blocked {
        assert!(
            !is_safe_force_uninstall_dir(Path::new(p)),
            "Expected force-uninstall guard to block: {p}"
        );
    }

    if let Ok(profile) = std::env::var("USERPROFILE") {
        assert!(!is_safe_force_uninstall_dir(Path::new(&profile)));
        assert!(!is_safe_force_uninstall_dir(
            &Path::new(&profile).join("Desktop")
        ));
        assert!(!is_safe_force_uninstall_dir(
            &Path::new(&profile).join("Documents")
        ));
    }

    assert!(is_safe_force_uninstall_dir(Path::new(
        r"C:\Program Files\ExampleVendor\ExampleApp"
    )));
}

#[tokio::test]
async fn backup_prune_snapshots_deletes_evicted_files_by_count_and_quota() {
    use sweeper_core::backup::{prune_snapshots_in_dir, BackupSnapshot};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();

    let f1 = dir.join("b1.reg");
    let f2 = dir.join("b2.reg");
    let f3 = dir.join("b3.reg");
    let f4 = dir.join("b4.reg");
    for f in [&f1, &f2, &f3, &f4] {
        tokio::fs::write(f, vec![0x30u8; 500]).await.unwrap();
    }

    let make_snap = |id: &str, file: &str, sz: u64| BackupSnapshot {
        id: id.into(),
        name: id.into(),
        kind: "registry".into(),
        file_name: file.into(),
        created_at: "2026-12-26T10:00:00.000Z".into(),
        size_bytes: sz,
        restorable: true,
        ..Default::default()
    };

    // Newest first: b1 (newest) .. b4 (oldest)
    let mut snaps = vec![
        make_snap("bkp_1", "b1.reg", 500),
        make_snap("bkp_2", "b2.reg", 500),
        make_snap("bkp_3", "b3.reg", 500),
        make_snap("bkp_4", "b4.reg", 500),
    ];

    // Prune to max_count=3 and quota=1000 bytes -> keeps b1 & b2, deletes b3 & b4 on disk
    let deleted = prune_snapshots_in_dir(dir, &mut snaps, 3, 1_000).await;
    assert_eq!(deleted, 2);
    assert_eq!(snaps.len(), 2);
    assert!(f1.exists());
    assert!(f2.exists());
    assert!(!f3.exists());
    assert!(!f4.exists());
}

#[test]
fn leftovers_token_extraction_and_version_stripping() {
    use sweeper_core::leftovers::extract_program_tokens;

    let tokens = extract_program_tokens(
        "Acme Studio 12.4.1 (64-bit)",
        "Acme Corp",
        r"C:\Program Files\AcmeStudio",
        r#""C:\Program Files\AcmeStudio\AcmeApp.exe" /uninstall"#,
    );
    assert!(tokens.iter().any(|t| t == "Acme Studio 12.4.1 (64-bit)"));
    assert!(tokens.iter().any(|t| t == "Acme Studio"));
    assert!(tokens.iter().any(|t| t == "AcmeStudio"));
    assert!(tokens.iter().any(|t| t == "AcmeApp"));
    assert!(!tokens.iter().any(|t| t.eq_ignore_ascii_case("uninstall")));
}

#[test]
fn leftovers_cross_check_protects_shared_publishers() {
    use sweeper_core::leftovers::build_protected_publishers;
    use sweeper_core::programs::InstalledProgram;

    let other_apps = vec![InstalledProgram {
        id: "other_1".into(),
        name: "Sibling Tool".into(),
        version: "1.0".into(),
        publisher: "SharedVendor".into(),
        arch: "64-bit".into(),
        size_bytes: 100,
        install_date: "2026-01-01".into(),
        install_location: String::new(),
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
        display_icon: String::new(),
        registry_path: String::new(),
        registry_view: String::new(),
        windows_installer: false,
        is_broken: false,
        kind: "desktop".into(),
    }];

    let prot = build_protected_publishers(&other_apps, "Removed Tool");
    assert!(prot.iter().any(|p| p == "sharedvendor"));
    assert!(prot.iter().any(|p| p == "microsoft"));
    assert!(prot.iter().any(|p| p == "adobe"));
}

#[test]
fn leftovers_confidence_scoring_tiers() {
    use sweeper_core::leftovers::{score_candidate, LeftoverConfidence, LeftoverScanLevel};

    let (s1, c1, sel1) = score_candidate("install_location", LeftoverScanLevel::Safe);
    assert!(s1 >= 85);
    assert_eq!(c1, LeftoverConfidence::Certain);
    assert!(sel1);

    let (s2, c2, sel2_safe) = score_candidate("token_match", LeftoverScanLevel::Safe);
    let (_, _, sel2_mod) = score_candidate("token_match", LeftoverScanLevel::Moderate);
    assert!((60..85).contains(&s2));
    assert_eq!(c2, LeftoverConfidence::Probable);
    assert!(!sel2_safe);
    assert!(!sel2_mod);

    let (s3, c3, sel3) = score_candidate("review", LeftoverScanLevel::Advanced);
    assert!(s3 < 60);
    assert_eq!(c3, LeftoverConfidence::Review);
    assert!(!sel3);
}

#[test]
fn leftovers_fs_scan_protects_shared_publisher_and_catches_child_app() {
    use std::collections::HashSet;
    use sweeper_core::leftovers::{scan_fs_roots_for_tokens, LeftoverScanLevel};

    let tmp = tempfile::tempdir().unwrap();
    let appdata = tmp.path().join("Roaming");
    let shared_pub = appdata.join("SharedVendor");
    let target_child = shared_pub.join("MyOldApp");
    let sibling_child = shared_pub.join("KeepMeApp");
    std::fs::create_dir_all(&target_child).unwrap();
    std::fs::create_dir_all(&sibling_child).unwrap();
    std::fs::write(target_child.join("cache.bin"), vec![1u8; 256]).unwrap();

    let mut protected = HashSet::new();
    protected.insert("sharedvendor".to_string());

    let items = scan_fs_roots_for_tokens(
        &[(appdata, "AppData\\Roaming", false)],
        &["MyOldApp".to_string()],
        "SharedVendor",
        &protected,
        LeftoverScanLevel::Moderate,
    );

    assert_eq!(items.len(), 1);
    assert!(items[0].path.ends_with("MyOldApp"));
    assert_eq!(items[0].size_bytes, 256);
    assert!(!items[0].selected_by_default);
    assert!(!items[0].risk_flags.is_empty());
}

#[test]
fn programs_parse_uninstall_command_variants() {
    use sweeper_core::programs::{
        is_uninstall_exit_code_cancelled, is_uninstall_exit_code_success, parse_uninstall_command,
    };

    let revo = parse_uninstall_command(
        r#""C:\Program Files\VS Revo Group\Revo Uninstaller Pro\unins000.exe" /SILENT /NORESTART"#,
    )
    .unwrap();
    assert_eq!(
        revo.0,
        r"C:\Program Files\VS Revo Group\Revo Uninstaller Pro\unins000.exe"
    );
    assert_eq!(revo.1, vec!["/SILENT", "/NORESTART"]);

    let unquoted =
        parse_uninstall_command(r"C:\Program Files\Vendor Name\App\uninstall.exe /S").unwrap();
    assert_eq!(
        unquoted.0,
        r"C:\Program Files\Vendor Name\App\uninstall.exe"
    );
    assert_eq!(unquoted.1, vec!["/S"]);

    let msi =
        parse_uninstall_command("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}").unwrap();
    assert_eq!(msi.0, "MsiExec.exe");
    assert_eq!(msi.1, vec!["/I{12345678-1234-1234-1234-1234567890AB}"]);

    let bat = parse_uninstall_command(r#""C:\Tools\My Tool\remove.cmd" --quiet"#).unwrap();
    assert_eq!(bat.0, r"C:\Tools\My Tool\remove.cmd");
    assert_eq!(bat.1, vec!["--quiet"]);

    assert!(is_uninstall_exit_code_success(0));
    assert!(is_uninstall_exit_code_success(3010));
    assert!(is_uninstall_exit_code_success(1641));
    assert!(!is_uninstall_exit_code_success(1));
    assert!(is_uninstall_exit_code_cancelled(1223));
    assert!(is_uninstall_exit_code_cancelled(1602));
}

#[test]
fn leftovers_uwp_family_and_extension_id_extraction() {
    use sweeper_core::leftovers::{extract_extension_id, extract_uwp_package_family_name};

    assert_eq!(
        extract_uwp_package_family_name(
            "Microsoft.WindowsCalculator_11.2401.0.0_x64__8wekyb3d8bbwe"
        )
        .as_deref(),
        Some("Microsoft.WindowsCalculator_8wekyb3d8bbwe")
    );
    assert_eq!(extract_uwp_package_family_name("InvalidName"), None);

    assert_eq!(
        extract_extension_id(
            "Chrome:Default:cjpalhdlnbpafiamejdnhcphjbkeiagm",
            r"C:\Users\Test\AppData\Local\Google\Chrome\User Data\Default\Extensions\cjpalhdlnbpafiamejdnhcphjbkeiagm"
        )
        .as_deref(),
        Some("cjpalhdlnbpafiamejdnhcphjbkeiagm")
    );
    assert_eq!(
        extract_extension_id("", r"C:\Profiles\abc\extensions\ublock@raymondhill.net.xpi")
            .as_deref(),
        Some("ublock@raymondhill.net")
    );
}

#[tokio::test]
async fn shredder_shred_directory_secure_destroys_tree() {
    use sweeper_core::shredder::shred_directory_secure;

    let tmp = tempfile::tempdir().unwrap();
    let target_dir = tmp.path().join("SecretFolder");
    let nested = target_dir.join("sub").join("deep");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(target_dir.join("root.txt"), vec![0x41u8; 1024]).unwrap();
    std::fs::write(nested.join("deep.bin"), vec![0x5Au8; 2048]).unwrap();

    let results = shred_directory_secure(
        &target_dir,
        "SecretFolder",
        ShredAlgorithm::Dod3Pass,
        32,
        None,
        None,
    )
    .await;

    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.success));
    assert!(!target_dir.exists());
}

#[test]
fn browser_cache_targets_only_safe_http_cache_dirs() {
    let browser = SCAN_TARGETS
        .iter()
        .find(|t| t.id == JunkCategoryId::BrowserCache)
        .unwrap();
    let mut env = HashMap::new();
    env.insert(
        "LOCALAPPDATA".into(),
        r"C:\Users\Alice\AppData\Local".into(),
    );
    env.insert("APPDATA".into(), r"C:\Users\Alice\AppData\Roaming".into());
    env.insert("WINDIR".into(), r"C:\Windows".into());

    let dirs = resolve_native_windows_targets(browser, &env, r"C:\Users\Alice");
    assert!(dirs
        .iter()
        .any(|d| d.ends_with(r"Chrome\User Data\Default\Cache\Cache_Data")));
    assert!(dirs
        .iter()
        .any(|d| d.ends_with(r"Edge\User Data\Default\Cache\Cache_Data")));
    assert!(dirs
        .iter()
        .any(|d| d.ends_with(r"Brave-Browser\User Data\Default\Cache\Cache_Data")));
    assert!(!dirs.iter().any(|d| d.contains("Code Cache")));
    assert!(!dirs.iter().any(|d| d.contains("GPUCache")));
}

#[test]
fn tools_walk_large_files_finds_above_threshold_and_reports_roots() {
    use sweeper_core::tools::walk_large_files;

    let tmp = tempfile::tempdir().unwrap();
    let sub = tmp.path().join("media");
    std::fs::create_dir_all(&sub).unwrap();
    let big = sub.join("movie.bin");
    let small = tmp.path().join("tiny.txt");
    std::fs::write(&big, vec![0u8; 4096]).unwrap();
    std::fs::write(&small, vec![0u8; 128]).unwrap();

    let res = walk_large_files(&[tmp.path().to_path_buf()], 2048, 5, 1000);
    assert_eq!(res.items.len(), 1);
    assert_eq!(res.items[0].name, "movie.bin");
    assert_eq!(res.items[0].size_bytes, 4096);
    assert_eq!(res.files_scanned, 2);
    assert_eq!(res.scanned_paths.len(), 1);
}

#[cfg(windows)]
#[test]
fn scanner_detects_exclusively_locked_file() {
    use std::os::windows::fs::OpenOptionsExt;
    use sweeper_core::scanner::is_file_locked_or_unremovable;

    let _env_guard = ENV_LOCK.blocking_lock();
    let prev = std::env::var("SWEEPER_NATIVE_WINDOWS").ok();
    std::env::set_var("SWEEPER_NATIVE_WINDOWS", "true");

    let tmp = tempfile::tempdir().unwrap();
    let file_path = tmp.path().join("locked.tmp");
    std::fs::write(&file_path, b"busy").unwrap();

    assert!(!is_file_locked_or_unremovable(&file_path));

    let guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&file_path)
        .unwrap();

    assert!(is_file_locked_or_unremovable(&file_path));
    drop(guard);
    assert!(!is_file_locked_or_unremovable(&file_path));

    match prev {
        Some(v) => std::env::set_var("SWEEPER_NATIVE_WINDOWS", v),
        None => std::env::remove_var("SWEEPER_NATIVE_WINDOWS"),
    }
}

#[tokio::test]
async fn store_defaults_disable_automatic_startup_network_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let store = AppStore::new(tmp.path().join("config.json"));
    let state = store.load_state().await.unwrap();
    assert!(!state.updater.auto_check_on_startup);
}

#[test]
fn programs_expand_env_vars_and_block_extended_critical_dirs() {
    use sweeper_core::programs::{
        expand_windows_env_vars, is_safe_force_uninstall_dir, parse_uninstall_command,
    };

    std::env::set_var("SWEEPER_TEST_PF", r"C:\Program Files");
    let expanded = expand_windows_env_vars(r#""%SWEEPER_TEST_PF%\Acme\uninst.exe" /SILENT"#);
    assert_eq!(expanded, r#""C:\Program Files\Acme\uninst.exe" /SILENT"#);
    let parsed = parse_uninstall_command(r#""%SWEEPER_TEST_PF%\Acme\uninst.exe" /SILENT"#).unwrap();
    assert_eq!(parsed.0, r"C:\Program Files\Acme\uninst.exe");
    assert_eq!(parsed.1, vec!["/SILENT"]);
    std::env::remove_var("SWEEPER_TEST_PF");

    for blocked in [
        r"C:\ProgramData\Microsoft",
        r"C:\ProgramData\Microsoft\Windows",
        r"C:\ProgramData\Package Cache",
        r"C:\Users\Public",
        r"D:\Windows",
        r"D:\Program Files",
    ] {
        assert!(
            !is_safe_force_uninstall_dir(Path::new(blocked)),
            "Expected critical directory to be blocked: {blocked}"
        );
    }
}

#[test]
fn backup_normalize_and_dedupe_registry_keys() {
    use sweeper_core::backup::{collect_unique_reg_backup_keys, normalize_reg_exe_key};

    assert_eq!(
        normalize_reg_exe_key(r"HKCU:\SOFTWARE\ExampleApp").as_deref(),
        Some(r"HKCU\SOFTWARE\ExampleApp")
    );
    assert_eq!(
        normalize_reg_exe_key(r"HKLM:\SOFTWARE\ExampleApp::RunValue").as_deref(),
        Some(r"HKLM\SOFTWARE\ExampleApp")
    );
    assert_eq!(
        normalize_reg_exe_key(r"HKEY_CURRENT_USER\Software\Foo").as_deref(),
        Some(r"HKCU\Software\Foo")
    );
    assert!(normalize_reg_exe_key(r"HKCU:\SOFTWARE\*").is_none());
    assert!(normalize_reg_exe_key(r"HKCU:\SOFTWARE\..\System").is_none());

    let unique = collect_unique_reg_backup_keys(&[
        r"HKCU:\SOFTWARE\ExampleApp".into(),
        r"HKCU\SOFTWARE\ExampleApp::ValA".into(),
        r"HKCU:\SOFTWARE\exampleapp".into(),
        r"HKLM:\SOFTWARE\OtherApp".into(),
    ]);
    assert_eq!(unique.len(), 2);
    assert_eq!(unique[0], r"HKCU\SOFTWARE\ExampleApp");
    assert_eq!(unique[1], r"HKLM\SOFTWARE\OtherApp");
}

#[test]
fn programs_detect_squirrel_info_and_descendant_pids() {
    use sweeper_core::programs::{collect_descendant_pids, detect_squirrel_info};

    let tmp = tempfile::tempdir().unwrap();
    let app_root = tmp.path().join("Discord");
    let ver_dir = app_root.join("app-1.0.9001");
    std::fs::create_dir_all(app_root.join("packages")).unwrap();
    std::fs::create_dir_all(&ver_dir).unwrap();
    std::fs::write(app_root.join("Update.exe"), b"MZ").unwrap();

    let uninst = format!(r#""{}" --uninstall"#, app_root.join("Update.exe").display());
    let detected = detect_squirrel_info("", &uninst).expect("expected Squirrel detection");
    assert_eq!(detected.root_dir, app_root);
    assert!(detected.has_packages_dir);
    assert!(!detected.has_setup_log);

    // Also works when InstallLocation points to app-<version> subfolder
    let detected_from_ver =
        detect_squirrel_info(&ver_dir.to_string_lossy(), "").expect("expected Squirrel from app-*");
    assert_eq!(detected_from_ver.root_dir, app_root);

    // Process tree descendant collection (root 10 -> 20, 30; 20 -> 40; unrelated 99)
    let snap = vec![
        (10, Some(1)),
        (20, Some(10)),
        (30, Some(10)),
        (40, Some(20)),
        (99, Some(5)),
    ];
    let mut children = collect_descendant_pids(10, &snap);
    children.sort();
    assert_eq!(children, vec![20, 30, 40]);
}

#[test]
fn leftovers_cross_app_install_path_veto_and_word_boundary_matching() {
    use sweeper_core::leftovers::{
        build_protected_install_paths, is_path_conflicting_with_installed, match_token_detail,
    };
    use sweeper_core::programs::InstalledProgram;

    let others = vec![
        InstalledProgram {
            id: "keep_id".into(),
            name: "Keep Suite".into(),
            version: "1.0".into(),
            publisher: "Acme".into(),
            arch: "64-bit".into(),
            size_bytes: 100,
            install_date: "2026-01-01".into(),
            install_location: r"C:\Program Files\Acme\KeepSuite".into(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            display_icon: String::new(),
            registry_path: String::new(),
            registry_view: String::new(),
            windows_installer: false,
            is_broken: false,
            kind: "desktop".into(),
        },
        InstalledProgram {
            id: "target_id".into(),
            name: "Old Tool".into(),
            version: "1.0".into(),
            publisher: "Acme".into(),
            arch: "64-bit".into(),
            size_bytes: 100,
            install_date: "2026-01-01".into(),
            install_location: r"C:\Program Files\Acme\OldTool".into(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            display_icon: String::new(),
            registry_path: String::new(),
            registry_view: String::new(),
            windows_installer: false,
            is_broken: false,
            kind: "desktop".into(),
        },
    ];

    let prot = build_protected_install_paths(&others, "Old Tool", "target_id");
    assert!(is_path_conflicting_with_installed(
        Path::new(r"C:\Program Files\Acme\KeepSuite"),
        &prot
    ));
    assert!(is_path_conflicting_with_installed(
        Path::new(r"C:\Program Files\Acme\KeepSuite\sub"),
        &prot
    ));
    assert!(is_path_conflicting_with_installed(
        Path::new(r"C:\Program Files\Acme"),
        &prot
    ));
    assert!(!is_path_conflicting_with_installed(
        Path::new(r"C:\Program Files\Acme\OldTool"),
        &prot
    ));

    // Word boundary check prevents short/unrelated substring collisions
    let tokens = vec!["Zoom".to_string(), "AcmeStudio".to_string()];
    assert_eq!(
        match_token_detail("Zoom", &tokens),
        Some(("Zoom".to_string(), true))
    );
    assert_eq!(
        match_token_detail("Zoom Cache", &tokens),
        Some(("Zoom".to_string(), false))
    );
    assert_eq!(match_token_detail("Studio", &tokens), None);
    assert_eq!(match_token_detail("ZoombieGame", &tokens), None);
}

#[tokio::test]
async fn leftovers_clean_aborts_registry_deletion_when_backup_fails() {
    use sweeper_core::leftovers::{
        clean_leftovers, LeftoverCategory, LeftoverCleanRequest, LeftoverConfidence,
        LeftoverDeleteMode, LeftoverItem, LeftoverVerificationStatus,
    };

    // Part 1: Without a verified server-side RegistryPlan, writes are blocked BEFORE backup.
    let no_plan_req = LeftoverCleanRequest {
        program_name: "TestAbortApp".into(),
        program_id: String::new(),
        kind: String::new(),
        browser: String::new(),
        items: vec![LeftoverItem {
            decision: Default::default(),
            id: "lo_test_reg".into(),
            category: LeftoverCategory::Registry,
            kind: "registry_key".into(),
            path: r"HKCU:\SOFTWARE\SweeperWinNonExistentTestKey_987654321".into(),
            size_bytes: 0,
            confidence: LeftoverConfidence::Certain,
            score: 90,
            selected_by_default: true,
            reason: "Uninstall kaydı".into(),
            match_detail: "test".into(),
            risk_flags: Vec::new(),
            registry: None,
        }],
        delete_mode: LeftoverDeleteMode::RecycleBin,
        schedule_locked_on_reboot: false,
        registry_plan: None,
    };

    let no_plan_report = clean_leftovers(no_plan_req).await;
    assert!(!no_plan_report.registry_backup_aborted);
    assert!(no_plan_report.registry_backup_file.is_none());
    assert!(no_plan_report.registry_backup_id.is_none());
    assert_eq!(no_plan_report.deleted_count, 0);
    assert_eq!(no_plan_report.failed_items.len(), 1);
    assert_eq!(no_plan_report.verification.len(), 1);
    assert_eq!(
        no_plan_report.verification[0].status,
        LeftoverVerificationStatus::Kept
    );
    assert_eq!(no_plan_report.registry_results.len(), 1);
    assert_eq!(
        no_plan_report.registry_results[0].reason_code,
        "missing_registry_plan"
    );
    assert_eq!(
        no_plan_report.registry_results[0].status,
        sweeper_core::leftovers::registry::RegistryItemStatus::Protected
    );

    // Part 2 (Windows): With a real verified RegistryPlan, a real backup write failure aborts
    // the batch with registry_backup_aborted = true and performs zero writes to the registry.
    #[cfg(windows)]
    {
        use std::collections::HashMap;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use sweeper_core::leftovers::registry::plan::build_registry_plan;
        use sweeper_core::leftovers::registry::walk::{run_walk_on_roots, WalkConfig};
        use sweeper_core::leftovers::registry::windows::WindowsRegistryBackend;
        use sweeper_core::leftovers::registry::{
            PlanSource, RegistryBackend, RegistryItemStatus, RegistryOperation,
            RegistryProgressTracker,
        };
        use sweeper_core::leftovers::{AccessView, Hive, RegKeyId, Target, View};
        use winreg::enums::{HKEY_CURRENT_USER, KEY_ALL_ACCESS};
        use winreg::RegKey;

        let _env_guard = ENV_LOCK.lock().await;
        struct EnvRestoreGuard {
            prev: Option<String>,
        }
        impl Drop for EnvRestoreGuard {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => std::env::set_var("SWEEPER_DATA_DIR", v),
                    None => std::env::remove_var("SWEEPER_DATA_DIR"),
                }
            }
        }
        let _restore_env = EnvRestoreGuard {
            prev: std::env::var("SWEEPER_DATA_DIR").ok(),
        };

        let tmp = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("failed to create tempdir: {e}"),
        };
        // Create a regular file at <SWEEPER_DATA_DIR>/Backups so create_dir_all fails deterministically.
        if let Err(e) = std::fs::write(tmp.path().join("Backups"), b"not-a-directory") {
            panic!("failed to create blocking Backups file: {e}");
        }
        std::env::set_var("SWEEPER_DATA_DIR", tmp.path());

        let nonce = format!("{:x}", rand::random::<u64>());
        let vendor_sub = r"Software\SweeperWinTestVendor";
        let app_name = format!("SweeperWinBackupAbortTest_{nonce}");
        let root_sub = format!(r"{vendor_sub}\{app_name}");

        struct RegCleanupGuard(String);
        impl Drop for RegCleanupGuard {
            fn drop(&mut self) {
                let hkcu = RegKey::predef(HKEY_CURRENT_USER);
                let _ = hkcu.delete_subkey_all(&self.0);
            }
        }
        let _cleanup = RegCleanupGuard(root_sub.clone());

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok((root_k, _)) = hkcu.create_subkey_with_flags(&root_sub, KEY_ALL_ACCESS) else {
            panic!("failed to create isolated HKCU backup-abort fixture key");
        };
        let fake_install = format!(r"C:\Program Files\SweeperWinBackupAbortNonExistent_{nonce}");
        let fake_exe = format!(r"{fake_install}\abortapp.exe");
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

        let backend = WindowsRegistryBackend::new();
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
            pre_uninstall_known_tree_keys: HashMap::new(),
            pre_uninstall_known_values: HashMap::new(),
            inventory_complete: true,
            is_msi_product: false,
            is_system_component: false,
            is_protected_launcher: false,
            has_active_conflict: false,
            tokens: vec![app_name.to_ascii_lowercase()],
            spill_threshold_entries: 1000,
        };
        let tracker = RegistryProgressTracker::new("bkp-abort", Arc::new(AtomicBool::new(false)));
        let cancel = AtomicBool::new(false);
        let walk_out = run_walk_on_roots(
            &backend,
            std::slice::from_ref(&root_id),
            &cfg,
            &tracker,
            &cancel,
        );
        let Some(val_finding) = walk_out
            .findings
            .into_iter()
            .find(|f| matches!(&f.target, Target::Reg { value: Some(v), .. } if v == &val_name))
        else {
            panic!("expected walk to discover selectable backup-abort value");
        };
        assert!(val_finding.selectable);
        assert_eq!(val_finding.operation, RegistryOperation::DeleteValue);

        let item_id = "lo_test_bkp_abort_val".to_string();
        let mut plan = build_registry_plan(
            "plan-bkp-abort".into(),
            backend.current_user_sid().unwrap_or_default(),
            PlanSource::Leftovers,
            app_name.clone(),
            app_name.clone(),
            "SweeperWinTestVendor".into(),
            fake_install,
            vec![fake_exe],
            None,
            false,
            true,
            None,
            true,
            vec![(item_id.clone(), val_finding)],
        );
        plan.uninstall_succeeded = true;
        plan.uninstall_absence_proven = true;

        let req = LeftoverCleanRequest {
            program_name: app_name,
            program_id: root_sub.clone(),
            kind: "desktop".into(),
            browser: String::new(),
            items: vec![LeftoverItem {
                decision: Default::default(),
                id: item_id,
                category: LeftoverCategory::Registry,
                kind: "registry_value".into(),
                path: format!("{}::{val_name}", root_id.display_path()),
                size_bytes: 0,
                confidence: LeftoverConfidence::Certain,
                score: 100,
                selected_by_default: false,
                reason: "test".into(),
                match_detail: "test".into(),
                risk_flags: Vec::new(),
                registry: None,
            }],
            delete_mode: LeftoverDeleteMode::Permanent,
            schedule_locked_on_reboot: false,
            registry_plan: Some(plan),
        };

        let report = clean_leftovers(req).await;
        assert!(report.registry_backup_aborted);
        assert!(report.registry_backup_file.is_none());
        assert!(report.registry_backup_id.is_none());
        assert_eq!(report.deleted_count, 0);
        assert_eq!(report.failed_items.len(), 1);
        assert_eq!(report.verification.len(), 1);
        assert_eq!(
            report.verification[0].status,
            LeftoverVerificationStatus::Kept
        );
        assert_eq!(report.registry_results.len(), 1);
        assert_eq!(
            report.registry_results[0].status,
            RegistryItemStatus::BackupFailed
        );
        assert_eq!(report.registry_results[0].reason_code, "backup_failed");
        // Confirm zero registry mutations occurred.
        assert!(backend.read_value(&root_id, &val_name).is_ok());
        assert!(backend.read_value(&root_id, "SiblingKeep").is_ok());
    }
}

#[test]
fn programs_extract_steam_uninstall_url_variants() {
    use sweeper_core::programs::extract_steam_uninstall_url;

    assert_eq!(
        extract_steam_uninstall_url(
            r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/1222140"#
        ),
        Some("steam://uninstall/1222140".to_string())
    );
    assert_eq!(
        extract_steam_uninstall_url("STEAM://UNINSTALL/1952920"),
        Some("steam://uninstall/1952920".to_string())
    );
    assert_eq!(extract_steam_uninstall_url("steam://uninstall/"), None);
    assert_eq!(extract_steam_uninstall_url("steam://uninstall/abc"), None);
    assert_eq!(
        extract_steam_uninstall_url(r#""C:\Apps\OpenCode\opencode-desktop.exe" --uninstall"#),
        None
    );
}

#[test]
fn programs_parse_uninstall_command_ps1_and_opencode() {
    use sweeper_core::programs::parse_uninstall_command;

    let (exe, args) = parse_uninstall_command(
        r#""C:\Users\Test\AppData\Local\Programs\ai.opencode.desktop\opencode-desktop.exe" --uninstall"#,
    )
    .expect("should parse OpenCode uninstall string");
    assert_eq!(
        exe,
        r"C:\Users\Test\AppData\Local\Programs\ai.opencode.desktop\opencode-desktop.exe"
    );
    assert_eq!(args, vec!["--uninstall"]);

    let (ps_exe, ps_args) =
        parse_uninstall_command(r"C:\My Tools\Remove App.ps1 -Force").expect("should parse .ps1");
    assert_eq!(ps_exe, r"C:\My Tools\Remove App.ps1");
    assert_eq!(ps_args, vec!["-Force"]);
}

#[test]
fn icons_parse_display_icon_spec_variants() {
    use std::path::PathBuf;
    use sweeper_core::icons::parse_display_icon_spec;

    assert_eq!(
        parse_display_icon_spec(
            r"C:\Users\TestUser\AppData\Local\Programs\ai.opencode.desktop\opencode-desktop.exe,0"
        ),
        Some((
            PathBuf::from(
                r"C:\Users\TestUser\AppData\Local\Programs\ai.opencode.desktop\opencode-desktop.exe"
            ),
            0
        ))
    );
    assert_eq!(
        parse_display_icon_spec(r#""C:\Program Files\My App\app.exe",-101"#),
        Some((PathBuf::from(r"C:\Program Files\My App\app.exe"), -101))
    );
    assert_eq!(
        parse_display_icon_spec(
            r"C:\Program Files (x86)\Steam\steam\games\04f01ce9d6ae17dd26e3762a927cc19032787369.ico"
        ),
        Some((
            PathBuf::from(
                r"C:\Program Files (x86)\Steam\steam\games\04f01ce9d6ae17dd26e3762a927cc19032787369.ico"
            ),
            0
        ))
    );
    assert_eq!(parse_display_icon_spec("   "), None);
}

#[tokio::test]
async fn leftovers_pending_scans_roundtrip_and_dedupe() {
    use sweeper_core::leftovers::{
        add_pending_scan, list_pending_scans, remove_pending_scan, PendingLeftoverScan,
    };

    let _env_guard = ENV_LOCK.lock().await;
    let tmp = tempfile::tempdir().expect("tempdir");
    std::env::set_var("SWEEPER_DATA_DIR", tmp.path());

    let added = add_pending_scan(PendingLeftoverScan {
        id: String::new(),
        program_id: "test_app_1".into(),
        program_name: "Test Reboot App".into(),
        publisher: "Acme".into(),
        install_location: r"C:\Program Files\Acme\TestReboot".into(),
        uninstall_string: r"C:\Program Files\Acme\TestReboot\unins000.exe".into(),
        registry_path: r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\test_app_1"
            .into(),
        kind: "desktop".into(),
        reason: "reboot_exit_code_3010".into(),
        created_at: String::new(),
        ..Default::default()
    })
    .await
    .expect("add pending scan");
    assert_eq!(added.len(), 1);
    let first_id = added[0].id.clone();

    // Dedupe by same program_id / name
    let deduped = add_pending_scan(PendingLeftoverScan {
        id: String::new(),
        program_id: "test_app_1".into(),
        program_name: "Test Reboot App".into(),
        publisher: "Acme".into(),
        install_location: r"C:\Program Files\Acme\TestReboot".into(),
        uninstall_string: String::new(),
        registry_path: String::new(),
        kind: "desktop".into(),
        reason: "user_scheduled".into(),
        created_at: String::new(),
        ..Default::default()
    })
    .await
    .expect("dedupe add");
    assert_eq!(deduped.len(), 1);
    let latest_id = deduped[0].id.clone();
    assert_ne!(first_id, latest_id);

    let listed = list_pending_scans().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].reason, "user_scheduled");

    let after_rm = remove_pending_scan(&latest_id)
        .await
        .expect("remove pending scan");
    assert!(after_rm.is_empty());

    std::env::remove_var("SWEEPER_DATA_DIR");
}

#[test]
fn tools_walk_large_files_skips_windows_and_system_dirs_with_bfs() {
    use sweeper_core::tools::walk_large_files;

    let tmp = tempfile::tempdir().expect("tempdir");
    let win_dir = tmp.path().join("Windows");
    let winsxs_dir = tmp.path().join("WinSxS");
    let recycle_dir = tmp.path().join("$Recycle.Bin");
    let sys_vol = tmp.path().join("System Volume Information");
    let users_dir = tmp.path().join("Users").join("Demo");

    for d in [&win_dir, &winsxs_dir, &recycle_dir, &sys_vol, &users_dir] {
        std::fs::create_dir_all(d).expect("create dir");
    }

    std::fs::write(win_dir.join("ignored_win.bin"), vec![0u8; 4096]).expect("write");
    std::fs::write(winsxs_dir.join("ignored_sxs.bin"), vec![0u8; 4096]).expect("write");
    std::fs::write(recycle_dir.join("ignored_rec.bin"), vec![0u8; 4096]).expect("write");
    std::fs::write(sys_vol.join("ignored_svi.bin"), vec![0u8; 4096]).expect("write");
    std::fs::write(users_dir.join("real_big.iso"), vec![0u8; 4096]).expect("write");

    let res = walk_large_files(&[tmp.path().to_path_buf()], 2048, 6, 100);
    assert_eq!(res.items.len(), 1);
    assert_eq!(res.items[0].name, "real_big.iso");
    assert_eq!(res.files_scanned, 1);
}

#[test]
fn tools_is_startup_approved_enabled_matches_windows_semantics() {
    use sweeper_core::tools::is_startup_approved_enabled;

    assert!(is_startup_approved_enabled(&[]));
    assert!(is_startup_approved_enabled(&[
        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    ]));
    assert!(is_startup_approved_enabled(&[
        6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    ]));
    assert!(!is_startup_approved_enabled(&[
        3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    ]));
    assert!(!is_startup_approved_enabled(&[
        7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    ]));
}

#[test]
fn programs_msi_guid_and_uninstall_arg_normalization() {
    use sweeper_core::programs::{extract_msi_product_guid, normalize_msi_uninstall_args};

    assert_eq!(
        extract_msi_product_guid("{12345678-1234-1234-1234-1234567890AB}"),
        Some("{12345678-1234-1234-1234-1234567890AB}".into())
    );
    assert_eq!(extract_msi_product_guid("not-a-guid"), None);
    assert_eq!(
        extract_msi_product_guid("{12345678-1234-1234-1234-ZZZZZZZZZZZZ}"),
        None
    );

    let norm1 = normalize_msi_uninstall_args(
        r"C:\Windows\System32\msiexec.exe",
        vec![
            "/I{12345678-1234-1234-1234-1234567890AB}".into(),
            "/qn".into(),
        ],
    );
    assert_eq!(
        norm1,
        vec!["/X{12345678-1234-1234-1234-1234567890AB}", "/qn"]
    );

    let norm2 = normalize_msi_uninstall_args(
        "MsiExec.exe",
        vec!["-i".into(), "{12345678-1234-1234-1234-1234567890AB}".into()],
    );
    assert_eq!(norm2, vec!["/X", "{12345678-1234-1234-1234-1234567890AB}"]);

    let untouched = normalize_msi_uninstall_args("unins000.exe", vec!["/I".into()]);
    assert_eq!(untouched, vec!["/I"]);
}

#[test]
fn programs_parse_longest_existing_path_and_rundll32_tail() {
    use sweeper_core::programs::parse_uninstall_command_with_tail;

    let tmp = tempfile::tempdir().expect("tempdir");
    let nested = tmp.path().join("My App.exe Folder");
    std::fs::create_dir_all(&nested).expect("mkdir");
    let real_vbs = nested.join("remove app.vbs");
    std::fs::write(&real_vbs, "WScript.Quit 0").expect("write");

    let cmd = format!("{} /silent /norestart", real_vbs.display());
    let (exe, args, tail) = parse_uninstall_command_with_tail(&cmd).expect("parse vbs");
    assert_eq!(exe, real_vbs.to_string_lossy());
    assert_eq!(args, vec!["/silent", "/norestart"]);
    assert_eq!(tail, "/silent /norestart");

    let (rd_exe, _, rd_tail) = parse_uninstall_command_with_tail(
        r"rundll32.exe dfshim.dll,ShArpMaintain Test.application, Culture=neutral, PublicKeyToken=0123456789abcdef",
    )
    .expect("parse rundll32");
    assert_eq!(rd_exe, "rundll32.exe");
    assert_eq!(
        rd_tail,
        "dfshim.dll,ShArpMaintain Test.application, Culture=neutral, PublicKeyToken=0123456789abcdef"
    );
}

#[test]
fn programs_extract_protocol_uninstall_url_variants() {
    use sweeper_core::programs::extract_protocol_uninstall_url;

    assert_eq!(
        extract_protocol_uninstall_url(
            r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/1222140"#
        ),
        Some("steam://uninstall/1222140".into())
    );
    assert_eq!(
        extract_protocol_uninstall_url("com.epicgames.launcher://apps/Fn?action=uninstall"),
        Some("com.epicgames.launcher://apps/Fn?action=uninstall".into())
    );
    assert_eq!(
        extract_protocol_uninstall_url("uplay://uninstall/5059"),
        Some("uplay://uninstall/5059".into())
    );
    assert_eq!(
        extract_protocol_uninstall_url("battlenet://uninstall/WoW"),
        Some("battlenet://uninstall/WoW".into())
    );
    assert_eq!(
        extract_protocol_uninstall_url(r#""C:\Apps\unins000.exe" /SILENT"#),
        None
    );
}

#[test]
fn programs_service_image_guard_and_running_proc_empty_dir() {
    use sweeper_core::programs::{
        find_running_processes_in_dir, is_safe_third_party_service_image,
    };

    assert!(is_safe_third_party_service_image(
        r#""C:\Program Files\Acme\AcmeSvc.exe" --service"#,
        r"C:\Program Files\Acme"
    ));
    assert!(!is_safe_third_party_service_image(
        r"C:\Windows\System32\svchost.exe -k netsvcs",
        r"C:\Program Files\Acme"
    ));
    assert!(!is_safe_third_party_service_image(
        r"C:\Program Files\Microsoft\Helper\svc.exe",
        r"C:\Program Files\Acme"
    ));
    assert!(!is_safe_third_party_service_image(
        r"C:\Program Files\OtherApp\svc.exe",
        r"C:\Program Files\Acme"
    ));

    assert!(find_running_processes_in_dir("").is_empty());
    assert!(find_running_processes_in_dir(r"C:\NonExistentSweeperDir_99999").is_empty());
}

#[tokio::test]
async fn store_auto_scan_leftovers_defaults_true_and_persists() {
    let dir = tempfile::TempDir::new().unwrap();
    let cfg = dir.path().join("config.json");
    let store = AppStore::new(cfg.clone());
    let initial = store.load_state().await.unwrap();
    assert!(initial.preferences.auto_scan_leftovers);

    let updated = store
        .update_preferences(sweeper_core::store::PreferencesPatch {
            auto_scan_leftovers: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!updated.auto_scan_leftovers);

    let reloaded = AppStore::new(cfg).load_state().await.unwrap();
    assert!(!reloaded.preferences.auto_scan_leftovers);
}

#[test]
fn leftovers_lnk_parser_extracts_local_base_path() {
    use sweeper_core::leftovers::parse_lnk_target_bytes;

    let mut data = vec![0u8; 76];
    // HeaderSize = 0x4C
    data[0..4].copy_from_slice(&0x0000_004Cu32.to_le_bytes());
    // LinkFlags = HasLinkInfo (0x02)
    data[0x14..0x18].copy_from_slice(&0x0000_0002u32.to_le_bytes());

    let target = b"C:\\Program Files\\AcmeApp\\acme.exe\0";
    let suffix = b"\0";
    let info_hdr_size: u32 = 0x1C;
    let base_off: u32 = info_hdr_size;
    let suf_off: u32 = base_off + target.len() as u32;
    let info_size: u32 = suf_off + suffix.len() as u32;

    let mut info = Vec::new();
    info.extend_from_slice(&info_size.to_le_bytes());
    info.extend_from_slice(&info_hdr_size.to_le_bytes());
    info.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // VolumeIDAndLocalBasePath
    info.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
    info.extend_from_slice(&base_off.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
    info.extend_from_slice(&suf_off.to_le_bytes());
    info.extend_from_slice(target);
    info.extend_from_slice(suffix);

    data.extend_from_slice(&info);
    assert_eq!(
        parse_lnk_target_bytes(&data).as_deref(),
        Some(r"C:\Program Files\AcmeApp\acme.exe")
    );
}

#[test]
fn leftovers_task_xml_extracts_utf8_and_utf16_commands() {
    use sweeper_core::leftovers::extract_task_xml_commands;

    let utf8_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Task><Actions><Exec><Command>C:\Program Files\Acme\updater.exe</Command></Exec></Actions></Task>"#;
    assert_eq!(
        extract_task_xml_commands(utf8_xml),
        vec![r"C:\Program Files\Acme\updater.exe".to_string()]
    );

    let utf16_str = "<Task><Actions><Exec><Command>\"C:\\Apps\\Demo\\agent.exe\"</Command></Exec></Actions></Task>";
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for unit in utf16_str.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(
        extract_task_xml_commands(&utf16_bytes),
        vec![r"C:\Apps\Demo\agent.exe".to_string()]
    );
}

#[test]
fn leftovers_risk_flags_disable_default_selection() {
    use sweeper_core::leftovers::{
        enforce_default_selection_rules, LeftoverCategory, LeftoverConfidence, LeftoverItem,
    };

    let mut items = vec![
        LeftoverItem {
            decision: Default::default(),
            id: "1".into(),
            category: LeftoverCategory::Registry,
            kind: "registry_key".into(),
            path: r"HKCU:\SOFTWARE\Acme".into(),
            size_bytes: 0,
            confidence: LeftoverConfidence::Certain,
            score: 95,
            selected_by_default: true,
            reason: "test".into(),
            match_detail: String::new(),
            risk_flags: vec!["shared_key".into()],
            registry: None,
        },
        LeftoverItem {
            decision: Default::default(),
            id: "2".into(),
            category: LeftoverCategory::FileSystem,
            kind: "directory".into(),
            path: r"C:\Temp\Acme".into(),
            size_bytes: 100,
            confidence: LeftoverConfidence::Certain,
            score: 90,
            selected_by_default: true,
            reason: "test".into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
            registry: None,
        },
        LeftoverItem {
            decision: Default::default(),
            id: "3".into(),
            category: LeftoverCategory::FileSystem,
            kind: "file".into(),
            path: r"C:\Users\u\Documents\Acme.log".into(),
            size_bytes: 10,
            confidence: LeftoverConfidence::Review,
            score: 50,
            selected_by_default: true,
            reason: "test".into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
            registry: None,
        },
    ];
    enforce_default_selection_rules(&mut items);
    assert!(!items[0].selected_by_default);
    assert!(items[1].selected_by_default);
    assert!(!items[2].selected_by_default);
}

#[tokio::test]
async fn settings_roundtrip_sanitize_and_reset() {
    let _env_guard = ENV_LOCK.lock().await;
    let dir = tempfile::TempDir::new().unwrap();
    let prev = std::env::var("SWEEPER_DATA_DIR").ok();
    std::env::set_var("SWEEPER_DATA_DIR", dir.path());

    let dirty = sweeper_core::settings::AppSettings {
        theme_mode: "amoled".into(),
        accent_color: "not-a-hex".into(),
        surface_style: "invalid".into(),
        density: "compact".into(),
        startup_tab: "programs".into(),
        excluded_paths: vec![r"C:\KeepMe\".into(), r"c:/keepme".into(), r"C:".into()],
        excluded_programs: vec!["Docker".into(), "docker".into()],
        ..Default::default()
    };
    let saved = sweeper_core::settings::save_settings(dirty).await.unwrap();
    assert_eq!(saved.theme_mode, "amoled");
    assert_eq!(saved.accent_color, "#38BDF8");
    assert_eq!(saved.surface_style, "translucent");
    assert_eq!(saved.density, "compact");
    assert_eq!(saved.startup_tab, "programs");
    assert_eq!(saved.excluded_paths.len(), 1);
    assert_eq!(saved.excluded_programs.len(), 1);

    let reloaded = sweeper_core::settings::load_settings().await;
    assert_eq!(reloaded.theme_mode, "amoled");

    let reset = sweeper_core::settings::reset_settings().await.unwrap();
    assert_eq!(reset.theme_mode, "dark");
    assert!(reset.auto_scan_leftovers);
    assert!(reset.excluded_paths.is_empty());

    match prev {
        Some(v) => std::env::set_var("SWEEPER_DATA_DIR", v),
        None => std::env::remove_var("SWEEPER_DATA_DIR"),
    }
}

#[test]
fn settings_exclusions_filter_leftovers_and_tools() {
    use sweeper_core::settings::{is_path_excluded, is_program_excluded, AppSettings};

    let s = AppSettings {
        excluded_paths: vec![r"C:\Users\Demo\KeepFolder".into()],
        excluded_programs: vec!["Docker".into()],
        ..Default::default()
    };

    assert!(is_path_excluded(r"C:\Users\Demo\KeepFolder", &s));
    assert!(is_path_excluded(
        r"C:\Users\Demo\KeepFolder\sub\file.tmp",
        &s
    ));
    assert!(!is_path_excluded(
        r"C:\Users\Demo\KeepFolderOther\file.tmp",
        &s
    ));
    assert!(is_program_excluded("Docker Desktop", "", &s));
    assert!(is_program_excluded(
        "CustomApp",
        r"C:\Users\Demo\KeepFolder\CustomApp",
        &s
    ));
    assert!(!is_program_excluded("7-Zip", r"C:\Program Files\7-Zip", &s));
}

#[tokio::test]
async fn backup_prune_old_backups_clears_evicted_files() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut list = Vec::new();
    for i in 0..4 {
        let fname = format!("snap_{i}.reg");
        tokio::fs::write(
            dir.path().join(&fname),
            "Windows Registry Editor Version 5.00\r\n",
        )
        .await
        .unwrap();
        list.push(sweeper_core::backup::BackupSnapshot {
            id: format!("bkp_{i}"),
            name: format!("Snap {i}"),
            kind: "registry".into(),
            file_name: fname,
            created_at: "2026-12-26T00:00:00.000Z".into(),
            size_bytes: 40,
            restorable: true,
            ..Default::default()
        });
    }
    let removed =
        sweeper_core::backup::prune_snapshots_in_dir(dir.path(), &mut list, 2, 1024 * 1024).await;
    assert_eq!(removed, 2);
    assert_eq!(list.len(), 2);
    assert!(dir.path().join("snap_0.reg").exists());
    assert!(dir.path().join("snap_1.reg").exists());
    assert!(!dir.path().join("snap_2.reg").exists());
    assert!(!dir.path().join("snap_3.reg").exists());
}

#[tokio::test]
async fn settings_corrupt_json_backs_up_and_self_heals() {
    let _env_guard = ENV_LOCK.lock().await;
    let dir = tempfile::TempDir::new().unwrap();
    let prev = std::env::var("SWEEPER_DATA_DIR").ok();
    std::env::set_var("SWEEPER_DATA_DIR", dir.path());

    let settings_path = dir.path().join("settings.json");
    tokio::fs::write(&settings_path, "{broken-json!!!")
        .await
        .unwrap();

    let loaded = sweeper_core::settings::load_settings().await;
    assert_eq!(loaded.theme_mode, "dark");
    assert!(loaded.auto_scan_leftovers);

    // Corrupt backup file should exist
    let mut found_bak = false;
    for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("settings.json.corrupt.") && name.ends_with(".bak") {
            found_bak = true;
            break;
        }
    }
    assert!(found_bak, "expected corrupt settings backup file");

    // Healed settings.json must now be valid JSON
    let healed_raw = tokio::fs::read_to_string(&settings_path).await.unwrap();
    assert!(serde_json::from_str::<sweeper_core::settings::AppSettings>(&healed_raw).is_ok());

    match prev {
        Some(v) => std::env::set_var("SWEEPER_DATA_DIR", v),
        None => std::env::remove_var("SWEEPER_DATA_DIR"),
    }
}

#[tokio::test]
async fn e2e_sandbox_full_lifecycle_scan_veto_exclusion_and_clean() {
    use sweeper_core::leftovers::{
        clean_leftovers, scan_leftovers, LeftoverCleanRequest, LeftoverDeleteMode,
        LeftoverScanLevel, LeftoverScanRequest,
    };
    use sweeper_core::programs::InstalledProgram;

    let _env_guard = ENV_LOCK.lock().await;
    let prev_data = std::env::var("SWEEPER_DATA_DIR").ok();
    let prev_native = std::env::var("SWEEPER_NATIVE_WINDOWS").ok();

    let sandbox = tempfile::TempDir::new().unwrap();
    std::env::set_var("SWEEPER_DATA_DIR", sandbox.path());
    std::env::set_var("SWEEPER_NATIVE_WINDOWS", "false");

    let fake_app = sandbox.path().join("FakeAppE2E");
    let protected_app = sandbox.path().join("ProtectedAppE2E");
    let excluded_dir = sandbox.path().join("ExcludedDirE2E");
    let dup_dir = sandbox.path().join("DupRoot");
    std::fs::create_dir_all(&fake_app).unwrap();
    std::fs::create_dir_all(&protected_app).unwrap();
    std::fs::create_dir_all(&excluded_dir).unwrap();
    std::fs::create_dir_all(&dup_dir).unwrap();

    std::fs::write(fake_app.join("fake.exe"), vec![0xAAu8; 4096]).unwrap();
    std::fs::write(protected_app.join("keep.exe"), vec![0xBBu8; 4096]).unwrap();
    std::fs::write(excluded_dir.join("keep_ex.tmp"), vec![0xCCu8; 4096]).unwrap();
    // Duplicate pair (>4 KB) + 1 large file inside excluded dir
    std::fs::write(dup_dir.join("a.bin"), vec![0x55u8; 16_384]).unwrap();
    std::fs::write(dup_dir.join("a_copy.bin"), vec![0x55u8; 16_384]).unwrap();
    std::fs::write(excluded_dir.join("big_excluded.bin"), vec![0x77u8; 20_000]).unwrap();

    // Save exclusion setting
    sweeper_core::settings::save_settings(sweeper_core::settings::AppSettings {
        excluded_paths: vec![excluded_dir.to_string_lossy().into_owned()],
        ..Default::default()
    })
    .await
    .unwrap();

    let other_programs = vec![InstalledProgram {
        id: "prot_1".into(),
        name: "ProtectedAppE2E".into(),
        version: "1.0".into(),
        publisher: "SafePub".into(),
        arch: "64-bit".into(),
        size_bytes: 4096,
        install_date: "—".into(),
        install_location: protected_app.to_string_lossy().into_owned(),
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
        display_icon: String::new(),
        registry_path: String::new(),
        registry_view: String::new(),
        windows_installer: false,
        is_broken: false,
        kind: "desktop".into(),
    }];

    let report = scan_leftovers(
        LeftoverScanRequest {
            program_name: "FakeAppE2E".into(),
            publisher: "TestPub".into(),
            install_location: fake_app.to_string_lossy().into_owned(),
            level: LeftoverScanLevel::Moderate,
            trace_files: vec![
                protected_app
                    .join("keep.exe")
                    .to_string_lossy()
                    .into_owned(),
                excluded_dir
                    .join("keep_ex.tmp")
                    .to_string_lossy()
                    .into_owned(),
            ],
            ..Default::default()
        },
        &other_programs,
    )
    .await;

    // FakeApp must be detected; ProtectedApp (veto) and ExcludedDir (exclusion) must NOT be included
    let fake_norm = fake_app.to_string_lossy().to_lowercase();
    let prot_norm = protected_app.to_string_lossy().to_lowercase();
    let excl_norm = excluded_dir.to_string_lossy().to_lowercase();
    assert!(report
        .items
        .iter()
        .any(|i| i.path.to_lowercase() == fake_norm));
    assert!(!report
        .items
        .iter()
        .any(|i| i.path.to_lowercase().starts_with(&prot_norm)));
    assert!(!report
        .items
        .iter()
        .any(|i| i.path.to_lowercase().starts_with(&excl_norm)));

    // Tools duplicate scan detects the 2 copies; large file scan skips excluded dir
    let dupes = sweeper_core::tools::scan_duplicates_in_roots(std::slice::from_ref(&dup_dir));
    assert_eq!(dupes.duplicate_count, 1);
    let large =
        sweeper_core::tools::walk_large_files(&[sandbox.path().to_path_buf()], 18_000, 4, 1_000);
    assert!(
        large.items.is_empty(),
        "excluded directory should hide big_excluded.bin"
    );

    // A caller-supplied path without a prior uninstall is discovery-only.
    // The paired positive lifecycle lives in leftovers::policy::tests.
    assert!(report.items.iter().all(|item| !item.decision.selectable));
    let clean_res = clean_leftovers(LeftoverCleanRequest {
        program_name: "FakeAppE2E".into(),
        program_id: String::new(),
        kind: String::new(),
        browser: String::new(),
        items: report.items,
        delete_mode: LeftoverDeleteMode::Permanent,
        schedule_locked_on_reboot: false,
        registry_plan: None,
    })
    .await;
    assert_eq!(clean_res.deleted_count, 0);
    assert!(
        fake_app.join("fake.exe").exists(),
        "An unverified folder must survive"
    );
    assert!(
        protected_app.join("keep.exe").exists(),
        "ProtectedAppE2E must remain intact"
    );
    assert!(
        excluded_dir.join("keep_ex.tmp").exists(),
        "ExcludedDirE2E must remain intact"
    );

    match prev_data {
        Some(v) => std::env::set_var("SWEEPER_DATA_DIR", v),
        None => std::env::remove_var("SWEEPER_DATA_DIR"),
    }
    match prev_native {
        Some(v) => std::env::set_var("SWEEPER_NATIVE_WINDOWS", v),
        None => std::env::remove_var("SWEEPER_NATIVE_WINDOWS"),
    }
}

#[tokio::test]
async fn steam_game_leftover_scan_never_flags_steam_client_or_valve_registry() {
    use sweeper_core::leftovers::{
        extract_program_tokens, scan_leftovers, LeftoverScanLevel, LeftoverScanRequest,
    };
    use sweeper_core::programs::{
        is_protected_launcher_path, is_protected_launcher_registry_path,
        is_shared_launcher_or_host, is_target_itself_launcher,
    };

    // Shared launchers and system hosts must be recognized.
    for bin in [
        r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/730"#,
        r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
        r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\UbisoftConnect.exe",
        r"C:\Program Files\Electronic Arts\EA Desktop\EA Desktop\EADesktop.exe",
        r"C:\Program Files (x86)\Battle.net\Battle.net.exe",
        r"C:\Riot Games\Riot Client\RiotClientServices.exe",
        r"C:\Program Files (x86)\GOG Galaxy\GalaxyClient.exe",
        r"C:\Windows\System32\msiexec.exe",
        r"C:\Windows\System32\rundll32.exe",
    ] {
        assert!(
            is_shared_launcher_or_host(bin),
            "must detect shared launcher/host: {bin}"
        );
    }

    assert_eq!(
        is_target_itself_launcher("Counter-Strike 2", "Steam App 730"),
        None
    );
    assert_eq!(is_target_itself_launcher("Steam", "Steam App 730"), None);

    // Token extraction must never yield "steam", "steamapps", "valve", "common", etc.
    let tokens = extract_program_tokens(
        "Counter-Strike 2",
        "Valve",
        r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive",
        r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/730"#,
    );
    for forbidden in [
        "steam",
        "steamapps",
        "valve",
        "common",
        "games",
        "epic",
        "ubisoft",
        "riot",
    ] {
        assert!(
            !tokens.iter().any(|t| t.eq_ignore_ascii_case(forbidden)),
            "forbidden launcher token leaked into scan tokens: {forbidden} (got {tokens:?})"
        );
    }

    // Hard-block filesystem path protection for Steam App 730.
    for blocked in [
        r"C:\Program Files (x86)\Steam",
        r"C:\Program Files (x86)\Steam\steam.exe",
        r"C:\Program Files (x86)\Steam\steamapps",
        r"C:\Program Files (x86)\Steam\steamapps\common",
        r"C:\Program Files (x86)\Steam\steamapps\appmanifest_730.acf",
        r"C:\Program Files (x86)\Steam\userdata",
        r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
        r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\UbisoftConnect.exe",
        r"C:\Program Files\Electronic Arts\EA Desktop\EA Desktop\EADesktop.exe",
        r"C:\Program Files (x86)\Battle.net\Battle.net.exe",
        r"C:\Riot Games\Riot Client\RiotClientServices.exe",
    ] {
        assert!(
            is_protected_launcher_path(Path::new(blocked), "Counter-Strike 2", "Steam App 730"),
            "launcher path must be hard-blocked: {blocked}"
        );
    }

    // Game's own folder inside steamapps\common\<Game> MUST remain allowed.
    assert!(!is_protected_launcher_path(
        Path::new(r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive"),
        "Counter-Strike 2",
        "Steam App 730"
    ));

    // Launcher registry keys must be hard-blocked, while the game's own Uninstall key is allowed.
    for reg_blocked in [
        r"HKCU:\SOFTWARE\Valve\Steam",
        r"HKLM:\SOFTWARE\WOW6432Node\Valve\Steam",
        r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\steam.exe",
        r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run::Steam",
        r"HKCU:\SOFTWARE\Epic Games\EOS",
        r"HKCU:\SOFTWARE\Ubisoft\Launcher",
        r"HKCU:\SOFTWARE\Blizzard Entertainment\Battle.net",
    ] {
        assert!(
            is_protected_launcher_registry_path(reg_blocked, "Counter-Strike 2", "Steam App 730"),
            "launcher registry key must be hard-blocked: {reg_blocked}"
        );
    }
    assert!(!is_protected_launcher_registry_path(
        r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 730",
        "Counter-Strike 2",
        "Steam App 730"
    ));

    // End-to-end scan check with Steam App 730 profile.
    let report = scan_leftovers(
        LeftoverScanRequest {
            program_name: "Counter-Strike 2".into(),
            publisher: "Valve".into(),
            install_location:
                r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive"
                    .into(),
            uninstall_string: r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/730"#
                .into(),
            program_id: "Steam App 730".into(),
            kind: "desktop".into(),
            browser: String::new(),
            profile: String::new(),
            level: LeftoverScanLevel::Advanced,
            trace_files: vec![
                r"C:\Program Files (x86)\Steam\steam.exe".into(),
                r"C:\Program Files (x86)\Steam".into(),
                r"C:\Program Files (x86)\Steam\steamapps\common".into(),
            ],
            trace_registry_keys: vec![
                r"HKCU:\SOFTWARE\Valve\Steam".into(),
                r"HKLM:\SOFTWARE\WOW6432Node\Valve\Steam".into(),
            ],
        },
        &[],
    )
    .await;

    for item in &report.items {
        let p_low = item.path.to_lowercase();
        assert!(
            !p_low.ends_with(r"\steam.exe"),
            "steam.exe leaked: {}",
            item.path
        );
        assert!(
            !p_low.ends_with(r"\steam"),
            "Steam root leaked: {}",
            item.path
        );
        assert!(
            !p_low.ends_with(r"\steamapps\common"),
            "steamapps\\common root leaked: {}",
            item.path
        );
        assert!(
            !p_low.contains(r"\software\valve\steam"),
            "Valve\\Steam registry key leaked: {}",
            item.path
        );
    }
}

#[test]
fn steam_client_itself_is_not_blocked_by_launcher_guard() {
    use sweeper_core::leftovers::extract_program_tokens;
    use sweeper_core::programs::{
        is_protected_launcher_path, is_protected_launcher_registry_path, is_target_itself_launcher,
    };

    assert_eq!(is_target_itself_launcher("Steam", "Steam"), Some("steam"));
    assert!(!is_protected_launcher_path(
        Path::new(r"C:\Program Files (x86)\Steam"),
        "Steam",
        "Steam"
    ));
    assert!(!is_protected_launcher_path(
        Path::new(r"C:\Program Files (x86)\Steam\steam.exe"),
        "Steam",
        "Steam"
    ));
    assert!(!is_protected_launcher_registry_path(
        r"HKCU:\SOFTWARE\Valve\Steam",
        "Steam",
        "Steam"
    ));
    let tokens = extract_program_tokens(
        "Steam",
        "Valve Corporation",
        r"C:\Program Files (x86)\Steam",
        r"C:\Program Files (x86)\Steam\uninstall.exe",
    );
    assert!(
        tokens.iter().any(|t| t.eq_ignore_ascii_case("steam")),
        "uninstalling Steam itself must keep 'Steam' token (got {tokens:?})"
    );
}

#[tokio::test]
async fn steam_protocol_polling_completes_on_manifest_removal_and_supports_cancel() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use sweeper_core::programs::{
        extract_steam_app_id, find_steam_manifest_paths, wait_until_uninstalled_cancellable,
        UninstallWaitOutcome,
    };

    assert_eq!(
        extract_steam_app_id(
            "Steam App 730",
            r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/730"#
        )
        .as_deref(),
        Some("730")
    );

    // 1. Manifest removal completes quickly without waiting on steam.exe process tree.
    let tmp = tempfile::tempdir().unwrap();
    let steamapps = tmp.path().join("Steam").join("steamapps");
    let game_dir = steamapps
        .join("common")
        .join("Counter-Strike Global Offensive");
    std::fs::create_dir_all(&game_dir).unwrap();
    let manifest = steamapps.join("appmanifest_730.acf");
    std::fs::write(&manifest, "\"AppState\" { \"appid\" \"730\" }").unwrap();

    let found = find_steam_manifest_paths(
        "730",
        &game_dir.to_string_lossy(),
        &format!(
            "\"{}\" steam://uninstall/730",
            tmp.path().join("Steam").join("steam.exe").to_string_lossy()
        ),
    );
    assert!(
        found.iter().any(|p| p == &manifest),
        "must find appmanifest_730.acf"
    );

    let manifest_clone = manifest.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = std::fs::remove_file(&manifest_clone);
    });

    let start = Instant::now();
    let outcome = wait_until_uninstalled_cancellable(
        || !manifest.exists(),
        None,
        Duration::from_millis(100),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(outcome, UninstallWaitOutcome::Completed);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "manifest-based completion must finish in <2s"
    );

    // 2. AtomicBool cancels polling immediately.
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        cancel_bg.store(true, Ordering::SeqCst);
    });

    let start_cancel = Instant::now();
    let cancelled_outcome = wait_until_uninstalled_cancellable(
        || false,
        Some(cancel),
        Duration::from_millis(200),
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(cancelled_outcome, UninstallWaitOutcome::Cancelled);
    assert!(
        start_cancel.elapsed() < Duration::from_secs(1),
        "AtomicBool cancel must abort polling promptly"
    );
}

#[test]
fn p0_1_turkish_i_utf8_no_panic_and_accurate_parsing() {
    use sweeper_core::backup::normalize_reg_exe_key;
    use sweeper_core::leftovers::{extract_program_tokens, extract_task_xml_commands};
    use sweeper_core::programs::{
        extract_protocol_uninstall_url, extract_steam_app_id, extract_steam_uninstall_url,
        parse_uninstall_command_with_tail,
    };

    // Turkish capital İ expands byte length in to_lowercase() (2 bytes -> 3 bytes).
    let uninst = r"C:\Users\İbrahim\App\uninstall.exe /SILENT";
    let (exe, _args, tail) =
        parse_uninstall_command_with_tail(uninst).expect("must parse Turkish path");
    assert_eq!(exe, r"C:\Users\İbrahim\App\uninstall.exe");
    assert_eq!(tail, "/SILENT");

    let steam_cmd = r#""D:\İndirilenler\Steam\steam.exe" steam://uninstall/730"#;
    assert_eq!(
        extract_steam_uninstall_url(steam_cmd),
        Some("steam://uninstall/730".to_string())
    );
    assert_eq!(
        extract_steam_app_id("İdeal Steam App", steam_cmd),
        Some("730".to_string())
    );
    assert_eq!(
        extract_protocol_uninstall_url(
            r#"C:\Users\İbrahim\epic.exe com.epicgames.launcher://apps/Fn?action=uninstall"#
        ),
        Some("com.epicgames.launcher://apps/Fn?action=uninstall".to_string())
    );

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Task><RegistrationInfo><Author>İsmail</Author></RegistrationInfo>
<Actions><Exec><Command>C:\Users\İbrahim\helper.exe</Command></Exec></Actions></Task>"#;
    assert_eq!(
        extract_task_xml_commands(xml.as_bytes()),
        vec![r"C:\Users\İbrahim\helper.exe".to_string()]
    );

    let tokens = extract_program_tokens(
        "İdeal x64 2.0",
        "İsmail Yazılım",
        r"C:\Users\İbrahim\İdeal",
        r"C:\Users\İbrahim\İdeal\uninst.exe",
    );
    assert!(!tokens.is_empty());

    assert_eq!(
        normalize_reg_exe_key(r"HKCU:\SOFTWARE\İbrahim\App"),
        Some(r"HKCU\SOFTWARE\İbrahim\App".to_string())
    );
}

#[test]
fn p0_2_force_uninstall_blocks_protected_launchers_allows_individual_game() {
    use sweeper_core::programs::can_force_delete_install_dir;

    assert!(!can_force_delete_install_dir(
        Path::new(r"C:\Program Files (x86)\Steam"),
        "Counter-Strike 2",
        "Steam App 730"
    ));
    assert!(!can_force_delete_install_dir(
        Path::new(r"C:\Riot Games\Riot Client"),
        "Valorant",
        "valorant_id"
    ));
    assert!(can_force_delete_install_dir(
        Path::new(r"C:\Program Files (x86)\Steam\steamapps\common\SomeTestGame"),
        "SomeTestGame",
        "Steam App 999999"
    ));
}

#[tokio::test]
async fn p0_4_extension_and_uwp_leftover_scans_skip_win32_appdata() {
    use sweeper_core::leftovers::{scan_leftovers, LeftoverScanLevel, LeftoverScanRequest};

    let ext_req = LeftoverScanRequest {
        program_name: "Bitwarden".into(),
        publisher: "Bitwarden Inc.".into(),
        install_location: String::new(),
        uninstall_string: String::new(),
        program_id: "Chrome:Default:nngceckbapebfimnlniiiahkandclblb".into(),
        kind: "extension".into(),
        browser: "Chrome".into(),
        profile: "Default".into(),
        level: LeftoverScanLevel::Advanced,
        trace_files: Vec::new(),
        trace_registry_keys: Vec::new(),
    };
    let ext_report = scan_leftovers(ext_req, &[]).await;
    assert!(
        ext_report.items.iter().all(|it| {
            let p = it.path.to_lowercase();
            !p.contains(r"\appdata\roaming\") && !p.starts_with("hkcu:") && !p.starts_with("hklm:")
        }),
        "extension leftover scan must never return Win32 AppData or Registry items"
    );

    let uwp_req = LeftoverScanRequest {
        program_name: "Bitwarden".into(),
        publisher: "Bitwarden Inc.".into(),
        install_location: String::new(),
        uninstall_string: String::new(),
        program_id: "Bitwarden.Desktop_1.0.0.0_x64__abc123def".into(),
        kind: "uwp".into(),
        browser: String::new(),
        profile: String::new(),
        level: LeftoverScanLevel::Advanced,
        trace_files: Vec::new(),
        trace_registry_keys: Vec::new(),
    };
    let uwp_report = scan_leftovers(uwp_req, &[]).await;
    assert!(
        uwp_report.items.iter().all(|it| {
            let p = it.path.to_lowercase();
            !p.contains(r"\appdata\roaming\") && !p.starts_with("hkcu:") && !p.starts_with("hklm:")
        }),
        "UWP leftover scan must never return Win32 AppData or Registry items"
    );
}

#[test]
fn p0_5_expanded_launcher_protection_and_clean_request_program_id() {
    use sweeper_core::leftovers::LeftoverCleanRequest;
    use sweeper_core::programs::is_protected_launcher_path;

    for protected in [
        r"C:\ProgramData\Blizzard Entertainment\Battle.net\Agent",
        r"C:\ProgramData\GOG.com\Galaxy",
        r"C:\Users\Test\AppData\Local\EpicGamesLauncher",
        r"C:\Users\Test\AppData\Local\Ubisoft Connect",
        r"C:\Users\Test\AppData\Local\EADesktop",
    ] {
        assert!(
            is_protected_launcher_path(Path::new(protected), "Some Game", "game_123"),
            "must protect launcher dir: {protected}"
        );
    }

    let json =
        r#"{"programName":"Steam","programId":"steam","items":[],"deleteMode":"recycle_bin"}"#;
    let parsed: LeftoverCleanRequest =
        serde_json::from_str(json).expect("programId must deserialize");
    assert_eq!(parsed.program_id, "steam");
}

#[test]
fn p0_6_system_path_hard_blocks_single_file_unc_and_traversal() {
    use sweeper_core::programs::{is_safe_force_uninstall_dir, is_safe_target_file_path};
    use sweeper_core::security::strip_windows_verbatim_prefix;

    assert_eq!(
        strip_windows_verbatim_prefix(Path::new(r"\\?\unc\localhost\C$\Windows")),
        std::path::PathBuf::from(r"\\localhost\C$\Windows")
    );

    for bad_dir in [
        r"\\127.0.0.1\C$\Windows",
        r"\\?\unc\localhost\C$\Windows",
        r"\\server\admin$\system32",
        r"D:\Windows",
        r"D:\Windows\System32",
        r"C:\Program Files\Foo\..\..\Windows",
        r"C:\Program Files\WindowsApps",
        r"C:\Program Files\WindowsApps\MyApp",
    ] {
        assert!(
            !is_safe_force_uninstall_dir(Path::new(bad_dir)),
            "must block unsafe dir: {bad_dir}"
        );
    }

    for bad_file in [
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\Windows\win.ini",
        r"C:\Program Files\MyApp\app.exe",
        r"\\127.0.0.1\C$\Windows\win.ini",
        r"C:\pagefile.sys",
    ] {
        assert!(
            !is_safe_target_file_path(Path::new(bad_file)),
            "must block protected file: {bad_file}"
        );
    }

    assert!(is_safe_target_file_path(Path::new(
        r"C:\Users\Test\Desktop\doc.txt"
    )));
}

#[tokio::test]
async fn p0_7_clean_leftovers_aborts_registry_and_env_when_backup_fails() {
    use sweeper_core::leftovers::{
        clean_leftovers, LeftoverCategory, LeftoverCleanRequest, LeftoverConfidence,
        LeftoverDeleteMode, LeftoverItem, LeftoverVerificationStatus,
    };

    let req = LeftoverCleanRequest {
        program_name: "TestApp".into(),
        program_id: "test_app".into(),
        kind: String::new(),
        browser: String::new(),
        items: vec![
            LeftoverItem {
                decision: Default::default(),
                id: "reg_1".into(),
                category: LeftoverCategory::Registry,
                kind: "registry_key".into(),
                path: r"HKLM\INVALID_ROOT\NonExistent\..\BadKey".into(),
                size_bytes: 0,
                confidence: LeftoverConfidence::Certain,
                score: 90,
                selected_by_default: true,
                reason: "test".into(),
                match_detail: "test".into(),
                risk_flags: Vec::new(),
                registry: None,
            },
            LeftoverItem {
                decision: Default::default(),
                id: "env_1".into(),
                category: LeftoverCategory::Environment,
                kind: "env_path".into(),
                path: r"C:\NonExistentSweeperTestDir\bin".into(),
                size_bytes: 0,
                confidence: LeftoverConfidence::Review,
                score: 50,
                selected_by_default: false,
                reason: "test".into(),
                match_detail: "test".into(),
                risk_flags: Vec::new(),
                registry: None,
            },
        ],
        delete_mode: LeftoverDeleteMode::RecycleBin,
        schedule_locked_on_reboot: false,
        registry_plan: None,
    };

    let report = clean_leftovers(req).await;
    // Note: HKCU\Environment exists on Windows, so if we want to test forced abort on invalid keys
    // without HKCU\Environment masking it, verify that invalid registry key is always kept.
    assert!(
        report
            .verification
            .iter()
            .any(|v| v.path.contains("BadKey") && v.status == LeftoverVerificationStatus::Kept),
        "unsafe/unbacked registry key must never be deleted"
    );
}

#[test]
fn p0_8_boundary_matching_and_publisher_normalization() {
    use sweeper_core::leftovers::{
        build_protected_publishers, normalize_publisher_name, value_references_install_dir,
    };
    use sweeper_core::programs::InstalledProgram;

    assert!(value_references_install_dir(
        r#""C:\Program Files\Acme App\acme.exe" --tray"#,
        r"c:\program files\acme app"
    ));
    assert!(
        !value_references_install_dir(
            r#""C:\Program Files\Acme App Pro\acmepro.exe""#,
            r"c:\program files\acme app"
        ),
        "must not prefix-match 'Acme App' inside 'Acme App Pro'"
    );

    assert_eq!(normalize_publisher_name("JetBrains s.r.o."), "jetbrains");
    assert_eq!(normalize_publisher_name("Bitwarden Inc."), "bitwarden");
    assert_eq!(normalize_publisher_name("Acme GmbH"), "acme");
    assert_eq!(normalize_publisher_name("Contoso Corp."), "contoso");

    let other = vec![InstalledProgram {
        id: "jb_1".into(),
        name: "IntelliJ IDEA".into(),
        publisher: "JetBrains s.r.o.".into(),
        ..Default::default()
    }];
    let protected = build_protected_publishers(&other, "Other App");
    assert!(protected.contains(&"jetbrains".to_string()));
    assert!(protected.contains(&"jetbrains s.r.o.".to_string()));
}

#[test]
fn p1_4_extensionless_hosts_and_p1_9_utf16le_reg_bom_and_p1_10_reparse_flags() {
    use sweeper_core::backup::encode_reg_utf16le_bom;
    use sweeper_core::programs::parse_uninstall_command_with_tail;
    use sweeper_core::windows_system::is_windows_reparse_or_offline;

    // P1-4: Extensionless hosts must be parsed as first token, never mistaking arg `.bat`/`.exe` for host.
    let (exe_cmd, _args, tail_cmd) =
        parse_uninstall_command_with_tail(r"cmd /c C:\MyApp\uninst.bat /quiet").unwrap();
    assert_eq!(exe_cmd, "cmd");
    assert!(tail_cmd.contains("uninst.bat"));

    let (exe_msi, _args2, tail_msi) =
        parse_uninstall_command_with_tail("msiexec /X{11111111-2222-3333-4444-555555555555}")
            .unwrap();
    assert_eq!(exe_msi, "msiexec");
    assert!(tail_msi.contains("/X{11111111"));

    // P1-9: Combined .reg snapshot must start with UTF-16LE BOM and preserve Turkish Unicode.
    let reg_src = "Windows Registry Editor Version 5.00\r\n\r\n[HKCU\\Software\\İsmailŞirketi]\r\n\"Ad\"=\"Öğrenci Güçlü Çığ\"\r\n";
    let encoded = encode_reg_utf16le_bom(reg_src);
    assert_eq!(&encoded[..2], &[0xFF, 0xFE]);
    let decoded_u16: Vec<u16> = encoded[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(String::from_utf16(&decoded_u16).unwrap(), reg_src);

    // P1-10: Shared reparse/offline attribute guard catches all OneDrive/junction flags.
    assert!(is_windows_reparse_or_offline(0x0400)); // FILE_ATTRIBUTE_REPARSE_POINT
    assert!(is_windows_reparse_or_offline(0x1000)); // FILE_ATTRIBUTE_OFFLINE
    assert!(is_windows_reparse_or_offline(0x0004_0000)); // FILE_ATTRIBUTE_RECALL_ON_OPEN
    assert!(is_windows_reparse_or_offline(0x0040_0000)); // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    assert!(!is_windows_reparse_or_offline(0x0020)); // FILE_ATTRIBUTE_ARCHIVE only
}

#[test]
fn p1_13_duplicate_scan_places_original_before_copy() {
    let dir = tempfile::tempdir().unwrap();
    let payload = vec![0x42u8; 8192];
    let orig = dir.path().join("rapor.pdf");
    let copy1 = dir.path().join("rapor - Kopya.pdf");
    std::fs::write(&copy1, &payload).unwrap();
    std::fs::write(&orig, &payload).unwrap();

    let res = sweeper_core::tools::scan_duplicates_in_roots(&[dir.path().to_path_buf()]);
    assert_eq!(res.groups.len(), 1);
    assert!(
        res.groups[0].paths[0].ends_with("rapor.pdf"),
        "expected original rapor.pdf first, got {:?}",
        res.groups[0].paths
    );
}

#[test]
fn p1_2_resolve_system_binary_path_turkish_dotted_i_no_panic() {
    use sweeper_core::programs::resolve_system_binary_path;

    // Turkish capital 'İ' (U+0130, 2 bytes) expands to 3 bytes under Unicode to_lowercase().
    // Must not panic or mis-slice when appearing before \System32\ or \SysWOW64\.
    let p1 = r"C:\İçerik\İkinci\System32\nonexistent_tool.exe";
    let r1 = resolve_system_binary_path(p1, "64-bit");
    assert_eq!(r1, p1);

    let p2 = r"C:\İİİ\SysWOW64\nonexistent_tool.exe";
    let r2 = resolve_system_binary_path(p2, "32-bit");
    assert_eq!(r2, p2);
}

#[test]
fn p0_2_and_p2_2_trailing_dot_space_and_ipv6_loopback_unc_blocked() {
    use sweeper_core::programs::{is_safe_force_uninstall_dir, is_safe_target_file_path};

    // Trailing dot/space Windows path normalization bypasses must be rejected.
    assert!(!is_safe_force_uninstall_dir(Path::new(r"C:\Windows.")));
    assert!(!is_safe_force_uninstall_dir(Path::new(
        r"C:\Windows.\System32"
    )));
    assert!(!is_safe_force_uninstall_dir(Path::new(r"C:\Windows \Temp")));
    assert!(!is_safe_target_file_path(Path::new(
        r"C:\Windows.\notepad.exe"
    )));
    assert!(!is_safe_target_file_path(Path::new(
        r"C:\Program Files .\app\bin.dll"
    )));

    // Bracketed IPv6 loopback and ipv6-literal.net UNC paths must be rejected.
    assert!(!is_safe_force_uninstall_dir(Path::new(
        r"\\[::1]\share\folder"
    )));
    assert!(!is_safe_target_file_path(Path::new(
        r"\\[::1]\share\file.txt"
    )));
    assert!(!is_safe_target_file_path(Path::new(
        r"\\fe80--1.ipv6-literal.net\share\file.txt"
    )));
}

#[test]
fn p1_6_tool_scans_respect_atomic_bool_cancellation() {
    use std::sync::atomic::AtomicBool;
    use sweeper_core::tools::{scan_duplicates_in_roots_cancellable, walk_large_files_cancellable};

    let dir = tempfile::tempdir().unwrap();
    let payload = vec![0x5Au8; 8192];
    std::fs::write(dir.path().join("a.bin"), &payload).unwrap();
    std::fs::write(dir.path().join("b.bin"), &payload).unwrap();

    let cancelled = AtomicBool::new(true);
    let dup = scan_duplicates_in_roots_cancellable(&[dir.path().to_path_buf()], Some(&cancelled));
    assert!(
        dup.groups.is_empty(),
        "pre-cancelled duplicate scan should return no groups"
    );

    let large =
        walk_large_files_cancellable(&[dir.path().to_path_buf()], 1024, 4, 1000, Some(&cancelled));
    assert!(
        large.items.is_empty(),
        "pre-cancelled large-file scan should return no items"
    );
}

// ── Audit Remediation Regression Tests (P0-1..P0-15, P1-*, P2-*) ────────────

#[cfg(windows)]
#[tokio::test]
async fn audit_p0_1_remove_uninstall_registry_key_rejects_nul_and_empty_backup() {
    use sweeper_core::programs::{
        can_proceed_with_uninstall_key_removal, is_valid_uninstall_key_id,
        remove_uninstall_registry_key,
    };

    assert!(!is_valid_uninstall_key_id("\0x"));
    assert!(!is_valid_uninstall_key_id("MyApp\0Evil"));
    assert!(!is_valid_uninstall_key_id("MyApp\n"));
    assert!(!is_valid_uninstall_key_id("   "));
    assert!(!is_valid_uninstall_key_id(r"Foo\Bar"));
    assert!(is_valid_uninstall_key_id("MySafeApp_1.0"));

    assert!(!can_proceed_with_uninstall_key_removal(
        "\0x",
        &["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\x".into()]
    ));
    assert!(!can_proceed_with_uninstall_key_removal("MyApp", &[]));

    assert!(!remove_uninstall_registry_key("\0x", "hkcu_64", "").await);
    assert!(!remove_uninstall_registry_key("MyApp\0Tail", "hkcu_64", "").await);
    assert!(!remove_uninstall_registry_key("MyApp", "hkcu_64", r"HKCR\BadHive\Key").await);
}

#[test]
fn audit_p0_3_validate_bat_cmd_tail_blocks_injection() {
    use sweeper_core::programs::validate_bat_cmd_tail;

    assert!(validate_bat_cmd_tail("/S & calc.exe").is_err());
    assert!(validate_bat_cmd_tail("/S | whoami").is_err());
    assert!(validate_bat_cmd_tail("/S > out.txt").is_err());
    assert!(validate_bat_cmd_tail("/S < in.txt").is_err());
    assert!(validate_bat_cmd_tail("/S ^& calc").is_err());
    assert!(validate_bat_cmd_tail("%COMSPEC% /c dir").is_err());
    assert!(validate_bat_cmd_tail("!VAR!").is_err());
    assert!(validate_bat_cmd_tail("/S\r\ncalc").is_err());
    assert!(validate_bat_cmd_tail("/S \"unterminated").is_err());

    assert_eq!(validate_bat_cmd_tail("").unwrap(), "");
    assert_eq!(
        validate_bat_cmd_tail(r#"/S "/LOG=C:\Temp\a&b.log""#).unwrap(),
        r#"/S "/LOG=C:\Temp\a&b.log""#
    );
}

#[test]
fn audit_p1_9_p2_9_browser_launcher_trailing_dot_and_unc_reparse() {
    use sweeper_core::programs::{has_reparse_ancestor, is_protected_launcher_path};
    use sweeper_core::security::is_protected_browser_data_path;

    // Cache\..\Bookmarks. and Login Data. traversal/trailing-dot bypasses must be blocked.
    assert!(is_protected_browser_data_path(
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cache\..\Bookmarks."
    ));
    assert!(is_protected_browser_data_path(
        r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Cache\..\Login Data."
    ));
    assert!(is_protected_browser_data_path(
        r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\Extensions"
    ));

    // Trailing-dot launcher bypasses must be blocked.
    assert!(is_protected_launcher_path(
        Path::new(r"C:\Program Files (x86)\Steam."),
        "MyGame",
        "Steam App 730"
    ));
    assert!(is_protected_launcher_path(
        Path::new(r"C:\Program Files (x86)\Steam\steam.exe."),
        "MyGame",
        "Steam App 730"
    ));

    // UNC root skipping must stop cleanly at \\server\share without error/false positive.
    assert!(!has_reparse_ancestor(Path::new(
        r"\\nonexistent-server\share\sub"
    )));
    assert!(!has_reparse_ancestor(Path::new(
        r"\\?\UNC\nonexistent-server\share\sub"
    )));
}

#[test]
fn audit_p2_5_safe_force_uninstall_dir_and_critical_files() {
    use sweeper_core::programs::{is_safe_force_uninstall_dir, is_safe_target_file_path};

    for blocked in [
        r"C:\Users\Public\Desktop",
        r"C:\Users\Public\Documents",
        r"C:\Users\Public\CustomRoot",
        r"C:\Users\Default\AppData",
        r"C:\Program Files\Common Files",
        r"C:\Program Files (x86)\Common Files",
        r"C:\Users\Alice\OneDrive\Documents",
        r"C:\Users\Alice\OneDrive\Desktop",
        r"C:\Users\Alice\OneDrive\Pictures",
        r"\\server\share\app",
    ] {
        assert!(
            !is_safe_force_uninstall_dir(Path::new(blocked)),
            "expected force uninstall dir to be blocked: {blocked}"
        );
    }
    assert!(is_safe_force_uninstall_dir(Path::new(
        r"C:\Program Files\SomeRandomApp"
    )));

    for blocked_file in [
        r"C:\Users\Alice\NTUSER.DAT",
        r"C:\Users\Alice\AppData\Local\Microsoft\Windows\UsrClass.dat",
        r"C:\pagefile.sys",
        r"C:\hiberfil.sys",
        r"C:\bootmgr",
        r"\\server\share\file.txt",
    ] {
        assert!(
            !is_safe_target_file_path(Path::new(blocked_file)),
            "expected critical/UNC file to be blocked: {blocked_file}"
        );
    }
    assert!(is_safe_target_file_path(Path::new(
        r"C:\Temp\SweeperTest\file.tmp"
    )));
}

#[test]
fn audit_p0_7_p1_10_leftover_desktop_review_and_short_runtime_tokens() {
    use sweeper_core::leftovers::{
        classify_fs_match_tag, classify_registry_software_tag, score_candidate, LeftoverConfidence,
        LeftoverScanLevel,
    };

    // Desktop (review_only = true) must always produce Review / not selected by default.
    let desk_tag = classify_fs_match_tag("Blender", true, true);
    assert_eq!(desk_tag, "review");
    let (_, conf, sel) = score_candidate(desk_tag, LeftoverScanLevel::Moderate);
    assert_eq!(conf, LeftoverConfidence::Review);
    assert!(!sel);

    // 3-char / common runtime tokens (Git, OBS, Python) must not be auto-selected on FS.
    for tok in ["Git", "OBS", "Arc", "Box", "Python", "Java", "NodeJS"] {
        let tag = classify_fs_match_tag(tok, true, false);
        assert_eq!(
            tag, "review",
            "token {tok} must be downgraded to review on FS"
        );
        let (_, _, selected) = score_candidate(tag, LeftoverScanLevel::Moderate);
        assert!(!selected, "token {tok} must not be selected by default");
    }

    // Registry exact_appdata requires len >= 4 and non-runtime token.
    assert_ne!(classify_registry_software_tag("Git", true), "exact_appdata");
    assert_ne!(classify_registry_software_tag("OBS", true), "exact_appdata");
    assert_eq!(
        classify_registry_software_tag("MyCustomApp", true),
        "exact_appdata"
    );
}

#[tokio::test]
async fn audit_p0_8_assert_safe_junk_target_file_allows_confined_and_blocks_escape() {
    use sweeper_core::security::assert_safe_junk_target_file;

    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ok_file = root.path().join("temp_junk.tmp");
    std::fs::write(&ok_file, b"junk").unwrap();

    let outside_file = outside.path().join("secret.txt");
    std::fs::write(&outside_file, b"keep").unwrap();

    let res_ok = assert_safe_junk_target_file(root.path(), &ok_file).await;
    assert!(
        res_ok.is_ok(),
        "confined junk file should be allowed: {res_ok:?}"
    );

    assert!(assert_safe_junk_target_file(root.path(), &outside_file)
        .await
        .is_err());
    assert!(
        assert_safe_junk_target_file(root.path(), &root.path().join("..\\outside.tmp"))
            .await
            .is_err()
    );

    let browser_dir = root.path().join("User Data").join("Default");
    std::fs::create_dir_all(&browser_dir).unwrap();
    let bookmarks = browser_dir.join("Bookmarks");
    std::fs::write(&bookmarks, b"{}").unwrap();
    assert!(assert_safe_junk_target_file(root.path(), &bookmarks)
        .await
        .is_err());
}

#[tokio::test]
async fn audit_p0_9_duplicates_hardlink_dedup_and_last_copy_retention() {
    use sweeper_core::tools::{clean_duplicates_in_roots, scan_duplicates_in_roots};

    let dir = tempfile::tempdir().unwrap();
    let payload = vec![0xA5u8; 8192];

    // 1. Two NTFS hardlinks to the same physical file must NOT form a duplicate group.
    let link_a = dir.path().join("hl_a.bin");
    let link_b = dir.path().join("hl_b.bin");
    std::fs::write(&link_a, &payload).unwrap();
    std::fs::hard_link(&link_a, &link_b).unwrap();

    let hl_scan = scan_duplicates_in_roots(&[dir.path().to_path_buf()]);
    assert!(
        hl_scan.groups.is_empty(),
        "hardlinks must not be reported as duplicates: {hl_scan:?}"
    );
    assert_eq!(hl_scan.reclaimable_bytes, 0);

    // 2. Two independent copies: passing BOTH to clean_duplicates_in_roots must retain 1 copy.
    let dir2 = tempfile::tempdir().unwrap();
    let copy_a = dir2.path().join("real_a.bin");
    let copy_b = dir2.path().join("real_b.bin");
    std::fs::write(&copy_a, &payload).unwrap();
    std::fs::write(&copy_b, &payload).unwrap();

    let dup_scan = scan_duplicates_in_roots(&[dir2.path().to_path_buf()]);
    assert_eq!(dup_scan.groups.len(), 1);

    let _ = clean_duplicates_in_roots(
        vec![
            copy_a.to_string_lossy().into_owned(),
            copy_b.to_string_lossy().into_owned(),
        ],
        &[dir2.path().to_path_buf()],
    )
    .await;
    let remaining = usize::from(copy_a.exists()) + usize::from(copy_b.exists());
    assert!(
        remaining >= 1,
        "backend must always retain at least 1 physical copy of a duplicate group"
    );
}

#[test]
fn audit_p0_11_p2_7_updater_sha256_manifest_and_filename_ext() {
    use sweeper_core::security::sanitize_single_file_name;
    use sweeper_core::updater::{parse_sha256sums_for_asset, verify_sha256_manifest};

    let good_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let bad_hash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let manifest = format!("{good_hash}  SweeperWin_1.0.0_x64-setup.exe\n");

    assert_eq!(
        parse_sha256sums_for_asset(&manifest, "sweeperwin_1.0.0_x64-setup.exe").as_deref(),
        Some(good_hash)
    );
    assert!(verify_sha256_manifest(&manifest, "SweeperWin_1.0.0_x64-setup.exe", good_hash).is_ok());
    assert!(verify_sha256_manifest(
        &manifest,
        "SweeperWin_1.0.0_x64-setup.exe",
        &good_hash.to_uppercase()
    )
    .is_ok());
    assert!(verify_sha256_manifest(&manifest, "SweeperWin_1.0.0_x64-setup.exe", bad_hash).is_err());
    assert!(verify_sha256_manifest(&manifest, "missing.exe", good_hash).is_err());
    assert!(verify_sha256_manifest("", "SweeperWin_1.0.0_x64-setup.exe", good_hash).is_err());

    let long_name = format!("{}.exe", "a".repeat(100));
    let sanitized = sanitize_single_file_name(&long_name, "fallback.exe");
    assert!(sanitized.len() <= 80);
    assert!(
        sanitized.ends_with(".exe"),
        "extension must be preserved: {sanitized}"
    );
}

#[cfg(windows)]
#[test]
fn audit_p1_6_resolve_system_binary_path_32bit_syswow64() {
    use sweeper_core::programs::resolve_system_binary_path;

    let expected = Path::new(r"C:\Windows\SysWOW64\rundll32.exe");
    if expected.is_file() {
        let resolved = resolve_system_binary_path(r"C:\Windows\System32\rundll32.exe", "32-bit");
        assert!(
            resolved
                .to_ascii_lowercase()
                .contains(r"\syswow64\rundll32.exe"),
            "expected SysWOW64 redirect for 32-bit host, got {resolved}"
        );
    }
}

#[test]
fn audit_p1_4_p2_4_normalize_reg_key_and_utf16le_turkish_roundtrip() {
    use sweeper_core::backup::{
        decode_reg_file_bytes, encode_reg_utf16le_bom, normalize_reg_exe_key,
        reg_text_contains_hklm,
    };

    assert_eq!(
        normalize_reg_exe_key(r"HKCU\Software\Foo\\").as_deref(),
        Some(r"HKCU\Software\Foo")
    );
    assert_eq!(
        normalize_reg_exe_key(r"HKLM:\SOFTWARE\Bar\").as_deref(),
        Some(r"HKLM\SOFTWARE\Bar")
    );
    assert!(normalize_reg_exe_key(r"HKCU\").is_none());
    assert!(normalize_reg_exe_key(r"HKLM:\").is_none());

    let sample = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SweeperTest]\r\n\"Ad\"=\"Türkçe ğüşöçıİ\"\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\SweeperTest]\r\n\"Multi\"=hex(7):61,00,00,00,62,00,00,00,00,00\r\n";
    let encoded = encode_reg_utf16le_bom(sample);
    assert!(encoded.starts_with(&[0xFF, 0xFE]));
    let decoded = decode_reg_file_bytes(&encoded);
    assert_eq!(decoded, sample);
    assert!(reg_text_contains_hklm(&decoded));
    assert!(!reg_text_contains_hklm(
        "[HKEY_CURRENT_USER\\Software\\OnlyUser]"
    ));
}

#[cfg(windows)]
#[tokio::test]
async fn audit_p1_12_shred_file_secure_refuses_locked_file_without_truncating() {
    use std::os::windows::fs::OpenOptionsExt;
    use sweeper_core::shredder::shred_file_secure;
    use sweeper_core::types::ShredAlgorithm;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("locked.txt");
    let original = b"DO NOT TRUNCATE OR OVERWRITE THIS SECRET DATA!";
    std::fs::write(&target, original).unwrap();

    // Hold an open handle simulating another running process.
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2) // FILE_SHARE_READ | FILE_SHARE_WRITE (no DELETE)
        .open(&target)
        .unwrap();

    let res = shred_file_secure(
        dir.path(),
        "locked.txt",
        ShredAlgorithm::Zero1Pass,
        32,
        None,
        None,
    )
    .await;
    assert!(
        !res.success,
        "shredding a file held open by another handle must fail"
    );
    drop(holder);

    let after = std::fs::read(&target).unwrap();
    assert_eq!(
        after, original,
        "locked file must remain untouched and non-truncated"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn audit_p1_13_shred_directory_secure_keeps_original_name_on_locked_child() {
    use std::os::windows::fs::OpenOptionsExt;
    use sweeper_core::shredder::shred_directory_secure;
    use sweeper_core::types::ShredAlgorithm;

    let parent = tempfile::tempdir().unwrap();
    let sub = parent.path().join("MyRealFolder");
    std::fs::create_dir_all(&sub).unwrap();
    let locked = sub.join("busy.dat");
    std::fs::write(&locked, b"still-in-use").unwrap();

    let holder = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1 | 2)
        .open(&locked)
        .unwrap();

    let results = shred_directory_secure(
        &sub,
        "MyRealFolder",
        ShredAlgorithm::Zero1Pass,
        32,
        None,
        None,
    )
    .await;
    drop(holder);

    assert!(results.iter().any(|r| !r.success));
    assert!(
        sub.exists(),
        "directory with locked file must retain its original name"
    );
    let has_shred_leftover = std::fs::read_dir(parent.path())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".shred"));
    assert!(
        !has_shred_leftover,
        "directory must not be left renamed as *.shred"
    );
}

#[test]
fn audit_p1_7_epic_online_services_keeps_launcher_protection_active() {
    use sweeper_core::programs::{is_protected_launcher_path, is_target_itself_launcher};

    assert_eq!(is_target_itself_launcher("Epic Online Services", ""), None);
    assert!(is_protected_launcher_path(
        Path::new(
            r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"
        ),
        "Epic Online Services",
        ""
    ));
}

#[tokio::test]
async fn audit_p1_27_config_json_non_utf8_recovers_cleanly() {
    use sweeper_core::store::AppStore;

    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.json");
    std::fs::write(&cfg, [0xFFu8, 0xFE, 0x80, 0x00, 0xC3]).unwrap();

    let store = AppStore::new(cfg);
    let state = store
        .load_state()
        .await
        .expect("invalid UTF-8 config.json must recover");
    assert_eq!(state.updater.github_owner, "rradaa");
    assert_eq!(state.updater.github_repo, "SweeperWin");

    let has_bak = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".corrupt."));
    assert!(has_bak, "corrupt non-UTF-8 config.json should be backed up");
}

#[test]
fn audit_p1_24_startup_disabled_ci_and_task_xml_enabled() {
    use sweeper_core::tools::{parse_task_xml_enabled, strip_disabled_suffix_ci};

    assert_eq!(strip_disabled_suffix_ci("Foo.Disabled"), ("Foo", true));
    assert_eq!(strip_disabled_suffix_ci("Bar.DISABLED"), ("Bar", true));
    assert_eq!(strip_disabled_suffix_ci("Baz.exe"), ("Baz.exe", false));

    assert!(parse_task_xml_enabled(
        r#"<Task><Settings><Enabled>true</Enabled></Settings><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers></Task>"#
    ));
    assert!(!parse_task_xml_enabled(
        r#"<Task><Settings id="1"><Enabled> false </Enabled></Settings><Triggers><LogonTrigger /></Triggers></Task>"#
    ));
    assert!(!parse_task_xml_enabled(
        r#"<Task><Settings><Enabled>true</Enabled></Settings><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers></Task>"#
    ));
}

#[test]
fn audit_p1_15_negative_4k_5k_monitor_bounds_preserved() {
    use sweeper_core::settings::{sanitize_settings, AppSettings, WindowBounds};

    let s = AppSettings {
        window_bounds: Some(WindowBounds {
            x: -5120,
            y: -1440,
            width: 1920,
            height: 1080,
            maximized: false,
        }),
        ..AppSettings::default()
    };
    let clean = sanitize_settings(s);
    let b = clean
        .window_bounds
        .expect("negative 5K monitor coordinates must be preserved");
    assert_eq!(b.x, -5120);
    assert_eq!(b.y, -1440);
}

// ── Milestone M5.1 (TST-01): Wave 1–4 Regression Tests ───────────────────────

struct EnvVarGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvVarGuard {
    fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(vars.len());
        for &(key, val) in vars {
            saved.push((key, std::env::var(key).ok()));
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        for (key, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[test]
fn m5_1_tst_01_updater_sha256sums_encodings_malformed_and_rate_limit() {
    use sweeper_core::updater::{
        decode_sha256sums_bytes, format_github_rate_limit_message, parse_sha256sums_for_asset,
        select_best_windows_asset_for_scope, InstallerScope,
    };

    let digest = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0";
    let asset = "SweeperWin_1.0.0_x64-setup.exe";
    let manifest_text = format!(
        "# Generated by release.yml\r\nmalformed-line-without-separator\r\n1234  short_hash.exe\r\n{digest}  {asset}\r\n"
    );

    // 1. Plain UTF-8
    let plain = decode_sha256sums_bytes(manifest_text.as_bytes()).unwrap();
    assert_eq!(
        parse_sha256sums_for_asset(&plain, asset).as_deref(),
        Some(digest)
    );

    // 2. UTF-8 BOM (0xEF 0xBB 0xBF)
    let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
    utf8_bom.extend_from_slice(manifest_text.as_bytes());
    let decoded_utf8_bom = decode_sha256sums_bytes(&utf8_bom).unwrap();
    assert_eq!(
        parse_sha256sums_for_asset(&decoded_utf8_bom, asset).as_deref(),
        Some(digest)
    );

    // 3. UTF-16LE BOM (0xFF 0xFE)
    let mut utf16le = vec![0xFF, 0xFE];
    for u in manifest_text.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    let decoded_le = decode_sha256sums_bytes(&utf16le).unwrap();
    assert_eq!(
        parse_sha256sums_for_asset(&decoded_le, asset).as_deref(),
        Some(digest)
    );

    // 4. UTF-16BE BOM (0xFE 0xFF)
    let mut utf16be = vec![0xFE, 0xFF];
    for u in manifest_text.encode_utf16() {
        utf16be.extend_from_slice(&u.to_be_bytes());
    }
    let decoded_be = decode_sha256sums_bytes(&utf16be).unwrap();
    assert_eq!(
        parse_sha256sums_for_asset(&decoded_be, asset).as_deref(),
        Some(digest)
    );

    // Malformed odd byte length UTF-16 and invalid UTF-8 must fail cleanly
    assert!(decode_sha256sums_bytes(&[0xFF, 0xFE, 0x41]).is_err());
    assert!(decode_sha256sums_bytes(&[0xFE, 0xFF, 0x41]).is_err());
    assert!(decode_sha256sums_bytes(&[0xFF, 0x80]).is_err());

    // 5. GitHub rate-limit formatting (403 / 429)
    let msg_403 = format_github_rate_limit_message(
        403,
        Some("0"),
        Some(&(Utc::now().timestamp() + 300).to_string()),
        None,
    )
    .expect("403 with remaining=0 must produce rate-limit message");
    assert!(msg_403.contains("403"));
    assert!(msg_403.contains("sınırı") || msg_403.contains("dakika"));

    let msg_429 = format_github_rate_limit_message(429, Some("0"), None, Some("120"))
        .expect("429 must produce rate-limit message");
    assert!(msg_429.contains("429"));
    assert!(msg_429.contains("2 dakika"));

    assert!(format_github_rate_limit_message(200, Some("0"), None, None).is_none());
    assert!(format_github_rate_limit_message(403, Some("59"), None, None).is_none());

    // 6. Scope-matched installer preference
    let release_assets = [
        GitHubAssetPayload {
            name: Some("SweeperWin_1.0.0_x64-setup.exe".into()),
            size: Some(20_000_000),
            content_type: None,
            browser_download_url: Some(
                "https://github.com/rradaa/SweeperWin/releases/download/v1.0.0/SweeperWin_1.0.0_x64-setup.exe".into(),
            ),
        },
        GitHubAssetPayload {
            name: Some("SweeperWin_1.0.0_x64_en-US.msi".into()),
            size: Some(22_000_000),
            content_type: None,
            browser_download_url: Some(
                "https://github.com/rradaa/SweeperWin/releases/download/v1.0.0/SweeperWin_1.0.0_x64_en-US.msi".into(),
            ),
        },
    ];
    assert_eq!(
        select_best_windows_asset_for_scope(&release_assets, InstallerScope::Msi)
            .unwrap()
            .name,
        "SweeperWin_1.0.0_x64_en-US.msi"
    );
    assert_eq!(
        select_best_windows_asset_for_scope(&release_assets, InstallerScope::Nsis)
            .unwrap()
            .name,
        "SweeperWin_1.0.0_x64-setup.exe"
    );
}

#[test]
fn m5_1_tst_01_system32_resolution_and_bridge_security() {
    use sweeper_core::bridge::{is_allowed_bridge_executable, validate_bridge_path};
    use sweeper_core::programs::resolve_system_binary_path;
    use sweeper_core::windows_system::resolve_system32_binary;

    for bin in [
        "msiexec",
        "cmd",
        "powershell.exe",
        "reg.exe",
        "regedit.exe",
        "explorer.exe",
    ] {
        let resolved = resolve_system32_binary(bin);
        assert!(
            resolved.is_absolute(),
            "{bin} must resolve to an absolute path: {resolved:?}"
        );
        #[cfg(windows)]
        {
            assert!(resolved.is_file(), "{bin} must exist on disk: {resolved:?}");
            let low = resolved.to_string_lossy().to_ascii_lowercase();
            assert!(
                low.contains(r"\windows\"),
                "{bin} must resolve inside Windows directory, got {low}"
            );
            assert!(!low.starts_with('.'));
        }
    }
    assert!(!resolve_system32_binary("../cmd.exe").exists());

    // programs::resolve_system_binary_path
    assert_eq!(
        resolve_system_binary_path("./cmd.exe", "64-bit"),
        "./cmd.exe"
    );
    assert_eq!(
        resolve_system_binary_path("custom_cwd_tool.exe", "64-bit"),
        "custom_cwd_tool.exe"
    );
    #[cfg(windows)]
    {
        for sys_bin in ["cmd.exe", "powershell.exe"] {
            let resolved = resolve_system_binary_path(sys_bin, "64-bit");
            let p = Path::new(&resolved);
            assert!(p.is_absolute() && p.is_file(), "{sys_bin} -> {resolved}");
            assert!(
                resolved.to_ascii_lowercase().contains(r"\system32\"),
                "expected System32 in {resolved}"
            );
        }
    }

    // bridge::is_allowed_bridge_executable
    assert!(is_allowed_bridge_executable("powershell.exe"));
    assert!(is_allowed_bridge_executable("reg.exe"));
    assert!(is_allowed_bridge_executable("taskkill.exe"));
    assert!(!is_allowed_bridge_executable("cmd.exe"));
    assert!(!is_allowed_bridge_executable(
        r"C:\Windows\System32\reg.exe"
    ));
    assert!(!is_allowed_bridge_executable("../reg.exe"));

    // bridge::validate_bridge_path
    assert!(validate_bridge_path(r"C:\Temp\..\Windows\win.ini").is_err());
    assert!(validate_bridge_path(r"\\server\share\file.txt").is_err());
    assert!(validate_bridge_path(r"relative\file.txt").is_err());
    assert!(validate_bridge_path("C:\\Temp\\bad\0file.txt").is_err());
    #[cfg(windows)]
    assert!(validate_bridge_path(r"C:\Users\Test\file.txt").is_ok());
}

#[tokio::test]
async fn m5_1_tst_01_exclusive_temp_reparse_and_special_char_paths() {
    use sweeper_core::programs::{expand_windows_env_vars, parse_uninstall_command_with_tail};
    use sweeper_core::windows_system::{
        create_exclusive_temp_file, file_link_count, format_win32_command_line_args,
        has_reparse_ancestor_or_file,
    };

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("state.json");

    let (t1, f1) = create_exclusive_temp_file(&target, "tmp").unwrap();
    let (t2, f2) = create_exclusive_temp_file(&target, "tmp").unwrap();
    drop(f1);
    drop(f2);
    assert_ne!(t1, t2);
    assert!(t1.is_file() && t2.is_file());
    assert!(!has_reparse_ancestor_or_file(&t1));
    assert_eq!(file_link_count(&t1), Some(1));

    // Special-character paths: &, ', %, spaces, Turkish İ/Ş/Ğ
    let special_dir = dir.path().join("O'Connor & Sons %TEMP% İ Ş Ğ");
    tokio::fs::create_dir_all(&special_dir).await.unwrap();

    // expand_windows_env_vars preserves existing literal %TEMP% path on disk
    let literal_exe = special_dir.join("app.exe");
    tokio::fs::write(&literal_exe, b"MZ").await.unwrap();
    let literal_str = literal_exe.to_string_lossy().into_owned();
    assert_eq!(expand_windows_env_vars(&literal_str), literal_str);

    // Tokenize backslash+quote handling via parse_uninstall_command_with_tail on existing literal %TEMP% path
    let cmd_str = format!(r#""{literal_str}" /dir="C:\App\\" /label="O'Connor & Sons""#);
    let (exe, args, _tail) = parse_uninstall_command_with_tail(&cmd_str).unwrap();
    assert_eq!(exe, literal_str);
    assert_eq!(
        args,
        vec![
            r"/dir=C:\App\".to_string(),
            "/label=O'Connor & Sons".to_string()
        ]
    );

    // Non-existent %VAR% path expands normally when variable is present in env
    let non_existent_var = "%SWEEPER_MISSING_VAR_CHECK_12345%";
    let _env_guard = ENV_LOCK.lock().await;
    let _vars = EnvVarGuard::set(&[("SWEEPER_MISSING_VAR_CHECK_12345", Some(r"C:\Expanded"))]);
    assert_eq!(
        expand_windows_env_vars(&format!(r"{non_existent_var}\missing.exe")),
        r"C:\Expanded\missing.exe"
    );
    drop(_vars);
    drop(_env_guard);

    // format_win32_command_line_args handles trailing backslash + special characters
    let formatted = format_win32_command_line_args(&[
        r"C:\Users\O'Connor & Sons %TEMP% İ\App\".into(),
        "/S".into(),
    ]);
    assert_eq!(formatted, r#""C:\Users\O'Connor & Sons %TEMP% İ\App\\" /S"#);

    // scan_directory_stream + shred_file_secure on real special-char subdir
    let junk_name = "test & ' % İ Ş Ğ.tmp";
    let junk_file = special_dir.join(junk_name);
    tokio::fs::write(&junk_file, vec![0x5Au8; 2048])
        .await
        .unwrap();

    let scan = scan_directory_stream(
        &special_dir,
        Some(dir.path()),
        JunkCategoryId::UserTemp,
        StreamScanOptions {
            min_file_age_days: 0,
            low_priority_yield: false,
            extensions: Some(&[".tmp"]),
            max_collected_files: 50,
        },
    )
    .await;
    assert_eq!(scan.file_count, 1);
    assert_eq!(scan.total_bytes, 2048);

    let rel_path = format!("O'Connor & Sons %TEMP% İ Ş Ğ/{junk_name}");
    let shred = shred_file_secure(
        dir.path(),
        &rel_path,
        ShredAlgorithm::Zero1Pass,
        32,
        None,
        None,
    )
    .await;
    assert!(
        shred.success,
        "shred failed on special-char path: {:?}",
        shred.error
    );
    assert!(!junk_file.exists());
}

#[test]
fn m5_1_tst_01_schedule_strict_hhmm_and_monthly_clamping() {
    use chrono::NaiveDate;
    use sweeper_core::schedule::parse_strict_hhmm;

    assert_eq!(parse_strict_hhmm("00:00"), Some((0, 0)));
    assert_eq!(parse_strict_hhmm("23:59"), Some((23, 59)));
    for bad in ["24:00", "3:0", "12:60", "abc"] {
        assert_eq!(parse_strict_hhmm(bad), None, "expected None for {bad}");
    }

    let local_to_utc = |y: i32, m: u32, d: u32, h: u32, min: u32| -> DateTime<Utc> {
        let naive = NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, min, 0)
            .unwrap();
        chrono::Local
            .from_local_datetime(&naive)
            .earliest()
            .unwrap()
            .with_timezone(&Utc)
    };

    let cases = [
        // Jan 31 12:00 -> Feb 28 (non-leap 2026)
        ((2026, 1, 31, 12, 0), (2026, 2, 28)),
        // Jan 31 12:00 -> Feb 29 (leap 2028)
        ((2028, 1, 31, 12, 0), (2028, 2, 29)),
        // Mar 31 12:00 -> Apr 30
        ((2026, 3, 31, 12, 0), (2026, 4, 30)),
        // Dec 1 00:00 -> Dec 31
        ((2026, 12, 1, 0, 0), (2026, 12, 31)),
    ];

    for ((ry, rm, rd, rh, rmin), (ey, em, ed)) in cases {
        let ref_dt = local_to_utc(ry, rm, rd, rh, rmin);
        let iso = compute_next_run(
            ScheduleTimeInput {
                cadence: ScheduleCadence::Monthly,
                time_of_day: "03:00",
                day_of_week: 0,
                day_of_month: 31,
            },
            ref_dt,
        );
        let next_local = DateTime::parse_from_rfc3339(&iso)
            .unwrap()
            .with_timezone(&chrono::Local);
        assert_eq!(
            (next_local.year(), next_local.month(), next_local.day()),
            (ey, em, ed),
            "monthly 31 clamping mismatch for ref {ry}-{rm}-{rd}"
        );
    }
}

#[tokio::test]
async fn m5_1_tst_01_reports_local_buckets_paging_and_store_clear_tolerant() {
    use chrono::Local;
    use sweeper_core::reports::build_reports_summary_paged;
    use sweeper_core::store::parse_tolerant_json_array;
    use sweeper_core::types::{CleanupReport, ReportTrigger};

    let now_local = Local::now();
    let ts_latest_offset = (now_local - chrono::Duration::minutes(5))
        .with_timezone(&chrono::FixedOffset::east_opt(5 * 3600).unwrap())
        .to_rfc3339();
    let ts_older_z = (now_local - chrono::Duration::minutes(10))
        .with_timezone(&Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let ts_yesterday = (now_local - chrono::Duration::days(1))
        .with_timezone(&Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let reports = vec![
        CleanupReport {
            id: "rep_older".into(),
            timestamp: ts_older_z,
            trigger: ReportTrigger::Manual,
            action_label: "Older".into(),
            categories: Vec::new(),
            total_files_removed: 2,
            total_bytes_freed: 1_000,
            errors_count: 0,
            duration_ms: 100,
            peak_rss_mb: 20.0,
            shred_algorithm: None,
        },
        CleanupReport {
            id: "rep_latest".into(),
            timestamp: ts_latest_offset,
            trigger: ReportTrigger::Manual,
            action_label: "Latest".into(),
            categories: Vec::new(),
            total_files_removed: 5,
            total_bytes_freed: 10_000,
            errors_count: 0,
            duration_ms: 200,
            peak_rss_mb: 20.0,
            shred_algorithm: None,
        },
        CleanupReport {
            id: "rep_yesterday".into(),
            timestamp: ts_yesterday,
            trigger: ReportTrigger::Scheduled,
            action_label: "Yesterday".into(),
            categories: Vec::new(),
            total_files_removed: 1,
            total_bytes_freed: 2_000,
            errors_count: 0,
            duration_ms: 150,
            peak_rss_mb: 20.0,
            shred_algorithm: None,
        },
    ];

    let s7 = build_reports_summary_paged(&reports, &[], "7d", 0, Some(1));
    assert_eq!(s7.total_logs_count, 3);
    assert_eq!(s7.logs.len(), 1);
    assert_eq!(s7.logs[0].id, "rep_latest", "logs must be epoch-sorted");
    assert_eq!(s7.trend.len(), 7);
    assert_eq!(s7.trend.iter().map(|b| b.percent).max(), Some(100));

    let s30 = build_reports_summary_paged(&reports, &[], "30d", 0, None);
    assert!(s30.trend.len() <= 7);
    assert_eq!(s30.trend.iter().map(|b| b.percent).max(), Some(100));

    let sall = build_reports_summary_paged(&reports, &[], "all", 0, None);
    assert!(sall.trend.len() <= 7);
    assert_eq!(sall.trend.iter().map(|b| b.percent).max(), Some(100));

    // Store clear_reports clears both config.json reports and sibling uninstall_history.json
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.json");
    let hist = dir.path().join("uninstall_history.json");
    let store = AppStore::new(cfg);
    store.append_report(reports[0].clone()).await.unwrap();
    tokio::fs::write(&hist, br#"[{"id":"u1"}]"#).await.unwrap();

    store.clear_reports().await.unwrap();
    assert!(store.load_state().await.unwrap().reports.is_empty());
    assert_eq!(tokio::fs::read_to_string(&hist).await.unwrap().trim(), "[]");

    // parse_tolerant_json_array keeps valid items alongside corrupt objects
    let raw =
        serde_json::json!([reports[0], {"id": "corrupt", "totalBytesFreed": "bad"}]).to_string();
    let parsed: Vec<CleanupReport> = parse_tolerant_json_array(&raw, "m5_1_test").unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "rep_older");
}

#[tokio::test]
async fn m5_1_tst_01_backup_delete_preview_prune_and_vss_classification() {
    use sweeper_core::backup::{
        classify_restore_point_output, delete_snapshot, encode_reg_utf16le_bom,
        preview_snapshot_keys, prune_old_backups, prune_snapshots_in_dir, BackupSnapshot,
        RestorePointStatus,
    };
    use sweeper_core::types::BackupConfig;

    let _env_guard = ENV_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_string_lossy().into_owned();
    let _vars = EnvVarGuard::set(&[
        ("SWEEPER_DATA_DIR", Some(&data_dir)),
        ("SWEEPER_NATIVE_WINDOWS", Some("false")),
    ]);

    let backups_dir = dir.path().join("Backups");
    tokio::fs::create_dir_all(&backups_dir).await.unwrap();

    let reg_content = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SweeperTestA]\r\n\"K\"=\"V\"\r\n[-HKEY_LOCAL_MACHINE\\SOFTWARE\\SweeperTestB]\r\n";
    let utf16_path = backups_dir.join("snap_utf16.reg");
    let utf8_path = backups_dir.join("snap_utf8.reg");
    let extra_path = backups_dir.join("snap_extra.reg");
    tokio::fs::write(&utf16_path, encode_reg_utf16le_bom(reg_content))
        .await
        .unwrap();
    tokio::fs::write(&utf8_path, reg_content.as_bytes())
        .await
        .unwrap();
    tokio::fs::write(&extra_path, reg_content.as_bytes())
        .await
        .unwrap();

    let snapshots = vec![
        BackupSnapshot {
            id: "bkp_sys1".into(),
            name: "System RP 1".into(),
            kind: "system".into(),
            file_name: String::new(),
            created_at: "2026-12-27T10:00:00.000Z".into(),
            size_bytes: 0,
            restorable: false,
            file_exists: false,
            ..Default::default()
        },
        BackupSnapshot {
            id: "bkp_u16".into(),
            name: "UTF16 Reg".into(),
            kind: "registry".into(),
            file_name: "snap_utf16.reg".into(),
            created_at: "2026-12-27T09:00:00.000Z".into(),
            size_bytes: 120,
            restorable: true,
            file_exists: true,
            ..Default::default()
        },
        BackupSnapshot {
            id: "bkp_u8".into(),
            name: "UTF8 Reg".into(),
            kind: "registry".into(),
            file_name: "snap_utf8.reg".into(),
            created_at: "2026-12-27T08:00:00.000Z".into(),
            size_bytes: 100,
            restorable: true,
            file_exists: true,
            ..Default::default()
        },
        BackupSnapshot {
            id: "bkp_extra".into(),
            name: "Extra Reg".into(),
            kind: "registry".into(),
            file_name: "snap_extra.reg".into(),
            created_at: "2026-12-27T07:00:00.000Z".into(),
            size_bytes: 100,
            restorable: true,
            file_exists: true,
            ..Default::default()
        },
    ];
    tokio::fs::write(
        backups_dir.join("backups.json"),
        serde_json::to_vec_pretty(&snapshots).unwrap(),
    )
    .await
    .unwrap();

    // preview_snapshot_keys on UTF-16LE BOM and UTF-8 .reg
    let keys_u16 = preview_snapshot_keys("bkp_u16").await.unwrap();
    let keys_u8 = preview_snapshot_keys("bkp_u8").await.unwrap();
    let expected_keys = vec![
        r"HKEY_CURRENT_USER\Software\SweeperTestA".to_string(),
        r"-HKEY_LOCAL_MACHINE\SOFTWARE\SweeperTestB".to_string(),
    ];
    assert_eq!(keys_u16, expected_keys);
    assert_eq!(keys_u8, expected_keys);

    // delete_snapshot removes .reg file and metadata
    delete_snapshot("bkp_extra").await.unwrap();
    assert!(!extra_path.exists());
    let after_del: Vec<BackupSnapshot> = serde_json::from_slice(
        &tokio::fs::read(backups_dir.join("backups.json"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!after_del.iter().any(|s| s.id == "bkp_extra"));

    // prune_snapshots_in_dir preserves kind == "system" against .reg max_count = 1
    let mut prune_list = after_del.clone();
    let removed_count = prune_snapshots_in_dir(&backups_dir, &mut prune_list, 1, u64::MAX).await;
    assert_eq!(removed_count, 1);
    assert!(prune_list.iter().any(|s| s.id == "bkp_sys1"));
    assert_eq!(prune_list.iter().filter(|s| s.kind != "system").count(), 1);
    assert!(!utf8_path.exists());
    assert!(utf16_path.exists());

    // prune_snapshots_in_dir with max_count = 0 preserves kind == "system" and evicts remaining .reg
    let removed_zero = prune_snapshots_in_dir(&backups_dir, &mut prune_list, 0, u64::MAX).await;
    assert_eq!(removed_zero, 1);
    assert!(!utf16_path.exists());
    assert!(prune_list.iter().any(|s| s.id == "bkp_sys1"));
    assert_eq!(prune_list.iter().filter(|s| s.kind != "system").count(), 0);

    // prune_old_backups(0, ...) clears all snapshots and leaves no .reg files
    tokio::fs::write(&utf8_path, reg_content.as_bytes())
        .await
        .unwrap();
    tokio::fs::write(
        backups_dir.join("backups.json"),
        serde_json::to_vec_pretty(&prune_list).unwrap(),
    )
    .await
    .unwrap();
    let overview_zero = prune_old_backups(0, BackupConfig::default()).await.unwrap();
    assert!(!utf8_path.exists());
    assert!(overview_zero.snapshots.is_empty());

    // classify_restore_point_output
    let r24 = classify_restore_point_output(
        true,
        false,
        "SW_WARN: Cannot create restore point within the past 1440 minutes.",
        "",
    );
    assert_eq!(r24.status, RestorePointStatus::Skipped24hLimit);
    assert!(!r24.created);

    let rdis = classify_restore_point_output(
        false,
        false,
        "",
        "SW_ERR: System protection is turned off (0x80042302)",
    );
    assert_eq!(rdis.status, RestorePointStatus::ProtectionDisabled);

    let rshad = classify_restore_point_output(
        false,
        false,
        "",
        "SW_ERR: Not enough disk space for shadow copy storage (0x8004230f)",
    );
    assert_eq!(rshad.status, RestorePointStatus::InsufficientShadowStorage);

    let rok = classify_restore_point_output(true, false, "", "");
    assert_eq!(rok.status, RestorePointStatus::Created);
    assert!(rok.created);
}

#[tokio::test]
async fn m5_1_tst_01_tools_hardlinks_telemetry_and_background_daemon() {
    use sweeper_core::background::BackgroundDaemon;
    use sweeper_core::scanner::UserApprovedFiles;
    use sweeper_core::store::BackgroundScanPatch;
    use sweeper_core::telemetry::collect_system_telemetry;
    use sweeper_core::tools::scan_duplicates_in_roots;
    use sweeper_core::types::CleanupSchedule;

    // 1. Distinct identical files (n_number_of_links == 1) must NOT collapse as hardlinks
    let dup_dir = tempfile::tempdir().unwrap();
    let payload = vec![0x33u8; 8192];
    std::fs::write(dup_dir.path().join("copy1.bin"), &payload).unwrap();
    std::fs::write(dup_dir.path().join("copy2.bin"), &payload).unwrap();
    std::fs::write(dup_dir.path().join("copy3.bin"), &payload).unwrap();

    let dup_res = scan_duplicates_in_roots(&[dup_dir.path().to_path_buf()]);
    assert_eq!(dup_res.groups.len(), 1);
    assert_eq!(dup_res.groups[0].paths.len(), 3);
    assert_eq!(dup_res.duplicate_count, 2);
    assert_eq!(dup_res.reclaimable_bytes, 2 * 8192);

    // 2. collect_system_telemetry
    let telem = collect_system_telemetry(0, 0).await;
    assert!(telem.memory.total_gb > 0.0);
    #[cfg(windows)]
    {
        assert!(telem.disk.available);
        assert!(telem.disk.total_bytes > 0);
        assert!(telem.disk.used_bytes <= telem.disk.total_bytes);
    }

    // 3. BackgroundDaemon::tick_with_inputs
    let _env_guard = ENV_LOCK.lock().await;
    let store_dir = tempfile::tempdir().unwrap();
    let data_dir = store_dir.path().to_string_lossy().into_owned();
    let _vars = EnvVarGuard::set(&[
        ("SWEEPER_DATA_DIR", Some(&data_dir)),
        ("SWEEPER_NATIVE_WINDOWS", Some("false")),
    ]);

    let store = Arc::new(AppStore::new(store_dir.path().join("config.json")));
    let daemon = BackgroundDaemon::new(Arc::clone(&store), Arc::new(UserApprovedFiles::new()));
    store
        .update_background_scan(BackgroundScanPatch {
            enabled: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    store.clear_reports().await.unwrap();

    let base_now = Utc::now();
    let due_2m = (base_now - chrono::Duration::minutes(2))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let due_3m = (base_now - chrono::Duration::minutes(3))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    store
        .save_schedules(vec![
            CleanupSchedule {
                id: "idle_1".into(),
                name: "Idle".into(),
                enabled: true,
                cadence: ScheduleCadence::OnIdle,
                time_of_day: "03:00".into(),
                day_of_week: 0,
                day_of_month: 1,
                categories: Vec::new(),
                min_file_age_days: 0,
                use_secure_shred: false,
                shred_algorithm: ShredAlgorithm::Zero1Pass,
                last_run_at: None,
                next_run_at: due_2m.clone(),
                created_at: base_now.to_rfc3339(),
            },
            CleanupSchedule {
                id: "wake_a".into(),
                name: "Wake A".into(),
                enabled: true,
                cadence: ScheduleCadence::Daily,
                time_of_day: "03:00".into(),
                day_of_week: 0,
                day_of_month: 1,
                categories: Vec::new(),
                min_file_age_days: 0,
                use_secure_shred: false,
                shred_algorithm: ShredAlgorithm::Zero1Pass,
                last_run_at: None,
                next_run_at: due_2m,
                created_at: base_now.to_rfc3339(),
            },
            CleanupSchedule {
                id: "wake_b".into(),
                name: "Wake B".into(),
                enabled: true,
                cadence: ScheduleCadence::Daily,
                time_of_day: "03:00".into(),
                day_of_week: 0,
                day_of_month: 1,
                categories: Vec::new(),
                min_file_age_days: 0,
                use_secure_shred: false,
                shred_algorithm: ShredAlgorithm::Zero1Pass,
                last_run_at: None,
                next_run_at: due_3m,
                created_at: base_now.to_rfc3339(),
            },
        ])
        .await
        .unwrap();

    // Tick 1 establishes baseline timestamp; OnIdle must reject idle_secs = None.
    // (Use only idle_1 enabled first to isolate OnIdle = None check.)
    store
        .update_schedules(|list| {
            for s in list.iter_mut() {
                if s.id != "idle_1" {
                    s.enabled = false;
                }
            }
        })
        .await
        .unwrap();
    daemon.tick_with_inputs(base_now, None).await.unwrap();
    let s_after_t1 = store.load_state().await.unwrap();
    assert!(s_after_t1.reports.is_empty());
    assert!(s_after_t1.schedules[0].last_run_at.is_none());

    // Re-enable wake_a and wake_b, then simulate +180s wake jump with idle_secs = Some(600).
    store
        .update_schedules(|list| {
            for s in list.iter_mut() {
                s.enabled = true;
            }
        })
        .await
        .unwrap();
    let wake_now = base_now + chrono::Duration::seconds(180);
    daemon.tick_with_inputs(wake_now, Some(600)).await.unwrap();

    let s_after_t2 = store.load_state().await.unwrap();
    let idle_after = s_after_t2
        .schedules
        .iter()
        .find(|s| s.id == "idle_1")
        .unwrap();
    assert!(
        idle_after.last_run_at.is_none(),
        "OnIdle must be deferred on wake jump"
    );
    assert_eq!(
        s_after_t2.reports.len(),
        1,
        "wake jump must coalesce due schedules to prevent catch-up storms"
    );
}

#[test]
fn m5_1_tst_01_cli_parser_strict_rejection_on_trailing_flags() {
    for bad_cmd in [
        r#"XUninPro /hunter /extra"#,
        r#"XUninPro /hunter trailing"#,
        r#"XUninPro /update /unknown"#,
        r#"XUninPro /tu "OBS Studio" /extra"#,
        r#"XUninPro /export "C:\Exports\apps.txt" /unknown"#,
        r#"XUninPro /wa "Xbox;Clipchamp" /extra"#,
    ] {
        let err = parse_cli_line(bad_cmd).unwrap_err();
        assert_eq!(err.error_code, 87, "expected error_code 87 for {bad_cmd}");
    }
}

#[test]
fn nested_leftovers_are_bounded_and_require_review() {
    use sweeper_core::leftovers::{scan_fs_roots_for_tokens, LeftoverScanLevel};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Roaming");
    for rel in [
        "OtherVendor/BlueWidget",
        "OtherVendor/Suite/blue-widget",
        "OtherVendor/Suite/Deep/BlueWidget",
        "OtherVendor/BlueWidgetPlus",
        "User Data/Default/BlueWidget",
        "Extensions/BlueWidget",
        "Acme/blue_widget",
    ] {
        std::fs::create_dir_all(root.join(rel)).unwrap();
    }
    std::fs::write(root.join("OtherVendor/blue-widget.log"), b"abc").unwrap();
    let scan = |level| {
        scan_fs_roots_for_tokens(
            &[(root.clone(), "AppData\\Roaming", false)],
            &["BlueWidget".into()],
            "Acme Inc.",
            &Default::default(),
            level,
        )
    };
    assert!(scan(LeftoverScanLevel::Safe).is_empty());
    let moderate = scan(LeftoverScanLevel::Moderate);
    assert_eq!(moderate.len(), 3, "{moderate:?}");
    assert!(moderate.iter().any(|i| i.size_bytes == 3));
    let deep = scan(LeftoverScanLevel::Advanced);
    assert_eq!(deep.len(), 4, "{deep:?}");
    assert!(deep.iter().any(|i| i.path.ends_with("blue-widget")));
    assert!(deep.iter().all(|i| !i.selected_by_default));
}

#[tokio::test]
async fn browser_cache_scan_only_accepts_direct_http_entries() {
    use sweeper_core::scanner::{scan_directory_stream, StreamScanOptions};
    let tmp = tempfile::tempdir().unwrap();
    for (rel, valid) in [
        ("User Data/Default/Cache/Cache_Data", "abcdef0123456789_0"),
        (
            "Mozilla/Firefox/Profiles/test/cache2/entries",
            "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
        ),
    ] {
        let root = tmp.path().join(rel);
        std::fs::create_dir_all(root.join("Extensions")).unwrap();
        std::fs::create_dir_all(root.join("nested")).unwrap();
        for name in [
            "Cookies",
            "Login Data",
            "Preferences",
            "History",
            "Bookmarks",
            "manifest.json",
            "addon.xpi",
            "unknown",
            "index",
            "f_000123.bak",
            valid,
        ] {
            std::fs::write(root.join(name), b"test").unwrap();
        }
        for dir in ["nested", "Extensions"] {
            std::fs::write(root.join(dir).join(valid), b"nested").unwrap();
        }
        let stats = scan_directory_stream(
            &root,
            None,
            JunkCategoryId::BrowserCache,
            StreamScanOptions {
                min_file_age_days: 0,
                low_priority_yield: false,
                extensions: None,
                max_collected_files: 100,
            },
        )
        .await;
        assert_eq!(stats.directories_traversed, 1);
        assert_eq!(stats.file_count, 1, "{stats:?}");
        assert_eq!(stats.files[0].file_name, valid);
    }
}
