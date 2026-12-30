#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use sweeper_core::cli_parser::parse_cli_tokens;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sweeper_cli_test_{prefix}_{}_{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sweeper-cli")
}

fn run_cli(args: &[&str], data_dir: Option<&Path>) -> Output {
    let mut cmd = Command::new(cli_bin());
    cmd.args(args);
    if let Some(dir) = data_dir {
        cmd.env("SWEEPER_DATA_DIR", dir);
        cmd.env("SWEEPER_NATIVE_WINDOWS", "false");
    }
    cmd.output().expect("execute sweeper-cli")
}

fn exit_code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

#[test]
fn help_and_empty_args_return_zero() {
    for args in [
        &[][..],
        &["--help"][..],
        &["-h"][..],
        &["/?"][..],
        &["XCmd", "/?"][..],
        &["XUninPro", "/?"][..],
        &["XUnPro", "/?"][..],
    ] {
        let out = run_cli(args, None);
        assert_eq!(exit_code(&out), 0, "expected exit 0 for args {:?}", args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.trim().is_empty(), "expected non-empty help output");
    }

    let root_help = run_cli(&["--help"], None);
    let text = String::from_utf8_lossy(&root_help.stdout);
    assert!(text.contains("--dry-run"));
    assert!(text.contains("--yes"));
    assert!(text.contains("--scan-json"));
}

#[test]
fn normalize_first_arg_via_legacy_exe_names() {
    let tmp = TempDirGuard::new("legacy_exe");
    let exe_ext = std::env::consts::EXE_SUFFIX;

    for (stem, expected_banner) in [
        ("XCmd", "SweeperWin CLI — XCmd"),
        ("XUninPro", "SweeperWin CLI — XUninPro"),
        ("XUnPro", "SweeperWin CLI — XUnPro"),
    ] {
        let target = tmp.path().join(format!("{stem}{exe_ext}"));
        std::fs::copy(cli_bin(), &target).expect("copy binary to legacy name");

        let help_out = Command::new(&target)
            .arg("/?")
            .output()
            .expect("run legacy exe /?");
        assert_eq!(exit_code(&help_out), 0);
        let stdout = String::from_utf8_lossy(&help_out.stdout);
        assert!(
            stdout.contains(expected_banner),
            "missing banner '{expected_banner}' in: {stdout}"
        );
    }

    let xcmd_path = tmp.path().join(format!("XCmd{exe_ext}"));
    let list_out = Command::new(&xcmd_path)
        .args(["/m", "__NO_SUCH_PROGRAM_CLI_TEST_999__"])
        .output()
        .expect("run XCmd /m");
    assert_eq!(exit_code(&list_out), 0);
}

#[test]
fn invalid_syntax_and_unknown_flags_return_exit_code_2() {
    let invalid_cases: &[&[&str]] = &[
        &["unknown_command"],
        &["XCmd", "/bogus"],
        &["XCmd", "/m"],
        &["XUninPro", "/hunter", "/bogus"],
        &["XUninPro", "/update", "/force"],
        &["XUninPro", "/tu"],
        &["XUninPro", "/tu", "AppName", "/mode", "Invalid"],
        &["XUninPro", "/export", "apps.txt", "/pdf"],
        &["XUninPro", "/export", "apps.txt", "/txt", "/html"],
        &["XUninPro", "/wa", "Xbox", "/extra"],
        &["XUninPro", "/wa", ";;;"],
        &["XUninPro", "/mu", "7-Zip", "/path", r"C:\Apps\7-Zip\"],
        &["XUninPro", "/be", "uBlock", "/safari"],
        &["--scan-json", "unexpected"],
    ];

    for args in invalid_cases {
        let out = run_cli(args, None);
        assert_eq!(
            exit_code(&out),
            2,
            "expected exit code 2 for {:?}, got {} (stdout={}, stderr={})",
            args,
            exit_code(&out),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for tokens in [
        vec!["XUninPro".into(), "/hunter".into(), "/bad".into()],
        vec!["XUninPro".into(), "/update".into(), "/bad".into()],
        vec!["XUninPro".into(), "/tu".into(), "App".into(), "/bad".into()],
        vec![
            "XUninPro".into(),
            "/export".into(),
            "out.txt".into(),
            "/bad".into(),
        ],
        vec!["XUninPro".into(), "/wa".into(), "App".into(), "/bad".into()],
    ] {
        let err = parse_cli_tokens(&tokens).expect_err("expected CliParseError");
        assert_eq!(err.error_code, 87);
    }
}

#[test]
fn dry_run_safety_on_destructive_commands() {
    let tmp = TempDirGuard::new("dry_run");
    let export_target = tmp.path().join("must_not_be_created.html");
    let export_str = export_target.to_string_lossy().into_owned();

    let cases: Vec<Vec<String>> = vec![
        vec![
            "--dry-run".into(),
            "XUninPro".into(),
            "/mu".into(),
            "NonExistentCliTestApp_123".into(),
            "/mode".into(),
            "Advanced".into(),
            "/64".into(),
        ],
        vec![
            "XUninPro".into(),
            "/tu".into(),
            "NonExistentTraced_123".into(),
            "--dry-run".into(),
        ],
        vec![
            "--dry-run".into(),
            "XUninPro".into(),
            "/export".into(),
            export_str,
            "/all".into(),
            "/html".into(),
        ],
        vec![
            "--dry-run".into(),
            "XUninPro".into(),
            "/wa".into(),
            "NonExistentUwp_123".into(),
        ],
        vec![
            "--dry-run".into(),
            "XUninPro".into(),
            "/be".into(),
            "NonExistentExt_123".into(),
            "/chrome".into(),
        ],
        vec![
            "--dry-run".into(),
            "--yes".into(),
            "XUninPro".into(),
            "/update".into(),
            "/silent".into(),
        ],
    ];

    for args in cases {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run_cli(&arg_refs, Some(tmp.path()));
        assert_eq!(
            exit_code(&out),
            0,
            "dry-run failed for {:?}: stderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("[DRY-RUN]"),
            "expected [DRY-RUN] marker in stdout for {:?}, got: {stdout}",
            args
        );
    }

    assert!(
        !export_target.exists(),
        "--dry-run /export must not create the output file"
    );
}

#[test]
fn xcmd_and_hunter_execute_cleanly() {
    let tmp = TempDirGuard::new("readonly_cmds");

    let xcmd_out = run_cli(
        &["--dry-run", "XCmd", "/m", "*", "/i", "/u", "/p"],
        Some(tmp.path()),
    );
    assert_eq!(exit_code(&xcmd_out), 0);

    let hunter_out = run_cli(&["XUninPro", "/hunter"], Some(tmp.path()));
    assert_eq!(exit_code(&hunter_out), 0);
}

#[test]
fn export_writes_valid_txt_html_and_xls_files() {
    let tmp = TempDirGuard::new("export_real");

    let txt_path = tmp.path().join("programs.txt");
    let html_path = tmp.path().join("programs.html");
    let xls_path = tmp.path().join("programs.xls");

    for (path, flag, needle) in [
        (&txt_path, "/txt", "Name\tVersion\tPublisher"),
        (&html_path, "/html", "<!DOCTYPE html>"),
        (&xls_path, "/xls", "<Workbook"),
    ] {
        let p_str = path.to_string_lossy().into_owned();
        let out = run_cli(
            &["XUninPro", "/export", &p_str, "/traced", flag],
            Some(tmp.path()),
        );
        assert_eq!(
            exit_code(&out),
            0,
            "export {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(path).expect("read exported file");
        assert!(content.contains(needle), "missing {needle} in {flag}");
    }
}

#[test]
fn scan_json_produces_valid_json() {
    let tmp = TempDirGuard::new("scan_json");
    let out = run_cli(&["--scan-json"], Some(tmp.path()));
    assert_eq!(
        exit_code(&out),
        0,
        "scan-json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("--scan-json must output valid JSON");
    assert!(parsed.get("scanId").is_some());
    assert!(parsed
        .get("categories")
        .and_then(|v| v.as_array())
        .is_some());
    assert!(parsed.get("totalBytes").is_some());
}
