//! Native CLI entry point supporting `sweeper-cli`, `XCmd`, `XUninPro`, and `XUnPro` syntax.
//!
//! Exit codes:
//! - `0`: Success (including help output and `--dry-run` simulations)
//! - `1`: Runtime error (target not found, uninstall/cleanup/update/I/O error, or declined confirmation)
//! - `2`: Syntax or usage error (`CliParseError` or invalid CLI flags)

use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use sweeper_core::cli_parser::{
    parse_cli_tokens, wildcard_to_regex, BrowserId, CliBinaryName, ExportFormat, ParsedCliCommand,
    ScanLevel,
};
use sweeper_core::leftovers::{
    clean_leftovers, is_file_delete_mode_supported, is_file_leftover_category, list_pending_scans,
    registry::RegistryCoverageState, remove_pending_scan, scan_leftovers, Coverage,
    LeftoverCleanRequest, LeftoverDeleteMode, LeftoverItem, LeftoverScanLevel, LeftoverScanReport,
    LeftoverScanRequest,
};
use sweeper_core::programs::{
    list_browser_extensions, list_desktop_programs, list_traced_programs, list_uwp_apps,
    remove_browser_extension, uninstall_program_cancellable_opts, BrowserExtensionItem,
    InstalledProgram,
};
use sweeper_core::scanner::{run_deep_scan, DeepScanParams};
use sweeper_core::security::normalize_lexical;
use sweeper_core::store::AppStore;
use sweeper_core::types::{ScanMode, UpdateCheckStatus, UpdateInstallPhase};
use sweeper_core::updater::UpdaterService;
use sweeper_core::windows_system::{
    create_exclusive_temp_file, harden_process_dll_search_order, has_reparse_ancestor_or_file,
    rename_atomic_windows_safe, set_console_utf8,
};

const SWEEPER_CLI_HELP: &str = r#"SweeperWin CLI (sweeper-cli)
Usage:
  sweeper-cli [--dry-run] [--yes] <command...>
  sweeper-cli --scan-json
  sweeper-cli --help | -h | /?

Global Flags:
  --dry-run      Simulate destructive operations without modifying files, registry, or apps
  --yes          Confirm destructive operations non-interactively
  --scan-json    Run a deep junk scan and output JSON
  --help, -h, /? Show this help message

Commands:
  XCmd [/m "pattern"] [/i] [/u] [/p] [/?]
  XUninPro /mu "Exact Name" [/path "Path"] [/mode Safe|Moderate|Advanced] [/32|/64]
  XUninPro /tu "Log Name"
  XUninPro /export "FilePath" [/all] [/traced] [/txt|/html|/xls]
  XUninPro /wa "App1;App2"
  XUninPro /be "Ext1;Ext2" [/ie|/edge|/chrome|/firefox|/opera] ["Profile"]
  XUninPro /update [/silent]
  XUninPro /hunter
  (XUnPro is supported as an alias for XUninPro)

Exit Codes:
  0  Success
  1  Runtime error (missing target, failed operation, I/O error, or aborted prompt)
  2  Syntax or usage error
"#;

const XCMD_HELP: &str = r#"SweeperWin CLI — XCmd (List installed programs)
Usage:
  XCmd /?
  XCmd [/m "pattern"] [/i] [/u] [/p]

Flags:
  /m "pattern"   Wildcard match filter (supports * and ?)
  /i             Include install path column
  /u             Include uninstall command column
  /p             Pause output between pages (when interactive terminal)
  /?             Show this help message
"#;

const XUNINPRO_HELP: &str = r#"SweeperWin CLI — XUninPro / XUnPro (Automated uninstall & utilities)
Usage:
  XUninPro /?
  XUninPro /mu "Exact Name" [/path "Path"] [/mode Safe|Moderate|Advanced] [/32|/64]
  XUninPro /tu "Log Name"
  XUninPro /export "FilePath" [/all] [/traced] [/txt|/html|/xls]
  XUninPro /wa "App1;App2"
  XUninPro /be "Ext1;Ext2" [/ie|/edge|/chrome|/firefox|/opera] ["Profile"]
  XUninPro /update [/silent]
  XUninPro /hunter

Global Flags:
  --dry-run      Simulate destructive operations without making changes
  --yes          Skip interactive confirmation prompts

Note: Trailing backslashes in /path are strictly forbidden by CLI syntax.
"#;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct GlobalOptions {
    dry_run: bool,
    yes: bool,
    scan_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HunterWindowEntry {
    pid: u32,
    title: String,
    process_name: String,
    exe_path: String,
    protected: bool,
}

fn strip_global_flags(raw_args: Vec<String>) -> (GlobalOptions, Vec<String>) {
    let mut opts = GlobalOptions::default();
    let mut filtered = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        match arg.as_str() {
            "--dry-run" => opts.dry_run = true,
            "--yes" => opts.yes = true,
            "--scan-json" => opts.scan_json = true,
            _ => filtered.push(arg),
        }
    }
    (opts, filtered)
}

fn is_legacy_binary_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let trimmed = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(trimmed, "xcmd" | "xuninpro" | "xunpro")
}

fn current_exe_legacy_stem() -> Option<String> {
    let stem = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))?;
    if is_legacy_binary_token(&stem) {
        Some(stem)
    } else {
        None
    }
}

fn normalize_first_arg_with_stem(raw_args: Vec<String>, exe_stem: Option<&str>) -> Vec<String> {
    if let Some(first) = raw_args.first() {
        if is_legacy_binary_token(first) {
            return raw_args;
        }
    }

    if let Some(stem) = exe_stem {
        if is_legacy_binary_token(stem) {
            let mut out = Vec::with_capacity(raw_args.len() + 1);
            out.push(stem.to_string());
            out.extend(raw_args);
            return out;
        }
    }

    raw_args
}

fn normalize_first_arg(raw_args: Vec<String>) -> Vec<String> {
    let stem = current_exe_legacy_stem();
    normalize_first_arg_with_stem(raw_args, stem.as_deref())
}

fn is_help_flag(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "--help" | "-h" | "/?" | "/help"
    )
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = input.chars().count();
    if count <= max_chars {
        return input.to_string();
    }
    if max_chars <= 3 {
        return input.chars().take(max_chars).collect();
    }
    let mut out: String = input.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn pad_right(input: &str, width: usize) -> String {
    let truncated = truncate_chars(input, width);
    let len = truncated.chars().count();
    if len >= width {
        truncated
    } else {
        let mut out = truncated;
        out.push_str(&" ".repeat(width - len));
        out
    }
}

fn confirm_action(prompt: &str, auto_yes: bool) -> bool {
    if auto_yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "Confirmation required for destructive action. Re-run with --yes to confirm non-interactively."
        );
        return false;
    }
    eprint!("{prompt} [y/N]: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes" | "e" | "evet"
    )
}

fn map_scan_level(level: ScanLevel) -> LeftoverScanLevel {
    match level {
        ScanLevel::Safe => LeftoverScanLevel::Safe,
        ScanLevel::Moderate => LeftoverScanLevel::Moderate,
        ScanLevel::Advanced => LeftoverScanLevel::Advanced,
    }
}

fn browser_matches(browser_id: BrowserId, actual: &str) -> bool {
    let low = actual.trim().to_ascii_lowercase();
    match browser_id {
        BrowserId::Ie => low == "ie" || low.contains("internet explorer"),
        BrowserId::Edge => low == "edge" || low.contains("edge"),
        BrowserId::Chrome => low == "chrome" || low.contains("chrome"),
        BrowserId::Firefox => low == "firefox" || low.contains("firefox"),
        BrowserId::Opera => low == "opera" || low.contains("opera"),
    }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn neutralize_spreadsheet_formula(raw: &str) -> String {
    let trimmed = raw.trim_start();
    if trimmed.starts_with(['=', '+', '-', '@']) {
        format!("'{raw}")
    } else {
        raw.to_string()
    }
}

fn format_export_txt(programs: &[InstalledProgram]) -> String {
    let mut out = String::from(
        "Name\tVersion\tPublisher\tArch\tSizeBytes\tInstallDate\tInstallLocation\tKind\n",
    );
    for p in programs {
        let line = [
            p.name.replace(['\t', '\r', '\n'], " "),
            p.version.replace(['\t', '\r', '\n'], " "),
            p.publisher.replace(['\t', '\r', '\n'], " "),
            p.arch.replace(['\t', '\r', '\n'], " "),
            p.size_bytes.to_string(),
            p.install_date.replace(['\t', '\r', '\n'], " "),
            p.install_location.replace(['\t', '\r', '\n'], " "),
            p.kind.replace(['\t', '\r', '\n'], " "),
        ]
        .join("\t");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn format_export_html(programs: &[InstalledProgram]) -> String {
    let mut out = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>SweeperWin Installed Programs</title>\n<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#111827}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #d1d5db;padding:6px 10px;text-align:left}th{background:#f3f4f6}</style>\n</head>\n<body>\n<h1>SweeperWin Installed Programs</h1>\n<table>\n<thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Arch</th><th>Size (Bytes)</th><th>Install Date</th><th>Install Location</th><th>Kind</th></tr></thead>\n<tbody>\n",
    );
    for p in programs {
        out.push_str("<tr><td>");
        out.push_str(&escape_html(&p.name));
        out.push_str("</td><td>");
        out.push_str(&escape_html(&p.version));
        out.push_str("</td><td>");
        out.push_str(&escape_html(&p.publisher));
        out.push_str("</td><td>");
        out.push_str(&escape_html(&p.arch));
        out.push_str("</td><td>");
        out.push_str(&p.size_bytes.to_string());
        out.push_str("</td><td>");
        out.push_str(&escape_html(&p.install_date));
        out.push_str("</td><td>");
        out.push_str(&escape_html(&p.install_location));
        out.push_str("</td><td>");
        out.push_str(&escape_html(&p.kind));
        out.push_str("</td></tr>\n");
    }
    out.push_str("</tbody>\n</table>\n</body>\n</html>\n");
    out
}

fn format_export_xls(programs: &[InstalledProgram]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?mso-application progid=\"Excel.Sheet\"?>\n<Workbook xmlns=\"urn:schemas-microsoft-com:office:spreadsheet\" xmlns:ss=\"urn:schemas-microsoft-com:office:spreadsheet\">\n<Worksheet ss:Name=\"InstalledPrograms\">\n<Table>\n<Row><Cell><Data ss:Type=\"String\">Name</Data></Cell><Cell><Data ss:Type=\"String\">Version</Data></Cell><Cell><Data ss:Type=\"String\">Publisher</Data></Cell><Cell><Data ss:Type=\"String\">Arch</Data></Cell><Cell><Data ss:Type=\"String\">SizeBytes</Data></Cell><Cell><Data ss:Type=\"String\">InstallDate</Data></Cell><Cell><Data ss:Type=\"String\">InstallLocation</Data></Cell><Cell><Data ss:Type=\"String\">Kind</Data></Cell></Row>\n",
    );
    for p in programs {
        let cells = [
            escape_html(&neutralize_spreadsheet_formula(&p.name)),
            escape_html(&neutralize_spreadsheet_formula(&p.version)),
            escape_html(&neutralize_spreadsheet_formula(&p.publisher)),
            escape_html(&neutralize_spreadsheet_formula(&p.arch)),
        ];
        out.push_str("<Row>");
        for c in &cells {
            out.push_str("<Cell><Data ss:Type=\"String\">");
            out.push_str(c);
            out.push_str("</Data></Cell>");
        }
        out.push_str("<Cell><Data ss:Type=\"Number\">");
        out.push_str(&p.size_bytes.to_string());
        out.push_str("</Data></Cell>");
        for raw in [&p.install_date, &p.install_location, &p.kind] {
            out.push_str("<Cell><Data ss:Type=\"String\">");
            out.push_str(&escape_html(&neutralize_spreadsheet_formula(raw)));
            out.push_str("</Data></Cell>");
        }
        out.push_str("</Row>\n");
    }
    out.push_str("</Table>\n</Worksheet>\n</Workbook>\n");
    out
}

async fn write_export_safely(raw_path: &str, content: &[u8]) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Export file path is empty or contains null bytes.".into());
    }
    let target = normalize_lexical(Path::new(trimmed));
    if has_reparse_ancestor_or_file(&target) {
        return Err(format!(
            "Refusing to write export file through symlink or reparse point: {}",
            target.display()
        ));
    }
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            if parent.exists() && has_reparse_ancestor_or_file(parent) {
                return Err(format!(
                    "Refusing to create file under symlink or reparse directory: {}",
                    parent.display()
                ));
            }
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("Failed to create export directory: {e}"))?;
            if has_reparse_ancestor_or_file(parent) {
                return Err(format!(
                    "Refusing to write export file under reparse directory: {}",
                    parent.display()
                ));
            }
        }
    }

    let target_clone = target.clone();
    let (tmp_path, mut std_file) =
        tokio::task::spawn_blocking(move || create_exclusive_temp_file(&target_clone, "tmp"))
            .await
            .map_err(|e| format!("Export worker error: {e}"))?
            .map_err(|e| format!("Failed to create temporary export file: {e}"))?;

    if let Err(err) = std_file
        .write_all(content)
        .and_then(|()| std_file.sync_all())
    {
        drop(std_file);
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed to write export contents: {err}"));
    }
    drop(std_file);

    if let Err(err) = rename_atomic_windows_safe(&tmp_path, &target).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed to finalize export file: {err}"));
    }

    Ok(target)
}

#[cfg(windows)]
fn enumerate_hunter_targets_native() -> Vec<HunterWindowEntry> {
    use std::ffi::c_void;

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn IsWindowVisible(h_wnd: *mut c_void) -> i32;
        fn GetWindowTextW(h_wnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(h_wnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROTECTED_PROCS: &[&str] = &[
        "csrss.exe",
        "lsass.exe",
        "wininit.exe",
        "smss.exe",
        "services.exe",
        "winlogon.exe",
        "dwm.exe",
        "explorer.exe",
        "svchost.exe",
        "fontdrvhost.exe",
    ];

    struct Collector {
        self_pid: u32,
        rows: Vec<(u32, String)>,
    }

    unsafe extern "system" fn enum_cb(hwnd: *mut c_void, l_param: isize) -> i32 {
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut title_buf = [0u16; 256];
        let len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        if len <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&title_buf[..len as usize])
            .trim()
            .to_string();
        if title.is_empty() {
            return 1;
        }
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        let collector = &mut *(l_param as *mut Collector);
        if pid == 0 || pid == collector.self_pid {
            return 1;
        }
        collector.rows.push((pid, title));
        1
    }

    let mut collector = Collector {
        self_pid: std::process::id(),
        rows: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(enum_cb, (&mut collector as *mut Collector) as isize);
    }

    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let mut entries = Vec::new();
    for (pid, title) in collector.rows {
        if !seen.insert((pid, title.to_ascii_lowercase())) {
            continue;
        }
        let mut exe_path = String::new();
        let h_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !h_proc.is_null() {
            let mut path_buf = vec![0u16; 1024];
            let mut size = path_buf.len() as u32;
            let ok =
                unsafe { QueryFullProcessImageNameW(h_proc, 0, path_buf.as_mut_ptr(), &mut size) };
            if ok != 0 && size > 0 {
                exe_path = String::from_utf16_lossy(&path_buf[..size as usize]);
            }
            unsafe {
                let _ = CloseHandle(h_proc);
            }
        }
        let process_name = Path::new(&exe_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pid:{pid}"));
        let lower_name = process_name.to_ascii_lowercase();
        let protected = pid <= 4
            || PROTECTED_PROCS.contains(&lower_name.as_str())
            || exe_path
                .to_ascii_lowercase()
                .contains(r"\windows\system32\");
        entries.push(HunterWindowEntry {
            pid,
            title,
            process_name,
            exe_path,
            protected,
        });
    }
    entries.sort_by(|a, b| {
        a.process_name
            .to_ascii_lowercase()
            .cmp(&b.process_name.to_ascii_lowercase())
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.title.cmp(&b.title))
    });
    entries
}

#[cfg(not(windows))]
fn enumerate_hunter_targets_native() -> Vec<HunterWindowEntry> {
    Vec::new()
}

async fn execute_xcmd_list(
    match_pattern: String,
    show_install_path: bool,
    show_uninstall_command: bool,
    page_pause: bool,
    opts: GlobalOptions,
) -> ExitCode {
    let regex = match wildcard_to_regex(&match_pattern) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Invalid wildcard pattern \"{match_pattern}\": {err}");
            return ExitCode::from(2);
        }
    };

    let programs: Vec<InstalledProgram> = list_desktop_programs()
        .await
        .into_iter()
        .filter(|p| regex.is_match(&p.name))
        .collect();

    if programs.is_empty() {
        println!("No installed programs matched \"{match_pattern}\".");
        return ExitCode::SUCCESS;
    }

    let mut header = format!(
        "{}  {}  {}  {}",
        pad_right("Name", 36),
        pad_right("Version", 14),
        pad_right("Publisher", 22),
        pad_right("Arch", 7)
    );
    if show_install_path {
        header.push_str("  ");
        header.push_str(&pad_right("Install Path", 40));
    }
    if show_uninstall_command {
        header.push_str("  ");
        header.push_str("Uninstall Command");
    }
    println!("{header}");
    println!("{}", "-".repeat(header.chars().count().min(160)));

    let interactive_pause = page_pause
        && !opts.dry_run
        && std::io::stdout().is_terminal()
        && std::io::stdin().is_terminal();

    for (idx, prog) in programs.iter().enumerate() {
        let mut row = format!(
            "{}  {}  {}  {}",
            pad_right(&prog.name, 36),
            pad_right(&prog.version, 14),
            pad_right(&prog.publisher, 22),
            pad_right(&prog.arch, 7)
        );
        if show_install_path {
            row.push_str("  ");
            row.push_str(&pad_right(&prog.install_location, 40));
        }
        if show_uninstall_command {
            let cmd = if !prog.uninstall_string.trim().is_empty() {
                prog.uninstall_string.as_str()
            } else {
                prog.quiet_uninstall_string.as_str()
            };
            row.push_str("  ");
            row.push_str(&truncate_chars(cmd, 80));
        }
        println!("{row}");

        if interactive_pause && (idx + 1) % 25 == 0 && (idx + 1) < programs.len() {
            print!("-- Press Enter for next page (q to stop) -- ");
            let _ = std::io::stdout().flush();
            let mut input = String::new();
            if std::io::stdin().read_line(&mut input).is_err()
                || input.trim().eq_ignore_ascii_case("q")
            {
                break;
            }
        }
    }

    println!("\nTotal: {} program(s)", programs.len());
    ExitCode::SUCCESS
}

fn find_matching_program<'a>(
    programs: &'a [InstalledProgram],
    program_name: &str,
    install_path: Option<&str>,
    architecture: Option<&'static str>,
) -> Option<&'a InstalledProgram> {
    let arch_filter = architecture.map(|a| match a {
        "x86" => "32-bit",
        "x64" => "64-bit",
        other => other,
    });
    let candidates: Vec<&InstalledProgram> = programs
        .iter()
        .filter(|p| {
            let name_match = p.name.eq_ignore_ascii_case(program_name)
                || p.id.eq_ignore_ascii_case(program_name);
            let arch_match = arch_filter
                .map(|af| p.arch.eq_ignore_ascii_case(af))
                .unwrap_or(true);
            name_match && arch_match
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }
    if let Some(req_path) = install_path {
        let req_norm = req_path.trim().trim_end_matches(['\\', '/']);
        if let Some(exact) = candidates.iter().find(|p| {
            p.install_location
                .trim()
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(req_norm)
        }) {
            return Some(exact);
        }
    }
    candidates.into_iter().next()
}

#[derive(Debug)]
struct CliLeftoverSelection {
    applicable_items: Vec<LeftoverItem>,
    skipped_unsupported_files: usize,
    scan_complete: bool,
    all_items_covered: bool,
}

#[derive(Debug)]
struct CliCleanupOutcome {
    cleanup_ok: bool,
    should_remove_pending: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    skipped_unsupported_files: usize,
}

fn is_cli_scan_coverage_complete(report: &LeftoverScanReport) -> bool {
    report.issues.is_empty()
        && report
            .coverage
            .iter()
            .all(|c| matches!(c.coverage, Coverage::Complete))
        && report.registry_coverage.iter().all(|c| {
            matches!(
                c.state,
                RegistryCoverageState::Complete | RegistryCoverageState::Excluded
            )
        })
}

fn select_cli_leftovers(
    report: LeftoverScanReport,
    delete_mode: LeftoverDeleteMode,
) -> CliLeftoverSelection {
    let scan_complete = is_cli_scan_coverage_complete(&report);
    let total_items = report.items.len();
    let file_mode_supported = is_file_delete_mode_supported(delete_mode);
    let mut applicable_items = Vec::new();
    let mut skipped_unsupported_files = 0usize;

    for item in report.items {
        if !(item.decision.selectable && item.selected_by_default) {
            continue;
        }
        if is_file_leftover_category(item.category) && !file_mode_supported {
            skipped_unsupported_files = skipped_unsupported_files.saturating_add(1);
            continue;
        }
        applicable_items.push(item);
    }

    let all_items_covered = skipped_unsupported_files == 0 && applicable_items.len() == total_items;

    CliLeftoverSelection {
        applicable_items,
        skipped_unsupported_files,
        scan_complete,
        all_items_covered,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_cli_leftover_cleanup_with<F, Fut>(
    program_name: &str,
    program_id: &str,
    kind: &str,
    browser: &str,
    scan_report: LeftoverScanReport,
    delete_mode: LeftoverDeleteMode,
    schedule_locked_on_reboot: bool,
    label: &str,
    cleaner: F,
) -> CliCleanupOutcome
where
    F: FnOnce(LeftoverCleanRequest) -> Fut,
    Fut: std::future::Future<Output = sweeper_core::leftovers::LeftoverCleanReport>,
{
    for issue in &scan_report.issues {
        eprintln!("Incomplete scan: {issue}");
    }
    for cov in &scan_report.coverage {
        if !matches!(cov.coverage, Coverage::Complete) {
            eprintln!(
                "Provider {:?} coverage={:?} visited={} issues={:?}",
                cov.provider, cov.coverage, cov.visited, cov.issues
            );
        }
    }

    let sel = select_cli_leftovers(scan_report, delete_mode);
    if sel.skipped_unsupported_files > 0 {
        eprintln!(
            "Skipped {} leftover file(s): Recycle Bin mode is unsupported.",
            sel.skipped_unsupported_files
        );
    }

    let verified_ok = if sel.applicable_items.is_empty() {
        println!("{label} [{program_name}]: no applicable leftovers selected for cleanup.");
        true
    } else {
        let expected_ids: Vec<String> = sel.applicable_items.iter().map(|i| i.id.clone()).collect();
        let report = cleaner(LeftoverCleanRequest {
            program_name: program_name.to_string(),
            program_id: program_id.to_string(),
            kind: kind.to_string(),
            browser: browser.to_string(),
            items: sel.applicable_items,
            delete_mode,
            schedule_locked_on_reboot,
            registry_plan: None,
        })
        .await;
        println!(
            "{label} [{program_name}]: {} removed ({} bytes freed), {} reboot-scheduled, {} failed.",
            report.deleted_count,
            report.bytes_freed,
            report.scheduled_for_reboot.len(),
            report.failed_items.len()
        );
        report.is_completely_verified(&expected_ids)
    };

    let cleanup_ok = sel.skipped_unsupported_files == 0 && verified_ok;
    let should_remove_pending = cleanup_ok && sel.scan_complete && sel.all_items_covered;
    CliCleanupOutcome {
        cleanup_ok,
        should_remove_pending,
        skipped_unsupported_files: sel.skipped_unsupported_files,
    }
}

async fn execute_standard_uninstall(
    program_name: String,
    install_path: Option<String>,
    mode: ScanLevel,
    architecture: Option<&'static str>,
    opts: GlobalOptions,
) -> ExitCode {
    let programs = list_desktop_programs().await;
    let matched = find_matching_program(
        &programs,
        &program_name,
        install_path.as_deref(),
        architecture,
    )
    .cloned();

    if opts.dry_run {
        match matched {
            Some(prog) => {
                println!(
                    "[DRY-RUN] Would uninstall '{}' (version: {}, arch: {}) and run {:?} leftover scan/cleanup.",
                    prog.name, prog.version, prog.arch, mode
                );
            }
            None => {
                println!(
                    "[DRY-RUN] Target '{}' not matched on this system (arch={:?}, mode={:?}); no changes would be made.",
                    program_name, architecture, mode
                );
            }
        }
        return ExitCode::SUCCESS;
    }

    let Some(mut target) = matched else {
        eprintln!("Error: Installed program \"{program_name}\" was not found.");
        return ExitCode::from(1);
    };

    if target.install_location.trim().is_empty() {
        if let Some(ref p) = install_path {
            target.install_location = p.clone();
        }
    }

    if !confirm_action(
        &format!(
            "Uninstall \"{}\" ({}, {}) and clean {:?} leftovers?",
            target.name, target.version, target.arch, mode
        ),
        opts.yes,
    ) {
        eprintln!("Aborted.");
        return ExitCode::from(1);
    }

    let outcome = uninstall_program_cancellable_opts(&target, "standard", false, true, None).await;
    println!("Uninstall [{}]: {}", target.name, outcome.message);
    if !outcome.success {
        return ExitCode::from(1);
    }

    let other_programs: Vec<InstalledProgram> = programs
        .into_iter()
        .filter(|p| {
            !(p.id.eq_ignore_ascii_case(&target.id) && p.name.eq_ignore_ascii_case(&target.name))
        })
        .collect();

    let scan_report = scan_leftovers(
        LeftoverScanRequest {
            program_name: target.name.clone(),
            publisher: target.publisher.clone(),
            install_location: target.install_location.clone(),
            uninstall_string: target.uninstall_string.clone(),
            program_id: target.id.clone(),
            kind: target.kind.clone(),
            level: map_scan_level(mode),
            ..Default::default()
        },
        &other_programs,
    )
    .await;

    let cleanup = execute_cli_leftover_cleanup_with(
        &target.name,
        &target.id,
        &target.kind,
        "",
        scan_report,
        LeftoverDeleteMode::RecycleBin,
        true,
        "Leftovers cleaned",
        clean_leftovers,
    )
    .await;

    if !cleanup.cleanup_ok {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn execute_traced_uninstall(log_name: String, opts: GlobalOptions) -> ExitCode {
    let pending_list = list_pending_scans().await;
    let traced_list = list_traced_programs().await;
    let desktop_list = list_desktop_programs().await;

    let pending_match = pending_list.into_iter().find(|p| {
        p.program_name.eq_ignore_ascii_case(&log_name) || p.id.eq_ignore_ascii_case(&log_name)
    });
    let traced_match = traced_list
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case(&log_name) || p.id.eq_ignore_ascii_case(&log_name));
    let desktop_match = desktop_list
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&log_name) || p.id.eq_ignore_ascii_case(&log_name));

    if opts.dry_run {
        if let Some(ref pending) = pending_match {
            println!(
                "[DRY-RUN] Would run traced leftover scan & cleanup for pending target '{}' (id: {}).",
                pending.program_name, pending.id
            );
        } else if let Some(ref traced) = traced_match {
            println!(
                "[DRY-RUN] Would clean traced program '{}' (id: {}).",
                traced.name, traced.id
            );
        } else if let Some(desk) = desktop_match {
            println!(
                "[DRY-RUN] Would run traced uninstall & leftover cleanup for '{}'.",
                desk.name
            );
        } else {
            println!(
                "[DRY-RUN] Traced target '{}' not found on this system; no changes would be made.",
                log_name
            );
        }
        return ExitCode::SUCCESS;
    }

    if pending_match.is_none() && traced_match.is_none() && desktop_match.is_none() {
        eprintln!("Error: Traced program or pending scan \"{log_name}\" was not found.");
        return ExitCode::from(1);
    }

    if !confirm_action(
        &format!("Run traced uninstall / leftover cleanup for \"{log_name}\"?"),
        opts.yes,
    ) {
        eprintln!("Aborted.");
        return ExitCode::from(1);
    }

    let (scan_req, pending_id_to_remove) = if let Some(pending) = pending_match {
        let req = LeftoverScanRequest {
            program_name: pending.program_name.clone(),
            publisher: pending.publisher.clone(),
            install_location: pending.install_location.clone(),
            uninstall_string: pending.uninstall_string.clone(),
            program_id: pending.program_id.clone(),
            kind: pending.kind.clone(),
            browser: pending.browser.clone(),
            profile: pending.profile.clone(),
            level: LeftoverScanLevel::Moderate,
            ..Default::default()
        };
        (req, Some(pending.id))
    } else if let Some(traced) = traced_match {
        if !traced.uninstall_string.trim().is_empty() {
            let outcome =
                uninstall_program_cancellable_opts(&traced, "traced", false, true, None).await;
            println!("Traced uninstall [{}]: {}", traced.name, outcome.message);
            if !outcome.success {
                return ExitCode::from(1);
            }
        }
        let req = LeftoverScanRequest {
            program_name: traced.name,
            publisher: traced.publisher,
            install_location: traced.install_location,
            uninstall_string: traced.uninstall_string,
            program_id: traced.id,
            kind: traced.kind,
            level: LeftoverScanLevel::Moderate,
            ..Default::default()
        };
        (req, None)
    } else if let Some(desk) = desktop_match {
        let outcome = uninstall_program_cancellable_opts(desk, "traced", false, true, None).await;
        println!("Traced uninstall [{}]: {}", desk.name, outcome.message);
        if !outcome.success {
            return ExitCode::from(1);
        }
        let req = LeftoverScanRequest {
            program_name: desk.name.clone(),
            publisher: desk.publisher.clone(),
            install_location: desk.install_location.clone(),
            uninstall_string: desk.uninstall_string.clone(),
            program_id: desk.id.clone(),
            kind: desk.kind.clone(),
            level: LeftoverScanLevel::Moderate,
            ..Default::default()
        };
        (req, None)
    } else {
        return ExitCode::from(1);
    };

    let target_name = scan_req.program_name.clone();
    let target_id = scan_req.program_id.clone();
    let target_kind = scan_req.kind.clone();
    let target_browser = scan_req.browser.clone();
    let other_programs: Vec<InstalledProgram> = desktop_list
        .into_iter()
        .filter(|p| {
            !(p.id.eq_ignore_ascii_case(&target_id) && p.name.eq_ignore_ascii_case(&target_name))
        })
        .collect();

    let scan_report = scan_leftovers(scan_req, &other_programs).await;
    let cleanup = execute_cli_leftover_cleanup_with(
        &target_name,
        &target_id,
        &target_kind,
        &target_browser,
        scan_report,
        LeftoverDeleteMode::RecycleBin,
        true,
        "Traced leftovers cleaned",
        clean_leftovers,
    )
    .await;

    if let Some(pid) = pending_id_to_remove {
        if cleanup.should_remove_pending {
            let _ = remove_pending_scan(&pid).await;
        }
    }

    if !cleanup.cleanup_ok {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn execute_export_list(
    file_path: String,
    include_all: bool,
    include_traced: bool,
    format: ExportFormat,
    opts: GlobalOptions,
) -> ExitCode {
    let mut combined = Vec::new();
    if include_all {
        combined.extend(list_desktop_programs().await);
        combined.extend(list_uwp_apps().await);
    }
    if include_traced {
        combined.extend(list_traced_programs().await);
    }

    let mut seen: HashSet<(String, String, String, String)> = HashSet::new();
    let mut programs = Vec::with_capacity(combined.len());
    for prog in combined {
        let key = (
            prog.name.to_ascii_lowercase(),
            prog.version.to_ascii_lowercase(),
            prog.arch.to_ascii_lowercase(),
            prog.kind.to_ascii_lowercase(),
        );
        if seen.insert(key) {
            programs.push(prog);
        }
    }
    programs.sort_by_key(|p| p.name.to_ascii_lowercase());

    if opts.dry_run {
        println!(
            "[DRY-RUN] Would export {} program(s) as {:?} to \"{}\".",
            programs.len(),
            format,
            file_path
        );
        return ExitCode::SUCCESS;
    }

    let rendered = match format {
        ExportFormat::Txt => format_export_txt(&programs),
        ExportFormat::Html => format_export_html(&programs),
        ExportFormat::Xls => format_export_xls(&programs),
    };

    match write_export_safely(&file_path, rendered.as_bytes()).await {
        Ok(dest) => {
            println!(
                "Exported {} program(s) to {}",
                programs.len(),
                dest.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Export failed: {err}");
            ExitCode::from(1)
        }
    }
}

async fn execute_windows_apps(app_names: Vec<String>, opts: GlobalOptions) -> ExitCode {
    let mut candidates = list_uwp_apps().await;
    candidates.extend(list_traced_programs().await);

    let mut matched: Vec<InstalledProgram> = Vec::new();
    let mut seen_ids = HashSet::new();
    for requested in &app_names {
        let req_low = requested.trim().to_ascii_lowercase();
        let req_prefix = format!("{req_low}_");
        for app in &candidates {
            let id_low = app.id.to_ascii_lowercase();
            let name_low = app.name.to_ascii_lowercase();
            let is_match =
                name_low == req_low || id_low == req_low || id_low.starts_with(&req_prefix);
            if is_match && seen_ids.insert(app.id.clone()) {
                matched.push(app.clone());
            }
        }
    }

    if opts.dry_run {
        if matched.is_empty() {
            println!(
                "[DRY-RUN] No matching Windows/watched apps found for {:?}; no changes would be made.",
                app_names
            );
        } else {
            let names: Vec<&str> = matched.iter().map(|a| a.name.as_str()).collect();
            println!(
                "[DRY-RUN] Would uninstall {} Windows/watched app(s): {}",
                matched.len(),
                names.join(", ")
            );
        }
        return ExitCode::SUCCESS;
    }

    if matched.is_empty() {
        eprintln!(
            "Error: No matching Windows/watched apps found for: {}",
            app_names.join(", ")
        );
        return ExitCode::from(1);
    }

    let names_summary: Vec<&str> = matched.iter().map(|a| a.name.as_str()).collect();
    if !confirm_action(
        &format!(
            "Uninstall Windows/watched app(s): {}?",
            names_summary.join(", ")
        ),
        opts.yes,
    ) {
        eprintln!("Aborted.");
        return ExitCode::from(1);
    }

    let desktop_programs = list_desktop_programs().await;
    let mut any_failed = false;
    for app in matched {
        let outcome = uninstall_program_cancellable_opts(&app, "standard", false, true, None).await;
        println!("Uninstall [{}]: {}", app.name, outcome.message);
        if !outcome.success {
            any_failed = true;
            continue;
        }
        let scan_report = scan_leftovers(
            LeftoverScanRequest {
                program_name: app.name.clone(),
                publisher: app.publisher.clone(),
                install_location: app.install_location.clone(),
                uninstall_string: app.uninstall_string.clone(),
                program_id: app.id.clone(),
                kind: app.kind.clone(),
                level: LeftoverScanLevel::Safe,
                ..Default::default()
            },
            &desktop_programs,
        )
        .await;
        let cleanup = execute_cli_leftover_cleanup_with(
            &app.name,
            &app.id,
            &app.kind,
            "",
            scan_report,
            LeftoverDeleteMode::RecycleBin,
            true,
            "Leftovers",
            clean_leftovers,
        )
        .await;
        if !cleanup.cleanup_ok {
            any_failed = true;
        }
    }

    if any_failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

async fn execute_browser_extensions(
    extension_names: Vec<String>,
    browsers: Vec<BrowserId>,
    profile_name: Option<String>,
    opts: GlobalOptions,
) -> ExitCode {
    let all_exts = list_browser_extensions().await;
    let matched: Vec<BrowserExtensionItem> = all_exts
        .into_iter()
        .filter(|ext| {
            let name_ok = extension_names.iter().any(|target| {
                ext.name.eq_ignore_ascii_case(target) || ext.id.eq_ignore_ascii_case(target)
            });
            let browser_ok =
                browsers.is_empty() || browsers.iter().any(|&b| browser_matches(b, &ext.browser));
            let profile_ok = profile_name
                .as_deref()
                .map(|prof| ext.profile.eq_ignore_ascii_case(prof))
                .unwrap_or(true);
            name_ok && browser_ok && profile_ok
        })
        .collect();

    if opts.dry_run {
        if matched.is_empty() {
            println!(
                "[DRY-RUN] No matching browser extensions found for {:?}; no changes would be made.",
                extension_names
            );
        } else {
            let desc: Vec<String> = matched
                .iter()
                .map(|e| format!("{} ({} / {})", e.name, e.browser, e.profile))
                .collect();
            println!(
                "[DRY-RUN] Would remove {} browser extension(s): {}",
                matched.len(),
                desc.join(", ")
            );
        }
        return ExitCode::SUCCESS;
    }

    if matched.is_empty() {
        eprintln!(
            "Error: No matching browser extensions found for: {}",
            extension_names.join(", ")
        );
        return ExitCode::from(1);
    }

    let summary: Vec<String> = matched
        .iter()
        .map(|e| format!("{} ({}/{})", e.name, e.browser, e.profile))
        .collect();
    if !confirm_action(
        &format!("Remove browser extension(s): {}?", summary.join(", ")),
        opts.yes,
    ) {
        eprintln!("Aborted.");
        return ExitCode::from(1);
    }

    let mut any_failed = false;
    for ext in matched {
        match remove_browser_extension(
            &ext.path,
            &ext.name,
            &ext.browser,
            false,
            ext.managed_by_policy,
        )
        .await
        {
            Ok(outcome) => {
                println!(
                    "Extension [{} / {}]: {}",
                    ext.name, ext.browser, outcome.message
                );
                if !outcome.success {
                    any_failed = true;
                }
            }
            Err(err) => {
                eprintln!("Extension [{} / {}] error: {err}", ext.name, ext.browser);
                any_failed = true;
            }
        }
    }

    if any_failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

async fn execute_update(silent: bool, opts: GlobalOptions) -> ExitCode {
    if opts.dry_run {
        println!(
            "[DRY-RUN] Would check GitHub Releases (rradaa/SweeperWin) for updates{}.",
            if silent && opts.yes {
                " and download/install silently if newer version is available"
            } else {
                ""
            }
        );
        return ExitCode::SUCCESS;
    }

    let store = Arc::new(AppStore::open_default());
    let include_prereleases = store
        .shared_state()
        .await
        .map(|s| s.updater.include_prereleases)
        .unwrap_or(false);
    let updater = UpdaterService::new(store);
    let check = updater
        .check_github_updates(None, None, include_prereleases, None)
        .await;

    match check.status {
        UpdateCheckStatus::UpToDate => {
            println!("SweeperWin is up to date (v{}).", check.current_version);
            ExitCode::SUCCESS
        }
        UpdateCheckStatus::UpdateAvailable => {
            let latest = check.latest_version.as_deref().unwrap_or("unknown");
            println!(
                "Update available: v{} -> v{} ({})",
                check.current_version,
                latest,
                check.download_url.as_deref().unwrap_or("")
            );
            if silent && opts.yes {
                let status = updater
                    .download_and_install_update(None, None, include_prereleases)
                    .await;
                if status.phase == UpdateInstallPhase::Error {
                    eprintln!(
                        "Update install failed: {}",
                        status.error.as_deref().unwrap_or("Unknown error")
                    );
                    return ExitCode::from(1);
                }
                println!(
                    "Update status ({:?}): {}",
                    status.phase,
                    status.message.as_deref().unwrap_or("Completed")
                );
                ExitCode::SUCCESS
            } else if silent {
                if !confirm_action(
                    &format!("Download and install SweeperWin v{latest}?"),
                    opts.yes,
                ) {
                    eprintln!("Update installation aborted.");
                    return ExitCode::from(1);
                }
                let status = updater
                    .download_and_install_update(None, None, include_prereleases)
                    .await;
                if status.phase == UpdateInstallPhase::Error {
                    eprintln!(
                        "Update install failed: {}",
                        status.error.as_deref().unwrap_or("Unknown error")
                    );
                    return ExitCode::from(1);
                }
                println!(
                    "Update status ({:?}): {}",
                    status.phase,
                    status.message.as_deref().unwrap_or("Completed")
                );
                ExitCode::SUCCESS
            } else {
                println!("Run with `/update /silent --yes` to download and install.");
                ExitCode::SUCCESS
            }
        }
        UpdateCheckStatus::Offline | UpdateCheckStatus::Error => {
            eprintln!(
                "Update check failed ({:?}): {}",
                check.status,
                check.error_message.as_deref().unwrap_or("Unknown error")
            );
            ExitCode::from(1)
        }
    }
}

async fn execute_hunter() -> ExitCode {
    let entries = tokio::task::spawn_blocking(enumerate_hunter_targets_native)
        .await
        .unwrap_or_default();

    if entries.is_empty() {
        println!("No visible target windows found.");
        return ExitCode::SUCCESS;
    }

    let header = format!(
        "{}  {}  {}  {}  {}",
        pad_right("PID", 7),
        pad_right("Process", 24),
        pad_right("Window Title", 38),
        pad_right("Risk", 9),
        "Executable Path"
    );
    println!("{header}");
    println!("{}", "-".repeat(header.chars().count().min(140)));

    for entry in &entries {
        let risk = if entry.protected { "locked" } else { "safe" };
        println!(
            "{}  {}  {}  {}  {}",
            pad_right(&entry.pid.to_string(), 7),
            pad_right(&entry.process_name, 24),
            pad_right(&entry.title, 38),
            pad_right(risk, 9),
            truncate_chars(&entry.exe_path, 70)
        );
    }

    let safe_count = entries.iter().filter(|e| !e.protected).count();
    let locked_count = entries.len().saturating_sub(safe_count);
    println!(
        "\nTotal: {} visible target(s) ({} safe, {} protected/locked)",
        entries.len(),
        safe_count,
        locked_count
    );
    ExitCode::SUCCESS
}

async fn run_scan_json() -> ExitCode {
    let result = run_deep_scan(DeepScanParams {
        mode: ScanMode::Manual,
        category_ids: None,
        min_file_age_days: 0,
        concurrency_limit: 4,
        low_priority_yield: false,
        unbounded_collection: false,
    })
    .await;
    match serde_json::to_string_pretty(&result) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Serialization error: {err}");
            ExitCode::from(1)
        }
    }
}

async fn async_main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (opts, filtered_args) = strip_global_flags(raw_args);

    if opts.scan_json {
        if !filtered_args.is_empty() {
            eprintln!(
                "Usage error (2): --scan-json cannot be combined with positional arguments: {}",
                filtered_args.join(" ")
            );
            return ExitCode::from(2);
        }
        return run_scan_json().await;
    }

    let exe_legacy = current_exe_legacy_stem();
    if exe_legacy.is_none() {
        if filtered_args.is_empty() {
            print!("{SWEEPER_CLI_HELP}");
            return ExitCode::SUCCESS;
        }
        if filtered_args
            .first()
            .is_some_and(|first| !is_legacy_binary_token(first) && is_help_flag(first))
        {
            if filtered_args.len() == 1 {
                print!("{SWEEPER_CLI_HELP}");
                return ExitCode::SUCCESS;
            }
            eprintln!(
                "Usage error (2): Unexpected arguments after help flag: {}",
                filtered_args[1..].join(" ")
            );
            return ExitCode::from(2);
        }
    }

    let tokens = normalize_first_arg(filtered_args);
    match parse_cli_tokens(&tokens) {
        Ok(cmd) => match cmd {
            ParsedCliCommand::XCmdHelp => {
                print!("{XCMD_HELP}");
                ExitCode::SUCCESS
            }
            ParsedCliCommand::XCmdList {
                match_pattern,
                show_install_path,
                show_uninstall_command,
                page_pause,
            } => {
                execute_xcmd_list(
                    match_pattern,
                    show_install_path,
                    show_uninstall_command,
                    page_pause,
                    opts,
                )
                .await
            }
            ParsedCliCommand::XUninProHelp { binary } => {
                let name = match binary {
                    CliBinaryName::XCmd => "XCmd",
                    CliBinaryName::XUninPro => "XUninPro",
                    CliBinaryName::XUnPro => "XUnPro",
                };
                print!("{}", XUNINPRO_HELP.replace("XUninPro", name));
                ExitCode::SUCCESS
            }
            ParsedCliCommand::StandardUninstall {
                binary: _,
                program_name,
                install_path,
                mode,
                architecture,
            } => {
                execute_standard_uninstall(program_name, install_path, mode, architecture, opts)
                    .await
            }
            ParsedCliCommand::TracedUninstall {
                binary: _,
                log_name,
            } => execute_traced_uninstall(log_name, opts).await,
            ParsedCliCommand::ExportList {
                binary: _,
                file_path,
                include_all,
                include_traced,
                format,
            } => execute_export_list(file_path, include_all, include_traced, format, opts).await,
            ParsedCliCommand::WindowsApps {
                binary: _,
                app_names,
            } => execute_windows_apps(app_names, opts).await,
            ParsedCliCommand::BrowserExtensions {
                binary: _,
                extension_names,
                browsers,
                profile_name,
            } => execute_browser_extensions(extension_names, browsers, profile_name, opts).await,
            ParsedCliCommand::SilentUpdate { binary: _, silent } => {
                execute_update(silent, opts).await
            }
            ParsedCliCommand::HunterMode { binary: _ } => execute_hunter().await,
        },
        Err(err) => {
            eprintln!("Error ({}): {}", err.error_code, err.message);
            if let Some(hint) = err.warning_hint {
                eprintln!("Hint: {hint}");
            }
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    harden_process_dll_search_order();
    set_console_utf8();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize async runtime: {err}");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(async_main())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn normalize_first_arg_preserves_explicit_legacy_command() {
        let args = vec!["XCmd".to_string(), "/m".to_string(), "*Zip*".to_string()];
        assert_eq!(
            normalize_first_arg_with_stem(args.clone(), Some("sweeper-cli")),
            args
        );
    }

    #[test]
    fn normalize_first_arg_prepends_legacy_exe_stem() {
        let args = vec!["/m".to_string(), "*Adobe*".to_string()];
        assert_eq!(
            normalize_first_arg_with_stem(args, Some("XCmd")),
            vec!["XCmd", "/m", "*Adobe*"]
        );
        assert_eq!(
            normalize_first_arg_with_stem(vec!["/hunter".to_string()], Some("XUnPro")),
            vec!["XUnPro", "/hunter"]
        );
    }

    #[test]
    fn strip_global_flags_extracts_before_and_after() {
        let (opts, rest) = strip_global_flags(vec![
            "--dry-run".into(),
            "XUninPro".into(),
            "/mu".into(),
            "7-Zip".into(),
            "--yes".into(),
        ]);
        assert!(opts.dry_run);
        assert!(opts.yes);
        assert!(!opts.scan_json);
        assert_eq!(rest, vec!["XUninPro", "/mu", "7-Zip"]);
    }

    #[test]
    fn export_html_and_xls_escape_and_neutralize_formulas() {
        let sample = vec![InstalledProgram {
            name: "=HYPERLINK(\"http://evil\") & <script>".into(),
            version: "1.0".into(),
            publisher: "Acme \"Corp\"".into(),
            arch: "64-bit".into(),
            size_bytes: 4096,
            install_date: "2026-01-01".into(),
            install_location: r"C:\Apps\Demo".into(),
            kind: "desktop".into(),
            ..Default::default()
        }];
        let html = format_export_html(&sample);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));

        let xls = format_export_xls(&sample);
        assert!(xls.contains("&#39;=HYPERLINK"));
        assert!(xls.contains("&lt;script&gt;"));
    }

    fn fake_item(
        id: &str,
        category: sweeper_core::leftovers::LeftoverCategory,
        selected: bool,
    ) -> LeftoverItem {
        let mut decision = sweeper_core::leftovers::Decision::default();
        decision.selectable = true;
        LeftoverItem {
            decision,
            id: id.into(),
            category,
            kind: "test".into(),
            path: format!("path/{id}"),
            size_bytes: 10,
            confidence: sweeper_core::leftovers::LeftoverConfidence::Certain,
            score: 95,
            selected_by_default: selected,
            reason: "test".into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
            registry: None,
        }
    }

    fn fake_scan_report(items: Vec<LeftoverItem>, issues: Vec<String>) -> LeftoverScanReport {
        LeftoverScanReport {
            issues,
            coverage: Vec::new(),
            registry_coverage: Vec::new(),
            registry_total: 0,
            registry_next_cursor: None,
            program_name: "Demo".into(),
            level: LeftoverScanLevel::Safe,
            items,
            total_bytes: 0,
            duration_ms: 1,
            protected_publishers: Vec::new(),
            registry_plan: None,
        }
    }

    #[tokio::test]
    async fn cli_leftover_cleanup_skips_unsupported_files_without_empty_call() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use sweeper_core::leftovers::{
            LeftoverCategory, LeftoverCleanReport, LeftoverVerificationItem,
            LeftoverVerificationStatus,
        };

        // Only unsupported files -> 0 cleaner calls, cleanup_ok = false, keep pending.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let outcome = execute_cli_leftover_cleanup_with(
            "Demo",
            "demo",
            "desktop",
            "",
            fake_scan_report(
                vec![fake_item("f-1", LeftoverCategory::FileSystem, true)],
                Vec::new(),
            ),
            LeftoverDeleteMode::RecycleBin,
            true,
            "Leftovers",
            move |_| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                async {
                    LeftoverCleanReport {
                        deleted_count: 0,
                        bytes_freed: 0,
                        scheduled_for_reboot: Vec::new(),
                        failed_items: Vec::new(),
                        registry_backup_file: None,
                        registry_backup_aborted: false,
                        registry_results: Vec::new(),
                        registry_backup_id: None,
                        cancelled: false,
                        verification: Vec::new(),
                    }
                }
            },
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(outcome.skipped_unsupported_files, 1);
        assert!(!outcome.cleanup_ok);
        assert!(!outcome.should_remove_pending);

        // Mixed: unsupported file + applicable system item -> cleaner gets ONLY system item.
        let mut captured_ids = Vec::new();
        let outcome = execute_cli_leftover_cleanup_with(
            "Demo",
            "demo",
            "desktop",
            "",
            fake_scan_report(
                vec![
                    fake_item("f-1", LeftoverCategory::Shortcut, true),
                    fake_item("t-1", LeftoverCategory::ScheduledTask, true),
                ],
                Vec::new(),
            ),
            LeftoverDeleteMode::RecycleBin,
            true,
            "Leftovers",
            |req| {
                captured_ids = req.items.iter().map(|i| i.id.clone()).collect();
                async {
                    LeftoverCleanReport {
                        deleted_count: 1,
                        bytes_freed: 0,
                        scheduled_for_reboot: Vec::new(),
                        failed_items: Vec::new(),
                        registry_backup_file: None,
                        registry_backup_aborted: false,
                        registry_results: Vec::new(),
                        registry_backup_id: None,
                        cancelled: false,
                        verification: vec![LeftoverVerificationItem {
                            item_id: "t-1".into(),
                            path: "path/t-1".into(),
                            status: LeftoverVerificationStatus::Removed,
                            detail: "ok".into(),
                        }],
                    }
                }
            },
        )
        .await;
        assert_eq!(captured_ids, vec!["t-1"]);
        assert_eq!(outcome.skipped_unsupported_files, 1);
        assert!(!outcome.cleanup_ok);
        assert!(!outcome.should_remove_pending);

        // Applicable system item fully verified & complete coverage -> ok and clear pending.
        let outcome = execute_cli_leftover_cleanup_with(
            "Demo",
            "demo",
            "desktop",
            "",
            fake_scan_report(
                vec![fake_item("t-1", LeftoverCategory::ScheduledTask, true)],
                Vec::new(),
            ),
            LeftoverDeleteMode::RecycleBin,
            true,
            "Leftovers",
            |_| async {
                LeftoverCleanReport {
                    deleted_count: 0,
                    bytes_freed: 0,
                    scheduled_for_reboot: Vec::new(),
                    failed_items: Vec::new(),
                    registry_backup_file: None,
                    registry_backup_aborted: false,
                    registry_results: Vec::new(),
                    registry_backup_id: None,
                    cancelled: false,
                    verification: vec![LeftoverVerificationItem {
                        item_id: "t-1".into(),
                        path: "path/t-1".into(),
                        status: LeftoverVerificationStatus::AlreadyMissing,
                        detail: "Zaten yok".into(),
                    }],
                }
            },
        )
        .await;
        assert!(outcome.cleanup_ok);
        assert!(outcome.should_remove_pending);

        // Empty complete scan -> 0 calls, cleanup_ok = true, should_remove_pending = true.
        let empty_calls = Arc::new(AtomicUsize::new(0));
        let empty_ref = Arc::clone(&empty_calls);
        let outcome = execute_cli_leftover_cleanup_with(
            "Demo",
            "demo",
            "desktop",
            "",
            fake_scan_report(Vec::new(), Vec::new()),
            LeftoverDeleteMode::RecycleBin,
            true,
            "Leftovers",
            move |_| {
                empty_ref.fetch_add(1, Ordering::SeqCst);
                async {
                    LeftoverCleanReport {
                        deleted_count: 0,
                        bytes_freed: 0,
                        scheduled_for_reboot: Vec::new(),
                        failed_items: Vec::new(),
                        registry_backup_file: None,
                        registry_backup_aborted: false,
                        registry_results: Vec::new(),
                        registry_backup_id: None,
                        cancelled: false,
                        verification: Vec::new(),
                    }
                }
            },
        )
        .await;
        assert_eq!(empty_calls.load(Ordering::SeqCst), 0);
        assert!(outcome.cleanup_ok);
        assert!(outcome.should_remove_pending);

        // Incomplete coverage keeps pending scan even when empty.
        let outcome = execute_cli_leftover_cleanup_with(
            "Demo",
            "demo",
            "desktop",
            "",
            fake_scan_report(Vec::new(), vec!["timeout".into()]),
            LeftoverDeleteMode::RecycleBin,
            true,
            "Leftovers",
            |_| async {
                LeftoverCleanReport {
                    deleted_count: 0,
                    bytes_freed: 0,
                    scheduled_for_reboot: Vec::new(),
                    failed_items: Vec::new(),
                    registry_backup_file: None,
                    registry_backup_aborted: false,
                    registry_results: Vec::new(),
                    registry_backup_id: None,
                    cancelled: false,
                    verification: Vec::new(),
                }
            },
        )
        .await;
        assert!(outcome.cleanup_ok);
        assert!(!outcome.should_remove_pending);
    }
}
