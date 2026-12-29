//! Program Manager, Windows Apps (UWP), Traced Programs, Browser Extensions,
//! Forced/Multi-Uninstall orchestration, and persistent Uninstall History.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use chrono::Utc;
use rand::RngCore;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, SweeperError};
use crate::security::{is_path_confined, normalize_lexical};
use crate::windows_system::{get_persistent_data_dir, move_to_recycle_bin, rename_atomic_windows_safe};

#[cfg(windows)]
use crate::windows_system::CREATE_NO_WINDOW;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledProgram {
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub arch: String,
    pub size_bytes: u64,
    pub install_date: String,
    pub install_location: String,
    pub uninstall_string: String,
    #[serde(default)]
    pub quiet_uninstall_string: String,
    #[serde(default)]
    pub display_icon: String,
    #[serde(default)]
    pub registry_path: String,
    #[serde(default)]
    pub registry_view: String,
    #[serde(default)]
    pub windows_installer: bool,
    pub is_broken: bool,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserExtensionItem {
    pub id: String,
    pub name: String,
    pub browser: String,
    pub profile: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub managed_by_policy: bool,
    #[serde(default)]
    pub install_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallHistoryEntry {
    pub id: String,
    pub program_name: String,
    pub publisher: String,
    pub version: String,
    pub mode: String,
    pub bytes_freed: u64,
    pub leftovers_removed: usize,
    pub timestamp: String,
    pub duration_ms: u64,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramsSnapshot {
    pub desktop: Vec<InstalledProgram>,
    pub uwp: Vec<InstalledProgram>,
    pub watched: Vec<InstalledProgram>,
    pub extensions: Vec<BrowserExtensionItem>,
    pub total_desktop_bytes: u64,
    pub broken_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallOutcome {
    pub program_name: String,
    pub success: bool,
    pub bytes_freed: u64,
    pub leftovers_removed: usize,
    pub message: String,
    #[serde(default)]
    pub requires_reboot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub browser_running: bool,
    #[serde(default)]
    pub error_kind: String,
    #[serde(default)]
    pub active_processes: Vec<RunningProcessInfo>,
}

fn random_id(prefix: &str) -> String {
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    format!("{prefix}_{}", hex::encode(b))
}

fn traced_path() -> PathBuf {
    get_persistent_data_dir().join("traced_programs.json")
}

fn history_path() -> PathBuf {
    get_persistent_data_dir().join("uninstall_history.json")
}

fn make_initials(name: &str) -> String {
    let mut out = String::new();
    for part in name.split_whitespace() {
        if let Some(ch) = part.chars().next() {
            if ch.is_alphanumeric() {
                out.push(ch.to_ascii_uppercase());
            }
        }
        if out.len() >= 2 {
            break;
        }
    }
    if out.is_empty() {
        "AP".into()
    } else {
        out
    }
}

pub fn program_initials(name: &str) -> String {
    make_initials(name)
}

fn tokenize_command_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut backslashes = 0usize;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            backslashes += 1;
            has_token = true;
            continue;
        }
        if ch == '"' {
            for _ in 0..(backslashes / 2) {
                current.push('\\');
            }
            if backslashes % 2 == 1 {
                current.push('"');
            } else if in_quotes && chars.peek() == Some(&'"') {
                current.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
            backslashes = 0;
            has_token = true;
            continue;
        }
        if backslashes > 0 {
            for _ in 0..backslashes {
                current.push('\\');
            }
            backslashes = 0;
        }
        if ch.is_whitespace() && !in_quotes {
            if has_token {
                args.push(std::mem::take(&mut current));
                has_token = false;
            }
        } else {
            current.push(ch);
            has_token = true;
        }
    }
    if backslashes > 0 {
        for _ in 0..backslashes {
            current.push('\\');
        }
        has_token = true;
    }
    if has_token {
        args.push(current);
    }
    args
}

/// Expands Windows-style `%VAR%` environment variable references case-insensitively,
/// skipping expansion when the raw path already exists literally on disk.
pub fn expand_windows_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let trimmed = raw.trim();
    let unquoted = trimmed.trim_matches('"').trim();
    if !unquoted.is_empty() {
        let p = Path::new(unquoted);
        if p.is_absolute() && p.exists() {
            return raw.to_string();
        }
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let quoted_target = rest[..end].trim();
            if !quoted_target.is_empty() {
                let p = Path::new(quoted_target);
                if p.is_absolute() && p.exists() {
                    return raw.to_string();
                }
            }
        }
    } else {
        let lower = trimmed.to_ascii_lowercase();
        for ext in [".exe", ".msi", ".bat", ".cmd", ".vbs", ".ps1", ".msc"] {
            let mut search_from = 0usize;
            while let Some(rel_idx) = lower.get(search_from..).and_then(|s| s.find(ext)) {
                let abs_end = search_from + rel_idx + ext.len();
                let boundary_ok = trimmed
                    .get(abs_end..)
                    .and_then(|s| s.chars().next())
                    .map(|c| c.is_whitespace() || c == '/' || c == '"' || c == ',')
                    .unwrap_or(true);
                if boundary_ok {
                    if let Some(cand) = trimmed.get(..abs_end) {
                        let p = Path::new(cand.trim());
                        if p.is_absolute() && p.is_file() {
                            return raw.to_string();
                        }
                    }
                }
                search_from = abs_end;
            }
        }
    }
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let var_name: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                if !var_name.is_empty() && !var_name.contains(' ') {
                    let resolved = std::env::var(&var_name).ok().or_else(|| {
                        let target = var_name.to_lowercase();
                        std::env::vars()
                            .find(|(k, _)| k.to_lowercase() == target)
                            .map(|(_, v)| v)
                    });
                    if let Some(val) = resolved {
                        out.push_str(&val);
                        i += rel_end + 2;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Parses a Windows `UninstallString` / `QuietUninstallString` into `(executable, args, raw_tail)`.
/// Expands `%VAR%` environment variables case-insensitively, handles quoted paths with spaces,
/// selects the longest existing unquoted path ending in a known executable/script extension
/// (`.exe`, `.msi`, `.bat`, `.cmd`, `.vbs`, `.ps1`, `.msc`), and preserves `raw_tail` verbatim
/// for hosts like `rundll32.exe` / ClickOnce (`dfshim.dll,ShArpMaintain ...`).
pub fn parse_uninstall_command_with_tail(raw: &str) -> Option<(String, Vec<String>, String)> {
    let expanded = expand_windows_env_vars(raw.trim());
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let exe = rest.get(..end)?.trim().to_string();
        if exe.is_empty() {
            return None;
        }
        let tail = rest.get(end + 1..).unwrap_or("").trim().to_string();
        let args = if tail.is_empty() {
            Vec::new()
        } else {
            tokenize_command_args(&tail)
        };
        return Some((exe, args, tail));
    }

    let lower = trimmed.to_ascii_lowercase();
    // Handle extensionless system/launcher hosts first so we never mistake an `.exe`/`.bat`
    // inside their arguments for the executable itself (e.g. `cmd /c C:\App\uninst.bat`).
    let first_ws = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    if let Some(first_tok) = lower.get(..first_ws) {
        if matches!(
            first_tok,
            "msiexec"
                | "rundll32"
                | "cmd"
                | "powershell"
                | "pwsh"
                | "wscript"
                | "cscript"
                | "explorer"
                | "winget"
                | "scoop"
                | "choco"
        ) {
            let exe = trimmed.get(..first_ws)?.to_string();
            let tail = trimmed.get(first_ws..).unwrap_or("").trim().to_string();
            let args = if tail.is_empty() {
                Vec::new()
            } else {
                tokenize_command_args(&tail)
            };
            return Some((exe, args, tail));
        }
    }

    let mut candidates: Vec<usize> = Vec::new();
    for ext in [".exe", ".msi", ".bat", ".cmd", ".vbs", ".ps1", ".msc"] {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lower.get(search_from..).and_then(|s| s.find(ext)) {
            let abs_end = search_from + rel_idx + ext.len();
            let boundary_ok = trimmed
                .get(abs_end..)
                .and_then(|s| s.chars().next())
                .map(|c| c.is_whitespace() || c == '/' || c == '"' || c == ',')
                .unwrap_or(true);
            if boundary_ok && !candidates.contains(&abs_end) {
                candidates.push(abs_end);
            }
            search_from = abs_end;
        }
    }

    if !candidates.is_empty() {
        candidates.sort_unstable();
        // Prefer the longest candidate path that actually exists on disk.
        let chosen_end = candidates
            .iter()
            .rev()
            .copied()
            .find(|&end| {
                trimmed
                    .get(..end)
                    .map(|p| Path::new(p.trim()).is_file())
                    .unwrap_or(false)
            })
            .unwrap_or(candidates[0]);
        let exe = trimmed.get(..chosen_end)?.trim().to_string();
        let tail = trimmed.get(chosen_end..).unwrap_or("").trim().to_string();
        let args = if tail.is_empty() {
            Vec::new()
        } else {
            tokenize_command_args(&tail)
        };
        return Some((exe, args, tail));
    }

    let tokens = tokenize_command_args(trimmed);
    let mut iter = tokens.into_iter();
    let exe = iter.next()?;
    let args: Vec<String> = iter.collect();
    let tail = args.join(" ");
    Some((exe, args, tail))
}

/// Parses a Windows `UninstallString` / `QuietUninstallString` into `(executable, args)`.
pub fn parse_uninstall_command(raw: &str) -> Option<(String, Vec<String>)> {
    parse_uninstall_command_with_tail(raw).map(|(exe, args, _)| (exe, args))
}

/// Validates and extracts a Windows Installer product GUID (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
pub fn extract_msi_product_guid(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() != 38 || !t.starts_with('{') || !t.ends_with('}') {
        return None;
    }
    let inner = &t[1..37];
    let parts: Vec<&str> = inner.split('-').collect();
    let expected = [8, 4, 4, 4, 12];
    if parts.len() != 5 {
        return None;
    }
    for (p, &len) in parts.iter().zip(expected.iter()) {
        if p.len() != len || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(t.to_string())
}

/// Normalizes `msiexec` uninstall arguments so `/I` or `/I{GUID}` is converted to `/X` / `/X{GUID}`.
pub fn normalize_msi_uninstall_args(exe: &str, args: Vec<String>) -> Vec<String> {
    let file_name = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    if file_name != "msiexec.exe" && file_name != "msiexec" {
        return args;
    }
    args.into_iter()
        .map(|arg| {
            let low = arg.to_lowercase();
            if low == "/i" || low == "-i" {
                "/X".to_string()
            } else if low.starts_with("/i{") || low.starts_with("-i{") {
                format!("/X{}", &arg[2..])
            } else {
                arg
            }
        })
        .collect()
}

#[cfg(windows)]
fn win32_system_and_wow64_dirs() -> (PathBuf, Option<PathBuf>) {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn GetSystemWow64DirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }

    let query = |func: unsafe extern "system" fn(*mut u16, u32) -> u32| -> Option<PathBuf> {
        let mut buf = vec![0u16; 512];
        let len = unsafe { func(buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 && (len as usize) < buf.len() {
            let s = String::from_utf16_lossy(&buf[..len as usize]);
            let t = s.trim();
            if !t.is_empty() {
                return Some(PathBuf::from(t));
            }
        }
        None
    };

    let sys32 = query(GetSystemDirectoryW).unwrap_or_else(|| {
        crate::windows_system::get_system_drive_root()
            .join("Windows")
            .join("System32")
    });
    let wow64 = query(GetSystemWow64DirectoryW);
    (sys32, wow64)
}

/// Resolves `System32` / `SysWOW64` redirection mismatches and bare system binary names
/// via Win32 `GetSystemDirectoryW` / `GetSystemWow64DirectoryW` (never trusting CWD).
pub fn resolve_system_binary_path(exe: &str, arch: &str) -> String {
    let trimmed = exe.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase().replace('/', "\\");
    // For 32-bit programs, prefer SysWOW64 twin host binaries BEFORE returning an existing System32 path.
    if arch == "32-bit" {
        if let Some(pos) = lower.find(r"\system32\") {
            let suffix_low = lower.get(pos + r"\system32\".len()..).unwrap_or("");
            let base_low = suffix_low.rsplit('\\').next().unwrap_or(suffix_low);
            if matches!(
                base_low,
                "rundll32.exe"
                    | "wscript.exe"
                    | "cscript.exe"
                    | "regsvr32.exe"
                    | "msiexec.exe"
                    | "powershell.exe"
                    | "cmd.exe"
            ) {
                if let (Some(prefix), Some(suffix)) = (
                    trimmed.get(..pos),
                    trimmed.get(pos + r"\system32\".len()..),
                ) {
                    let alt = format!("{prefix}\\SysWOW64\\{suffix}");
                    let alt_path = Path::new(&alt);
                    if alt_path.is_absolute() && alt_path.is_file() {
                        return alt;
                    }
                }
            }
        }
    }

    let path = Path::new(trimmed);
    if path.is_absolute() && path.is_file() {
        return trimmed.to_string();
    }

    if let Some(pos) = lower.find(r"\system32\") {
        if let (Some(prefix), Some(suffix)) = (
            trimmed.get(..pos),
            trimmed.get(pos + r"\system32\".len()..),
        ) {
            let alt = format!("{prefix}\\SysWOW64\\{suffix}");
            let alt_path = Path::new(&alt);
            if alt_path.is_absolute() && alt_path.is_file() {
                return alt;
            }
        }
    } else if let Some(pos) = lower.find(r"\syswow64\") {
        if let (Some(prefix), Some(suffix)) = (
            trimmed.get(..pos),
            trimmed.get(pos + r"\syswow64\".len()..),
        ) {
            let alt = format!("{prefix}\\System32\\{suffix}");
            let alt_path = Path::new(&alt);
            if alt_path.is_absolute() && alt_path.is_file() {
                return alt;
            }
        }
    } else if !trimmed.contains('\\') && !trimmed.contains('/') {
        let base_name = if lower.ends_with(".exe") {
            trimmed.to_string()
        } else {
            format!("{trimmed}.exe")
        };
        let base_low = base_name.to_ascii_lowercase();
        if matches!(
            base_low.as_str(),
            "msiexec.exe"
                | "rundll32.exe"
                | "wscript.exe"
                | "cscript.exe"
                | "cmd.exe"
                | "mmc.exe"
                | "powershell.exe"
                | "taskkill.exe"
                | "sc.exe"
                | "reg.exe"
                | "explorer.exe"
                | "schtasks.exe"
                | "icacls.exe"
        ) {
            #[cfg(windows)]
            {
                let (sys32, wow64_opt) = win32_system_and_wow64_dirs();
                if base_low == "powershell.exe" {
                    if arch == "32-bit" {
                        if let Some(ref wow64) = wow64_opt {
                            let ps32 = wow64
                                .join("WindowsPowerShell")
                                .join("v1.0")
                                .join("powershell.exe");
                            if ps32.is_absolute() && ps32.is_file() {
                                return ps32.to_string_lossy().into_owned();
                            }
                        }
                    }
                    let ps64 = crate::windows_system::resolve_system32_binary("powershell.exe");
                    if ps64.is_absolute() && ps64.is_file() {
                        return ps64.to_string_lossy().into_owned();
                    }
                    return sys32
                        .join("WindowsPowerShell")
                        .join("v1.0")
                        .join("powershell.exe")
                        .to_string_lossy()
                        .into_owned();
                }

                let sys32_candidate = crate::windows_system::resolve_system32_binary(&base_name);
                if arch == "32-bit" {
                    if let Some(ref wow64) = wow64_opt {
                        let p_wow = wow64.join(&base_name);
                        if p_wow.is_absolute() && p_wow.is_file() {
                            return p_wow.to_string_lossy().into_owned();
                        }
                    }
                    if sys32_candidate.is_absolute() && sys32_candidate.is_file() {
                        return sys32_candidate.to_string_lossy().into_owned();
                    }
                } else {
                    if sys32_candidate.is_absolute() && sys32_candidate.is_file() {
                        return sys32_candidate.to_string_lossy().into_owned();
                    }
                    if let Some(ref wow64) = wow64_opt {
                        let p_wow = wow64.join(&base_name);
                        if p_wow.is_absolute() && p_wow.is_file() {
                            return p_wow.to_string_lossy().into_owned();
                        }
                    }
                }
                return sys32_candidate.to_string_lossy().into_owned();
            }
            #[cfg(not(windows))]
            {
                return crate::windows_system::resolve_system32_binary(&base_name)
                    .to_string_lossy()
                    .into_owned();
            }
        }
    }

    trimmed.to_string()
}

/// Returns `true` for exit codes that represent a successful Windows uninstall
/// (`0` success, `3010` reboot required, `1641` reboot initiated).
pub fn is_uninstall_exit_code_success(code: i32) -> bool {
    matches!(code, 0 | 3010 | 1641)
}

/// Returns `true` for exit codes indicating explicit user cancellation
/// (`1223` UAC cancelled, `1602` MSI user exit).
pub fn is_uninstall_exit_code_cancelled(code: i32) -> bool {
    matches!(code, 1223 | 1602)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquirrelInstallInfo {
    pub root_dir: PathBuf,
    pub update_exe: PathBuf,
    pub has_packages_dir: bool,
    pub has_setup_log: bool,
}

/// Detects whether a program uses Squirrel/Electron (`Update.exe`, `packages\`, `SquirrelSetup.log`).
/// Uses `uninstall_string` and `install_location` first, and checks the directory layout safely.
pub fn detect_squirrel_info(
    install_location: &str,
    uninstall_string: &str,
) -> Option<SquirrelInstallInfo> {
    let mut candidate_roots: Vec<PathBuf> = Vec::new();

    if let Some((exe, args)) = parse_uninstall_command(uninstall_string) {
        let exe_path = Path::new(&exe);
        let is_update_exe = exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("Update.exe"))
            .unwrap_or(false);
        let has_uninstall_flag = args.iter().any(|a| {
            let low = a.to_lowercase();
            low == "--uninstall" || low == "-uninstall"
        });
        if is_update_exe {
            if let Some(parent) = exe_path.parent() {
                if !parent.as_os_str().is_empty() && (has_uninstall_flag || !args.is_empty()) {
                    candidate_roots.push(parent.to_path_buf());
                }
            }
        }
    }

    let loc = install_location.trim();
    if !loc.is_empty() {
        let p = Path::new(loc);
        candidate_roots.push(p.to_path_buf());
        if let Some(base) = p.file_name().and_then(|n| n.to_str()) {
            if base.to_lowercase().starts_with("app-") {
                if let Some(parent) = p.parent() {
                    candidate_roots.push(parent.to_path_buf());
                }
            }
        }
    }

    for root in candidate_roots {
        let update_exe = root.join("Update.exe");
        let packages_dir = root.join("packages");
        let setup_log = root.join("SquirrelSetup.log");
        let has_packages = packages_dir.is_dir();
        let has_log = setup_log.is_file();
        if update_exe.is_file() && (has_packages || has_log) {
            return Some(SquirrelInstallInfo {
                root_dir: root,
                update_exe,
                has_packages_dir: has_packages,
                has_setup_log: has_log,
            });
        }
    }
    None
}

/// Collects descendant PIDs belonging to `root_pid` from a `(pid, parent_pid)` snapshot.
pub fn collect_descendant_pids(root_pid: u32, snapshot: &[(u32, Option<u32>)]) -> Vec<u32> {
    let mut descendants = Vec::new();
    let mut frontier = vec![root_pid];
    let mut seen = HashSet::new();
    seen.insert(root_pid);

    while let Some(parent) = frontier.pop() {
        for &(pid, ppid) in snapshot {
            if ppid == Some(parent) && seen.insert(pid) {
                descendants.push(pid);
                frontier.push(pid);
            }
        }
    }
    descendants
}

/// Waits for any still-running descendant processes spawned by an uninstaller (e.g. NSIS/Inno/Burn
/// self-copying installers that exit the parent PID early) up to `max_wait`.
#[cfg(windows)]
async fn wait_for_process_tree(root_pid: u32, max_wait: std::time::Duration) {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

    let deadline = std::time::Instant::now() + max_wait;
    let mut sys = System::new();
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        let snap: Vec<(u32, Option<u32>)> = sys
            .processes()
            .iter()
            .map(|(pid, proc_info)| (pid.as_u32(), proc_info.parent().map(|p| p.as_u32())))
            .collect();
        let active_children = collect_descendant_pids(root_pid, &snap);
        if active_children.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

fn extract_exe_from_uninstall_string(raw: &str) -> Option<String> {
    parse_uninstall_command(raw).map(|(exe, _)| exe)
}

/// Extracts a protocol-based game/launcher uninstall URL from an `UninstallString`
/// (`steam://uninstall/<AppID>`, `com.epicgames.launcher://...`, `uplay://...`, `origin://...`,
/// `origin2://...`, `ea://...`, `battlenet://...`, `goggalaxy://...`).
pub fn extract_protocol_uninstall_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(steam) = extract_steam_uninstall_url(trimmed) {
        return Some(steam);
    }
    let lower = trimmed.to_ascii_lowercase();
    const SCHEMES: &[&str] = &[
        "com.epicgames.launcher://",
        "uplay://",
        "origin2://",
        "origin://",
        "ea://",
        "battlenet://",
        "goggalaxy://",
    ];
    for scheme in SCHEMES {
        if let Some(idx) = lower.find(scheme) {
            let Some(rest) = trimmed.get(idx..) else {
                continue;
            };
            let url_part = if let Some(first_token) = rest.split_whitespace().next() {
                first_token.trim_matches('"')
            } else {
                ""
            };
            if !url_part.is_empty()
                && url_part.len() > scheme.len()
                && !url_part.contains('\r')
                && !url_part.contains('\n')
                && !url_part.contains('\0')
            {
                return Some(url_part.to_string());
            }
        }
    }
    None
}

/// Extracts a canonical `steam://uninstall/<AppID>` URL from a Steam game's `UninstallString`
/// (whether quoted `"...\steam.exe" steam://uninstall/1222140` or bare `steam://uninstall/1222140`).
pub fn extract_steam_uninstall_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    const PREFIX: &str = "steam://uninstall/";
    let idx = lower.find(PREFIX)?;
    let rest = trimmed.get(idx + PREFIX.len()..)?;
    let app_id: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if app_id.is_empty() {
        None
    } else {
        Some(format!("steam://uninstall/{app_id}"))
    }
}

/// Extracts a numeric Steam AppID from either `UninstallString` (`steam://uninstall/<AppID>`)
/// or the registry key / program ID (`Steam App <AppID>`).
pub fn extract_steam_app_id(program_id: &str, uninstall_string: &str) -> Option<String> {
    if let Some(url) = extract_steam_uninstall_url(uninstall_string) {
        let digits: String = url
            .trim_start_matches("steam://uninstall/")
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            return Some(digits);
        }
    }
    let id_trim = program_id.trim();
    let id_low = id_trim.to_ascii_lowercase();
    if let Some(rest_len) = id_low.strip_prefix("steam app ").map(|s| s.len()) {
        let tail = id_trim.get(id_trim.len().saturating_sub(rest_len)..)?;
        let digits: String = tail.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return Some(digits);
        }
    }
    None
}

/// Locates possible `steamapps\appmanifest_<AppID>.acf` files for a Steam game.
pub fn find_steam_manifest_paths(
    app_id: &str,
    install_location: &str,
    uninstall_string: &str,
) -> Vec<PathBuf> {
    let clean_id = app_id.trim();
    if clean_id.is_empty() || !clean_id.bytes().all(|b| b.is_ascii_digit()) {
        return Vec::new();
    }
    let manifest_name = format!("appmanifest_{clean_id}.acf");
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_unique = |p: PathBuf| {
        let norm = normalize_lexical(&p)
            .to_string_lossy()
            .replace('/', "\\")
            .to_lowercase();
        if seen.insert(norm) {
            out.push(p);
        }
    };

    let loc_trimmed = install_location.trim().trim_end_matches(['\\', '/']);
    if !loc_trimmed.is_empty() {
        let p = Path::new(loc_trimmed);
        if let Some(common_dir) = p.parent() {
            let common_name = common_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if common_name.eq_ignore_ascii_case("common") {
                if let Some(steamapps_dir) = common_dir.parent() {
                    let sa_name = steamapps_dir
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("");
                    if sa_name.eq_ignore_ascii_case("steamapps") {
                        push_unique(steamapps_dir.join(&manifest_name));
                    }
                }
            }
        }
    }

    if let Some((exe, _)) = parse_uninstall_command(uninstall_string) {
        let exe_path = Path::new(&exe);
        let exe_name = exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();
        if exe_name == "steam.exe" {
            if let Some(steam_dir) = exe_path.parent() {
                push_unique(steam_dir.join("steamapps").join(&manifest_name));
            }
        }
    }

    out
}

const SHARED_GAME_LAUNCHERS: &[&str] = &[
    "steam.exe",
    "epicgameslauncher.exe",
    "ubisoftconnect.exe",
    "upc.exe",
    "uplay.exe",
    "eadesktop.exe",
    "eabackgroundservice.exe",
    "origin.exe",
    "battle.net.exe",
    "battle.net launcher.exe",
    "riotclientservices.exe",
    "riotclientux.exe",
    "galaxyclient.exe",
];

const SHARED_SYSTEM_HOSTS: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "conhost.exe",
    "explorer.exe",
    "mmc.exe",
];

fn extract_exe_filename_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe_str = if let Some((exe, _)) = parse_uninstall_command(trimmed) {
        exe
    } else {
        trimmed.trim_matches('"').to_string()
    };
    let normalized = exe_str.replace('/', "\\");
    let file_name = normalized
        .rsplit('\\')
        .next()
        .unwrap_or(&normalized)
        .trim()
        .trim_matches('"')
        .to_lowercase();
    if file_name.is_empty() {
        None
    } else {
        Some(file_name)
    }
}

/// Returns `true` if `exe_or_path` points to a shared game launcher client
/// or Windows system host executable that must never be treated as a game's own binary/folder.
pub fn is_shared_launcher_or_host(exe_or_path: &str) -> bool {
    let Some(name) = extract_exe_filename_lower(exe_or_path) else {
        return false;
    };
    SHARED_GAME_LAUNCHERS.contains(&name.as_str()) || SHARED_SYSTEM_HOSTS.contains(&name.as_str())
}

fn is_shared_game_launcher_exe(exe_or_path: &str) -> bool {
    let Some(name) = extract_exe_filename_lower(exe_or_path) else {
        return false;
    };
    SHARED_GAME_LAUNCHERS.contains(&name.as_str())
}

/// Returns the launcher identifier (`"steam"`, `"epic"`, `"ubisoft"`, `"ea"`, `"battlenet"`,
/// `"riot"`, `"gog"`) **only** when the uninstall target itself IS that launcher client.
/// Games such as `Steam App 730` always return `None`.
pub fn is_target_itself_launcher(program_name: &str, program_id: &str) -> Option<&'static str> {
    let id_low = program_id.trim().to_lowercase();
    if id_low.starts_with("steam app ") {
        return None;
    }
    let name_low = program_name.trim().to_lowercase();
    match name_low.as_str() {
        "steam" | "steam client" => Some("steam"),
        "epic games launcher" => Some("epic"),
        "ubisoft connect" | "uplay" | "ubisoft game launcher" => Some("ubisoft"),
        "ea app" | "ea desktop" | "origin" => Some("ea"),
        "battle.net" | "battle.net desktop app" => Some("battlenet"),
        "riot client" => Some("riot"),
        "gog galaxy" => Some("gog"),
        _ => None,
    }
}

/// Hard-blocks shared launcher binaries, root folders, and client subpaths from ever being
/// flagged or deleted as leftovers of a game installed through that launcher.
/// Individual game folders (e.g. `...\steamapps\common\<Game>`) remain allowed.
pub fn is_protected_launcher_path(path: &Path, target_name: &str, target_id: &str) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_start_matches(r"\\?\");
    if trimmed.is_empty() {
        return false;
    }
    let norm = normalize_windows_segments_lower(path);
    if norm.is_empty() {
        return false;
    }

    let target_launcher = is_target_itself_launcher(target_name, target_id);
    let launcher_allowed = |id: &str| target_launcher == Some(id);

    let file_name = norm.rsplit('\\').next().unwrap_or("");
    if !launcher_allowed("steam")
        && matches!(
            file_name,
            "steam.exe"
                | "steamclient.dll"
                | "steamclient64.dll"
                | "steamservice.exe"
                | "steamwebhelper.exe"
                | "steamerrorreporter.exe"
        )
    {
        return true;
    }
    if !launcher_allowed("epic") && file_name == "epicgameslauncher.exe" {
        return true;
    }
    if !launcher_allowed("ubisoft")
        && matches!(file_name, "ubisoftconnect.exe" | "upc.exe" | "uplay.exe")
    {
        return true;
    }
    if !launcher_allowed("ea")
        && matches!(file_name, "eadesktop.exe" | "origin.exe" | "eabackgroundservice.exe")
    {
        return true;
    }
    if !launcher_allowed("battlenet")
        && matches!(file_name, "battle.net.exe" | "battle.net launcher.exe")
    {
        return true;
    }
    if !launcher_allowed("riot")
        && matches!(file_name, "riotclientservices.exe" | "riotclientux.exe")
    {
        return true;
    }
    if !launcher_allowed("gog") && file_name == "galaxyclient.exe" {
        return true;
    }

    // Steam directory tree protection (allow only `...\steamapps\common\<GameName>` and inside it)
    if !launcher_allowed("steam") {
        if norm.ends_with(r"\steam")
            || norm.ends_with(r"\valve\steam")
            || norm.ends_with(r"\steamapps")
            || norm.ends_with(r"\steamapps\common")
        {
            return true;
        }
        if let Some(idx) = norm.find(r"\steamapps\common\") {
            let after = &norm[idx + r"\steamapps\common\".len()..];
            if !after.is_empty() {
                return false;
            }
            return true;
        }
        if norm.contains(r"\steam\") {
            return true;
        }
    }

    // Epic Games launcher root protection
    if !launcher_allowed("epic")
        && (norm.ends_with(r"\epic games")
            || norm.ends_with(r"\epic games\launcher")
            || norm.contains(r"\epic games\launcher\")
            || norm.ends_with(r"\epicgameslauncher")
            || norm.contains(r"\epicgameslauncher\"))
    {
        return true;
    }

    // Ubisoft Connect / Game Launcher protection (allow `...\ubisoft game launcher\games\<Game>`)
    if !launcher_allowed("ubisoft") {
        if norm.ends_with(r"\ubisoft")
            || norm.ends_with(r"\ubisoft\ubisoft game launcher")
            || norm.ends_with(r"\ubisoft game launcher")
            || norm.ends_with(r"\ubisoft game launcher\games")
            || norm.ends_with(r"\ubisoft connect")
            || norm.contains(r"\ubisoft connect\")
        {
            return true;
        }
        if let Some(idx) = norm.find(r"\ubisoft game launcher\games\") {
            let after = &norm[idx + r"\ubisoft game launcher\games\".len()..];
            if !after.is_empty() {
                return false;
            }
            return true;
        }
        if norm.contains(r"\ubisoft game launcher\") {
            return true;
        }
    }

    // EA App / Origin protection
    if !launcher_allowed("ea")
        && (norm.ends_with(r"\electronic arts")
            || norm.ends_with(r"\electronic arts\ea desktop")
            || norm.ends_with(r"\ea desktop")
            || norm.ends_with(r"\eadesktop")
            || norm.contains(r"\eadesktop\")
            || norm.ends_with(r"\origin")
            || norm.ends_with(r"\ea games")
            || norm.contains(r"\ea desktop\")
            || norm.contains(r"\origin\"))
    {
        return true;
    }

    // Battle.net / Blizzard Entertainment protection
    if !launcher_allowed("battlenet")
        && (norm.ends_with(r"\battle.net")
            || norm.contains(r"\battle.net\")
            || norm.ends_with(r"\blizzard entertainment")
            || norm.contains(r"\blizzard entertainment\"))
    {
        return true;
    }

    // Riot Client protection
    if !launcher_allowed("riot")
        && (norm.ends_with(r"\riot games")
            || norm.ends_with(r"\riot games\riot client")
            || norm.contains(r"\riot client\"))
    {
        return true;
    }

    // GOG Galaxy / GOG.com protection (allow `...\gog galaxy\games\<Game>`)
    if !launcher_allowed("gog") {
        if norm.ends_with(r"\gog galaxy")
            || norm.ends_with(r"\gog galaxy\games")
            || norm.ends_with(r"\gog.com")
            || norm.contains(r"\gog.com\")
        {
            return true;
        }
        if let Some(idx) = norm.find(r"\gog galaxy\games\") {
            let after = &norm[idx + r"\gog galaxy\games\".len()..];
            if !after.is_empty() {
                return false;
            }
            return true;
        }
        if norm.contains(r"\gog galaxy\") {
            return true;
        }
    }

    false
}

/// Hard-blocks shared launcher registry keys/values (e.g. `HKCU\Software\Valve\Steam`,
/// `App Paths\steam.exe`, launcher `MuiCache`) when uninstalling a game.
/// Always allows the game's own `Uninstall\Steam App <AppID>` key.
pub fn is_protected_launcher_registry_path(
    reg_path: &str,
    target_name: &str,
    target_id: &str,
) -> bool {
    let low = reg_path.trim().replace('/', "\\").to_lowercase();
    if low.is_empty() {
        return false;
    }
    // Always allow the game's own Steam Uninstall entry.
    if low.contains(r"\currentversion\uninstall\steam app ") {
        return false;
    }
    let target_launcher = is_target_itself_launcher(target_name, target_id);
    let launcher_allowed = |id: &str| target_launcher == Some(id);

    if !launcher_allowed("steam")
        && (low.contains(r"\software\valve\steam")
            || low.contains(r"\software\wow6432node\valve\steam")
            || low.ends_with(r"\software\valve")
            || low.ends_with(r"\software\wow6432node\valve")
            || low.contains(r"\app paths\steam.exe")
            || low.contains(r"\applications\steam.exe")
            || ((low.contains(r"\run::") || low.contains(r"\runonce::")) && low.contains("::steam"))
            || ((low.contains(r"\muicache::") || low.contains(r"\compatibility assistant\store::"))
                && low.contains(r"\steam.exe")))
    {
        return true;
    }

    if !launcher_allowed("epic")
        && (low.contains(r"\software\epic games")
            || low.contains(r"\software\wow6432node\epic games")
            || low.contains(r"\epicgameslauncher.exe"))
    {
        return true;
    }

    if !launcher_allowed("ubisoft")
        && (low.contains(r"\software\ubisoft\launcher")
            || low.contains(r"\software\wow6432node\ubisoft\launcher")
            || low.contains(r"\ubisoftconnect.exe")
            || low.contains(r"\uplay.exe"))
    {
        return true;
    }

    if !launcher_allowed("ea")
        && (low.contains(r"\software\electronic arts\ea desktop")
            || low.contains(r"\software\wow6432node\electronic arts\ea desktop")
            || low.contains(r"\software\origin")
            || low.contains(r"\software\wow6432node\origin")
            || low.contains(r"\eadesktop.exe")
            || low.contains(r"\origin.exe"))
    {
        return true;
    }

    if !launcher_allowed("battlenet")
        && (low.contains(r"\software\blizzard entertainment\battle.net")
            || low.contains(r"\software\wow6432node\blizzard entertainment\battle.net")
            || low.contains(r"\battle.net.exe"))
    {
        return true;
    }

    if !launcher_allowed("riot")
        && (low.contains(r"\software\riot games\riot client")
            || low.contains(r"\software\wow6432node\riot games\riot client")
            || low.contains(r"\riotclientservices.exe"))
    {
        return true;
    }

    if !launcher_allowed("gog")
        && (low.contains(r"\software\gog.com\galaxyclient")
            || low.contains(r"\software\wow6432node\gog.com\galaxyclient")
            || low.contains(r"\galaxyclient.exe"))
    {
        return true;
    }

    false
}

/// Returns `true` when uninstalling this program delegates to a persistent game launcher
/// (either via protocol URL like `steam://uninstall/<AppID>` or by invoking a launcher `.exe`).
pub fn is_steam_or_launcher_delegated_uninstall(program: &InstalledProgram) -> bool {
    let uninst = if !program.uninstall_string.trim().is_empty() {
        program.uninstall_string.trim()
    } else {
        program.quiet_uninstall_string.trim()
    };
    if uninst.is_empty() {
        return false;
    }
    if extract_protocol_uninstall_url(uninst).is_some() {
        return true;
    }
    if is_target_itself_launcher(&program.name, &program.id).is_some() {
        return false;
    }
    parse_uninstall_command(uninst)
        .map(|(exe, _)| is_shared_game_launcher_exe(&exe))
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallWaitOutcome {
    Completed,
    Cancelled,
    TimedOut,
}

/// Polls `is_uninstalled` every `poll_interval` until it returns `true`, `cancel_flag` is set,
/// or `max_wait` elapses. Sleeps in short chunks so cancellation returns quickly (<150ms).
pub async fn wait_until_uninstalled_cancellable<F>(
    mut is_uninstalled: F,
    cancel_flag: Option<Arc<AtomicBool>>,
    poll_interval: std::time::Duration,
    max_wait: std::time::Duration,
) -> UninstallWaitOutcome
where
    F: FnMut() -> bool,
{
    let deadline = std::time::Instant::now() + max_wait;
    let check_cancelled = || {
        cancel_flag
            .as_ref()
            .map(|f| f.load(Ordering::SeqCst))
            .unwrap_or(false)
    };
    loop {
        if check_cancelled() {
            return UninstallWaitOutcome::Cancelled;
        }
        if is_uninstalled() {
            return UninstallWaitOutcome::Completed;
        }
        if std::time::Instant::now() >= deadline {
            return UninstallWaitOutcome::TimedOut;
        }
        let step_deadline = (std::time::Instant::now() + poll_interval).min(deadline);
        while std::time::Instant::now() < step_deadline {
            if check_cancelled() {
                return UninstallWaitOutcome::Cancelled;
            }
            let remaining = step_deadline.saturating_duration_since(std::time::Instant::now());
            tokio::time::sleep(remaining.min(std::time::Duration::from_millis(100))).await;
        }
    }
}

fn is_uninstall_string_broken(raw: &str, arch: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if extract_protocol_uninstall_url(trimmed).is_some() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("msiexec") {
        return false;
    }
    if let Some(exe) = extract_exe_from_uninstall_string(trimmed) {
        let resolved = resolve_system_binary_path(&exe, arch);
        if resolved.contains('\\') || resolved.contains('/') {
            return !Path::new(&resolved).exists();
        }
    }
    false
}

fn format_install_date(raw: &str) -> String {
    let d = raw.trim();
    if d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit()) {
        return format!("{}-{}-{}", &d[0..4], &d[4..6], &d[6..8]);
    }
    if d.is_empty() {
        "—".into()
    } else {
        d.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramSizeRequest {
    pub id: String,
    #[serde(default)]
    pub install_location: String,
}

static PROGRAM_SIZE_CACHE: OnceLock<RwLock<HashMap<String, u64>>> = OnceLock::new();

fn program_size_cache() -> &'static RwLock<HashMap<String, u64>> {
    PROGRAM_SIZE_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Computes folder sizes lazily in parallel for up to 24 programs, backed by an in-memory cache.
pub fn compute_program_sizes_batch(items: &[ProgramSizeRequest]) -> HashMap<String, u64> {
    items
        .iter()
        .take(24)
        .collect::<Vec<_>>()
        .into_par_iter()
        .filter_map(|item| {
            let loc = item.install_location.trim();
            if item.id.trim().is_empty() || loc.len() <= 3 {
                return None;
            }
            let key = loc.replace('/', "\\").trim_end_matches('\\').to_lowercase();
            if let Ok(guard) = program_size_cache().read() {
                if let Some(&cached) = guard.get(&key) {
                    return Some((item.id.clone(), cached));
                }
            }
            let p = Path::new(loc);
            if !p.is_dir() {
                return None;
            }
            let sz = dir_size_bounded(p, 1_500);
            if let Ok(mut guard) = program_size_cache().write() {
                if guard.len() > 2_000 {
                    guard.clear();
                }
                guard.insert(key, sz);
            }
            Some((item.id.clone(), sz))
        })
        .collect()
}

/// Enumerates installed Win32 desktop programs natively via `winreg` + `rayon`
/// across HKLM/HKCU (64-bit + 32-bit WOW6432Node) Uninstall keys without spawning PowerShell.
pub async fn list_desktop_programs() -> Vec<InstalledProgram> {
    desktop_inventory(false).await.unwrap_or_default()
}

/// The display list collapses identically named registrations. Ownership checks
/// need every registration, including system components and parallel versions.
pub(crate) async fn desktop_inventory(strict: bool) -> Option<Vec<InstalledProgram>> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || {
            use winreg::enums::{
                HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
            };
            use winreg::RegKey;

            let views: &[(bool, &str, &str, u32, &str, &str)] = &[
                (
                    true,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_64KEY,
                    "64-bit",
                    "hklm_64",
                ),
                (
                    true,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_32KEY,
                    "32-bit",
                    "hklm_32",
                ),
                (
                    false,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    KEY_READ | KEY_WOW64_64KEY,
                    "64-bit",
                    "hkcu_64",
                ),
            ];

            let incomplete = AtomicBool::new(false);
            let per_view: Vec<Vec<InstalledProgram>> = views
                .par_iter()
                .map(|&(is_hklm, sub, display_prefix, flags, arch, view_name)| {
                    let root = RegKey::predef(if is_hklm {
                        HKEY_LOCAL_MACHINE
                    } else {
                        HKEY_CURRENT_USER
                    });
                    let Ok(parent) = root.open_subkey_with_flags(sub, flags).inspect_err(|e| {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            incomplete.store(true, Ordering::Relaxed);
                        }
                    }) else {
                        return Vec::new();
                    };
                    let mut list = Vec::new();
                    for child_name in parent
                        .enum_keys()
                        .inspect(|r| {
                            if r.is_err() {
                                incomplete.store(true, Ordering::Relaxed);
                            }
                        })
                        .flatten()
                    {
                        let Ok(sk) = parent.open_subkey_with_flags(&child_name, flags) else {
                            incomplete.store(true, Ordering::Relaxed);
                            continue;
                        };
                        let sys_comp: u32 = sk.get_value("SystemComponent").unwrap_or(0);
                        if !strict && sys_comp == 1 {
                            continue;
                        }
                        let raw_name: String = sk.get_value("DisplayName").unwrap_or_default();
                        let name = raw_name.trim().to_string();
                        if !strict && name.is_empty() {
                            continue;
                        }
                        let size_kb: u64 = sk
                            .get_value::<u32, _>("EstimatedSize")
                            .map(u64::from)
                            .or_else(|_| sk.get_value::<u64, _>("EstimatedSize"))
                            .unwrap_or(0);
                        let mut uninstall_string: String =
                            sk.get_value("UninstallString").unwrap_or_default();
                        let quiet_uninstall_string: String =
                            sk.get_value("QuietUninstallString").unwrap_or_default();
                        let display_icon: String =
                            sk.get_value("DisplayIcon").unwrap_or_default();
                        let windows_installer =
                            sk.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) == 1;
                        let mut is_broken = is_uninstall_string_broken(
                            if !uninstall_string.trim().is_empty() {
                                &uninstall_string
                            } else {
                                &quiet_uninstall_string
                            },
                            arch,
                        );
                        if windows_installer && is_broken {
                            if let Some(guid) = extract_msi_product_guid(&child_name) {
                                uninstall_string = format!("msiexec.exe /X {guid}");
                                is_broken = false;
                            }
                        }
                        let raw_loc: String =
                            sk.get_value("InstallLocation").unwrap_or_default();
                        let mut install_location = expand_windows_env_vars(raw_loc.trim())
                            .trim()
                            .trim_matches('"')
                            .trim()
                            .to_string();
                        if !install_location.trim().is_empty()
                            && is_protected_launcher_path(
                                Path::new(install_location.trim()),
                                &name,
                                &child_name,
                            )
                        {
                            install_location.clear();
                        }
                        if install_location.trim().is_empty()
                            && !is_shared_launcher_or_host(&uninstall_string)
                        {
                            if let Some(sq) =
                                detect_squirrel_info(&install_location, &uninstall_string)
                            {
                                if !is_protected_launcher_path(&sq.root_dir, &name, &child_name) {
                                    install_location = sq.root_dir.to_string_lossy().into_owned();
                                }
                            }
                        }
                        let publisher_raw: String = sk.get_value("Publisher").unwrap_or_default();
                        let publisher = {
                            let p = publisher_raw.trim();
                            if p.is_empty() { "—".into() } else { p.to_string() }
                        };
                        let version_raw: String =
                            sk.get_value("DisplayVersion").unwrap_or_default();
                        let version = if version_raw.trim().is_empty() {
                            "—".into()
                        } else {
                            version_raw.trim().to_string()
                        };
                        let install_date_raw: String =
                            sk.get_value("InstallDate").unwrap_or_default();
                        let registry_path = format!(r"{display_prefix}\{child_name}");
                        list.push(InstalledProgram {
                            id: if child_name.is_empty() {
                                random_id("app")
                            } else {
                                child_name
                            },
                            name,
                            version,
                            publisher,
                            arch: arch.to_string(),
                            size_bytes: size_kb.saturating_mul(1024),
                            install_date: format_install_date(&install_date_raw),
                            install_location,
                            uninstall_string,
                            quiet_uninstall_string,
                            display_icon,
                            registry_path,
                            registry_view: view_name.to_string(),
                            windows_installer,
                            is_broken,
                            kind: "desktop".into(),
                        });
                    }
                    list
                })
                .collect();

            if strict && incomplete.load(Ordering::Relaxed) {
                return None;
            }
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for batch in per_view {
                for prog in batch {
                    let key = (
                        prog.name.to_lowercase(),
                        prog.version.to_lowercase(),
                        prog.arch.to_lowercase(),
                    );
                    if strict || seen.insert(key) {
                        out.push(prog);
                    }
                }
            }
            out.sort_by_key(|a| a.name.to_lowercase());
            Some(out)
        })
        .await
        .ok()
        .flatten()
    }
    #[cfg(not(windows))]
    {
        let _ = strict;
        None
    }
}

/// Enumerates removable Microsoft Store / UWP packages via `Get-AppxPackage`.
pub async fn list_uwp_apps() -> Vec<InstalledProgram> {
    #[cfg(windows)]
    {
        let script = r#"
$OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
Get-AppxPackage | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' } |
  Sort-Object -Property Name |
  Select-Object Name, PackageFullName, Publisher, Version, InstallLocation |
  ConvertTo-Json -Compress -Depth 2
"#;
        let ps_bin = crate::windows_system::resolve_system32_binary("powershell.exe");
        let mut cmd = tokio::process::Command::new(ps_bin);
        cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        let Ok(Ok(output)) =
            tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output()).await
        else {
            return Vec::new();
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let trimmed = stdout.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let arr = match parsed {
            Value::Array(a) => a,
            Value::Object(_) => vec![parsed],
            _ => Vec::new(),
        };
        arr
            .into_iter()
            .filter_map(|obj| {
                let raw_name = obj.get("Name")?.as_str()?.trim().to_string();
                let pkg = obj
                    .get("PackageFullName")
                    .and_then(Value::as_str)
                    .unwrap_or(&raw_name)
                    .to_string();
                let pub_raw = obj
                    .get("Publisher")
                    .and_then(Value::as_str)
                    .unwrap_or("Microsoft Store");
                let publisher = pub_raw
                    .split(',')
                    .find(|s| s.trim().starts_with("CN="))
                    .map(|s| s.trim().trim_start_matches("CN="))
                    .unwrap_or(pub_raw)
                    .to_string();
                let display = raw_name
                    .split('.')
                    .next_back()
                    .unwrap_or(&raw_name)
                    .to_string();
                Some(InstalledProgram {
                    id: pkg.clone(),
                    name: display,
                    version: obj
                        .get("Version")
                        .and_then(Value::as_str)
                        .unwrap_or("—")
                        .to_string(),
                    publisher,
                    arch: "Store".into(),
                    size_bytes: 0,
                    install_date: "—".into(),
                    install_location: obj
                        .get("InstallLocation")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    uninstall_string: format!("Remove-AppxPackage -Package '{pkg}'"),
                    quiet_uninstall_string: String::new(),
                    display_icon: String::new(),
                    registry_path: String::new(),
                    registry_view: String::new(),
                    windows_installer: false,
                    is_broken: false,
                    kind: "uwp".into(),
                })
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

async fn load_traced_programs_inner() -> Vec<InstalledProgram> {
    let path = traced_path();
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return Vec::new();
    };
    let raw = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            crate::settings::backup_corrupt_file_sync(&path);
            return Vec::new();
        }
    };
    match serde_json::from_str(&raw) {
        Ok(list) => list,
        Err(_) => {
            crate::settings::backup_corrupt_file_sync(&path);
            Vec::new()
        }
    }
}

pub async fn list_traced_programs() -> Vec<InstalledProgram> {
    let _guard = traced_lock().lock().await;
    load_traced_programs_inner().await
}

fn traced_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn history_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn write_json_atomic_synced<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let data = serde_json::to_vec_pretty(value)?;
    let path_for_write = path.to_path_buf();
    let tmp = tokio::task::spawn_blocking(move || -> std::io::Result<PathBuf> {
        use std::io::Write;
        let (tmp_path, mut file) =
            crate::windows_system::create_exclusive_temp_file(&path_for_write, "tmp.json")?;
        if let Err(err) = file.write_all(&data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(tmp_path)
    })
    .await
    .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;
    if let Err(e) = rename_atomic_windows_safe(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    Ok(())
}

pub async fn save_traced_program(program: InstalledProgram) -> Result<Vec<InstalledProgram>> {
    let _guard = traced_lock().lock().await;
    let mut list = load_traced_programs_inner().await;
    list.retain(|p| p.id != program.id);
    list.insert(0, program);
    write_json_atomic_synced(&traced_path(), &list).await?;
    Ok(list)
}

pub async fn remove_traced_program(id: &str) -> Result<Vec<InstalledProgram>> {
    let _guard = traced_lock().lock().await;
    let mut list = load_traced_programs_inner().await;
    list.retain(|p| p.id != id);
    write_json_atomic_synced(&traced_path(), &list).await?;
    Ok(list)
}

async fn load_uninstall_history_inner() -> Vec<UninstallHistoryEntry> {
    let path = history_path();
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return Vec::new();
    };
    let raw = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => {
            crate::settings::backup_corrupt_file_sync(&path);
            return Vec::new();
        }
    };
    match crate::store::parse_tolerant_json_array::<UninstallHistoryEntry>(
        &raw,
        "uninstall_history.json",
    ) {
        Some(list) => list,
        None => {
            crate::settings::backup_corrupt_file_sync(&path);
            Vec::new()
        }
    }
}

pub async fn list_uninstall_history() -> Vec<UninstallHistoryEntry> {
    let _guard = history_lock().lock().await;
    load_uninstall_history_inner().await
}

pub async fn append_uninstall_history(entry: UninstallHistoryEntry) -> Result<Vec<UninstallHistoryEntry>> {
    let _guard = history_lock().lock().await;
    let mut list = load_uninstall_history_inner().await;
    list.insert(0, entry);
    list.truncate(500);
    let path = history_path();
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let data = serde_json::to_vec_pretty(&list)?;
    let path_for_write = path.clone();
    let tmp = tokio::task::spawn_blocking(move || -> std::io::Result<PathBuf> {
        use std::io::Write;
        let (tmp_path, mut file) =
            crate::windows_system::create_exclusive_temp_file(&path_for_write, "tmp.json")?;
        if let Err(err) = file.write_all(&data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(tmp_path)
    })
    .await
    .map_err(|e| SweeperError::Io(std::io::Error::other(e.to_string())))??;
    if let Err(e) = rename_atomic_windows_safe(&tmp, &path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.into());
    }
    Ok(list)
}

fn dir_size_bounded(path: &Path, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut count = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            count += 1;
            if count > max_entries {
                return total;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                if let Ok(m) = entry.metadata() {
                    total = total.saturating_add(m.len());
                }
            }
        }
    }
    total
}

fn resolve_locale_msg(version_dir: &Path, default_locale: Option<&str>, raw: &str) -> String {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("__MSG_") && trimmed.ends_with("__")) {
        return trimmed.to_string();
    }
    let key = &trimmed[6..trimmed.len() - 2];
    let mut candidates = Vec::new();
    if let Some(dl) = default_locale {
        if !dl.is_empty() {
            candidates.push(dl.to_string());
        }
    }
    for lang in ["en", "en_US", "tr"] {
        if !candidates.iter().any(|c| c == lang) {
            candidates.push(lang.to_string());
        }
    }
    for loc in candidates {
        let msg_file = version_dir.join("_locales").join(&loc).join("messages.json");
        let Ok(txt) = std::fs::read_to_string(&msg_file) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(&txt) else {
            continue;
        };
        if let Some(obj) = json.as_object() {
            if let Some(found) = obj
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .and_then(|(_, v)| v.get("message"))
                .and_then(Value::as_str)
            {
                if !found.trim().is_empty() {
                    return found.trim().to_string();
                }
            }
        }
    }
    trimmed.to_string()
}

fn scan_chromium_extensions(
    browser: &str,
    user_data_dir: &Path,
    out: &mut Vec<BrowserExtensionItem>,
) {
    if !user_data_dir.is_dir() {
        return;
    }

    let mut profile_roots: Vec<(String, PathBuf)> = Vec::new();
    let direct_ext = user_data_dir.join("Extensions");
    if direct_ext.is_dir() {
        profile_roots.push(("Default".to_string(), direct_ext));
    }
    if let Ok(profiles) = std::fs::read_dir(user_data_dir) {
        for prof_entry in profiles.flatten() {
            let prof_name = prof_entry.file_name().to_string_lossy().into_owned();
            if !(prof_name == "Default" || prof_name.starts_with("Profile ")) {
                continue;
            }
            let ext_root = prof_entry.path().join("Extensions");
            if ext_root.is_dir() {
                profile_roots.push((prof_name, ext_root));
            }
        }
    }

    let mut seen = HashSet::new();
    for (prof_name, ext_root) in profile_roots {
        let Ok(ext_dirs) = std::fs::read_dir(&ext_root) else {
            continue;
        };
        for ext_entry in ext_dirs.flatten() {
            let ext_id = ext_entry.file_name().to_string_lossy().into_owned();
            if ext_id == "Temp" || ext_id.starts_with('.') {
                continue;
            }
            let dedup_key = format!("{browser}:{prof_name}:{ext_id}");
            if !seen.insert(dedup_key) {
                continue;
            }
            let Ok(versions) = std::fs::read_dir(ext_entry.path()) else {
                continue;
            };
            let Some(version_dir) = versions
                .flatten()
                .filter(|v| v.path().is_dir() && v.path().join("manifest.json").is_file())
                .map(|v| v.path())
                .max()
            else {
                continue;
            };
            let manifest_path = version_dir.join("manifest.json");
            let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let default_locale = manifest.get("default_locale").and_then(Value::as_str);
            let name = resolve_locale_msg(
                &version_dir,
                default_locale,
                manifest.get("name").and_then(Value::as_str).unwrap_or(&ext_id),
            );
            let description = resolve_locale_msg(
                &version_dir,
                default_locale,
                manifest.get("description").and_then(Value::as_str).unwrap_or(""),
            );
            let version = manifest
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("—")
                .to_string();
            let size_bytes = dir_size_bounded(&ext_entry.path(), 500);
            let enabled = prof_name_prefs_enabled(&ext_root, &ext_id);
            out.push(BrowserExtensionItem {
                id: format!("{browser}:{prof_name}:{ext_id}"),
                name,
                browser: browser.to_string(),
                profile: prof_name.clone(),
                version,
                description,
                enabled,
                path: ext_entry.path().to_string_lossy().into_owned(),
                size_bytes,
                managed_by_policy: false,
                install_source: "profile".into(),
            });
        }
    }
}

fn prof_name_prefs_enabled(ext_root: &Path, ext_id: &str) -> bool {
    let Some(profile_dir) = ext_root.parent() else {
        return true;
    };
    let prefs_path = profile_dir.join("Preferences");
    let Ok(raw) = std::fs::read_to_string(prefs_path) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return true;
    };
    match val
        .pointer(&format!("/extensions/settings/{ext_id}/state"))
        .and_then(Value::as_i64)
    {
        Some(1) => true,
        Some(0) => false,
        _ => true,
    }
}

/// Scans installed browser extensions across Chrome, Edge, Brave, Opera, and Firefox.
pub async fn list_browser_extensions() -> Vec<BrowserExtensionItem> {
    tokio::task::spawn_blocking(|| {
        let mut out = Vec::new();
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let l = PathBuf::from(&local);
            scan_chromium_extensions(
                "Chrome",
                &l.join("Google").join("Chrome").join("User Data"),
                &mut out,
            );
            scan_chromium_extensions(
                "Edge",
                &l.join("Microsoft").join("Edge").join("User Data"),
                &mut out,
            );
            scan_chromium_extensions(
                "Brave",
                &l.join("BraveSoftware").join("Brave-Browser").join("User Data"),
                &mut out,
            );
        }
        if let Ok(roaming) = std::env::var("APPDATA") {
            let r = PathBuf::from(&roaming);
            scan_chromium_extensions(
                "Opera",
                &r.join("Opera Software").join("Opera Stable"),
                &mut out,
            );
            scan_chromium_extensions(
                "Opera GX",
                &r.join("Opera Software").join("Opera GX Stable"),
                &mut out,
            );
            let ff_profiles = r.join("Mozilla").join("Firefox").join("Profiles");
            if let Ok(entries) = std::fs::read_dir(ff_profiles) {
                for entry in entries.flatten() {
                    let ext_json = entry.path().join("extensions.json");
                    let Ok(raw) = std::fs::read_to_string(&ext_json) else {
                        continue;
                    };
                    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
                        continue;
                    };
                    let Some(addons) = parsed.get("addons").and_then(Value::as_array) else {
                        continue;
                    };
                    let prof = entry.file_name().to_string_lossy().into_owned();
                    for addon in addons {
                        let addon_loc = addon.get("location").and_then(Value::as_str).unwrap_or("");
                        if addon_loc == "app-builtin" || addon_loc == "app-system-defaults" {
                            continue;
                        }
                        let addon_type = addon
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("extension");
                        if addon_type != "extension" {
                            continue;
                        }
                        let id = addon
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if id.is_empty() {
                            continue;
                        }
                        let loc = addon.get("defaultLocale");
                        let name = loc
                            .and_then(|l| l.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or(&id)
                            .to_string();
                        let desc = loc
                            .and_then(|l| l.get("description"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let version = addon
                            .get("version")
                            .and_then(Value::as_str)
                            .unwrap_or("—")
                            .to_string();
                        let active = addon.get("active").and_then(Value::as_bool).unwrap_or(true);
                        let path = addon
                            .get("path")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let size_bytes = if !path.is_empty() {
                            std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
                        } else {
                            0
                        };
                        out.push(BrowserExtensionItem {
                            id,
                            name,
                            browser: "Firefox".into(),
                            profile: prof.clone(),
                            version,
                            description: desc,
                            enabled: active,
                            path,
                            size_bytes,
                            managed_by_policy: addon_loc == "app-system-share" || addon_loc == "app-system-local",
                            install_source: if addon_loc.is_empty() { "profile".into() } else { addon_loc.to_string() },
                        });
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            apply_chromium_policy_and_registry_flags(&mut out);
        }
        out
    })
    .await
    .unwrap_or_default()
}

#[cfg(windows)]
fn apply_chromium_policy_and_registry_flags(items: &mut [BrowserExtensionItem]) {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut policy_set: HashSet<(String, String)> = HashSet::new();
    let mut reg_set: HashSet<(String, String)> = HashSet::new();

    for (browser_key, root, sub) in [
        ("chrome", &hklm, r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"),
        ("chrome", &hkcu, r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"),
        ("edge", &hklm, r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"),
        ("edge", &hkcu, r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"),
        ("brave", &hklm, r"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"),
        ("brave", &hkcu, r"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"),
    ] {
        for view_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let Ok(key) = root.open_subkey_with_flags(sub, KEY_READ | view_flag) else {
                continue;
            };
            for (val_name, _) in key.enum_values().flatten() {
                if let Ok(val) = key.get_value::<String, _>(&val_name) {
                    if let Some(ext_id) = val.split(';').next().map(str::trim) {
                        if !ext_id.is_empty() {
                            policy_set.insert((browser_key.to_string(), ext_id.to_ascii_lowercase()));
                        }
                    }
                }
            }
        }
    }

    // Firefox enterprise policy (`Locked` / `Install` subkeys).
    for root in [&hklm, &hkcu] {
        for view_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            for sub in [
                r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Locked",
                r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install",
            ] {
                if let Ok(key) = root.open_subkey_with_flags(sub, KEY_READ | view_flag) {
                    for (val_name, _) in key.enum_values().flatten() {
                        if let Ok(val) = key.get_value::<String, _>(&val_name) {
                            let t = val.trim().to_ascii_lowercase();
                            if !t.is_empty() {
                                policy_set.insert(("firefox".to_string(), t));
                            }
                        }
                    }
                }
            }
        }
    }

    for (browser_key, root, sub, flags) in [
        ("chrome", &hklm, r"SOFTWARE\Google\Chrome\Extensions", KEY_READ | KEY_WOW64_64KEY),
        ("chrome", &hklm, r"SOFTWARE\Google\Chrome\Extensions", KEY_READ | KEY_WOW64_32KEY),
        ("chrome", &hkcu, r"SOFTWARE\Google\Chrome\Extensions", KEY_READ | KEY_WOW64_64KEY),
        ("edge", &hklm, r"SOFTWARE\Microsoft\Edge\Extensions", KEY_READ | KEY_WOW64_64KEY),
        ("edge", &hkcu, r"SOFTWARE\Microsoft\Edge\Extensions", KEY_READ | KEY_WOW64_64KEY),
        ("brave", &hklm, r"SOFTWARE\BraveSoftware\Brave-Browser\Extensions", KEY_READ | KEY_WOW64_64KEY),
        ("brave", &hkcu, r"SOFTWARE\BraveSoftware\Brave-Browser\Extensions", KEY_READ | KEY_WOW64_64KEY),
    ] {
        let Ok(key) = root.open_subkey_with_flags(sub, flags) else {
            continue;
        };
        for ext_id in key.enum_keys().flatten() {
            reg_set.insert((browser_key.to_string(), ext_id.to_ascii_lowercase()));
        }
    }

    for item in items.iter_mut() {
        let b_low = item.browser.trim().to_ascii_lowercase();
        let ext_id = item
            .id
            .rsplit_once(':')
            .map(|(_, id)| id)
            .unwrap_or(&item.id)
            .to_ascii_lowercase();
        let key = (b_low, ext_id);
        if policy_set.contains(&key) {
            item.managed_by_policy = true;
            item.install_source = "policy".into();
        } else if reg_set.contains(&key) {
            item.install_source = "registry".into();
        }
    }
}

#[cfg(windows)]
fn is_extension_managed_by_policy_native(browser: &str, ext_id: &str) -> bool {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;

    let target_id = ext_id.trim().to_ascii_lowercase();
    if target_id.is_empty() {
        return false;
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let b_low = browser.trim().to_ascii_lowercase();
    if b_low.contains("firefox") {
        for root in [&hklm, &hkcu] {
            for view_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                for sub in [
                    r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Locked",
                    r"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install",
                ] {
                    if let Ok(key) = root.open_subkey_with_flags(sub, KEY_READ | view_flag) {
                        for (val_name, _) in key.enum_values().flatten() {
                            if let Ok(val) = key.get_value::<String, _>(&val_name) {
                                if val.trim().eq_ignore_ascii_case(&target_id) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        return false;
    }
    let policy_sub = if b_low.contains("chrome") {
        r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"
    } else if b_low.contains("edge") {
        r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"
    } else if b_low.contains("brave") {
        r"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"
    } else {
        return false;
    };
    for root in [&hklm, &hkcu] {
        for view_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            if let Ok(key) = root.open_subkey_with_flags(policy_sub, KEY_READ | view_flag) {
                for (val_name, _) in key.enum_values().flatten() {
                    if let Ok(val) = key.get_value::<String, _>(&val_name) {
                        if val
                            .split(';')
                            .next()
                            .map(|s| s.trim().eq_ignore_ascii_case(&target_id))
                            .unwrap_or(false)
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn browser_process_name(browser: &str) -> Option<&'static str> {
    match browser.trim().to_lowercase().as_str() {
        "chrome" | "google chrome" => Some("chrome.exe"),
        "edge" | "microsoft edge" => Some("msedge.exe"),
        "brave" => Some("brave.exe"),
        "opera" | "opera gx" => Some("opera.exe"),
        "firefox" | "mozilla firefox" => Some("firefox.exe"),
        _ => None,
    }
}

pub(crate) fn is_browser_running(browser: &str) -> Option<&'static str> {
    let exe_name = browser_process_name(browser)?;
    let stem = exe_name.strip_suffix(".exe").unwrap_or(exe_name);
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    let running = sys.processes().values().any(|p| {
        let n = p.name().to_string_lossy().to_lowercase();
        n == exe_name || n == stem
    });
    if running { Some(exe_name) } else { None }
}

fn is_safe_extension_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let norm = normalize_lexical(path);
    let lower = norm.to_string_lossy().to_lowercase();
    if !(lower.contains(r"\extensions\") || lower.contains("/extensions/") || lower.ends_with(".xpi")) {
        return false;
    }
    let mut allowed_roots = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        allowed_roots.push(PathBuf::from(local));
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        allowed_roots.push(PathBuf::from(roaming));
    }
    if allowed_roots.is_empty() {
        return false;
    }
    allowed_roots.iter().any(|root| is_path_confined(root, &norm))
}

pub async fn remove_browser_extension(
    ext_path: &str,
    name: &str,
    browser: &str,
    close_browser: bool,
    managed_by_policy: bool,
) -> Result<UninstallOutcome> {
    let ext_id_check = Path::new(ext_path.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.strip_suffix(".xpi").unwrap_or(s).to_string())
        .unwrap_or_default();
    #[cfg(windows)]
    let backend_policy = is_extension_managed_by_policy_native(browser, &ext_id_check);
    #[cfg(not(windows))]
    let backend_policy = false;
    if managed_by_policy || backend_policy {
        return Ok(UninstallOutcome {
            program_name: name.to_string(),
            success: false,
            bytes_freed: 0,
            leftovers_removed: 0,
            message: "Bu eklenti Grup İlkesi (ExtensionInstallForcelist) ile zorunlu kılınmış; yalnızca profil klasöründen kaldırılamaz.".into(),
            requires_reboot: false,
            exit_code: None,
            browser_running: false,
            error_kind: "policy_managed".into(),
            active_processes: Vec::new(),
        });
    }
    let trimmed = ext_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SweeperError::InvalidInput("Extension path is empty.".into()));
    }
    let path = normalize_lexical(Path::new(trimmed));
    if !is_safe_extension_path(&path)
        || has_reparse_ancestor(&path)
        || crate::windows_system::has_reparse_ancestor_or_file(&path)
        || crate::windows_system::is_path_reparse_or_offline(&path)
    {
        return Err(SweeperError::SecurityViolation(
            "Refusing to delete a path outside browser extensions directories or containing reparse points.".into(),
        ));
    }
    if let Ok(meta) = tokio::fs::symlink_metadata(&path).await {
        if meta.file_type().is_symlink() {
            return Err(SweeperError::SecurityViolation(
                "Refusing to remove symlinked extension path.".into(),
            ));
        }
    }

    #[cfg(windows)]
    if let Some(proc_exe) = is_browser_running(browser) {
        if !close_browser {
            return Ok(UninstallOutcome {
                program_name: name.to_string(),
                success: false,
                bytes_freed: 0,
                leftovers_removed: 0,
                message: format!("{browser} şu anda açık. Kilitli dosyalar ve ayarların geri yazılmasını önlemek için önce tarayıcıyı kapatın."),
                requires_reboot: false,
                exit_code: None,
                browser_running: true,
                error_kind: "browser_running".into(),
                active_processes: Vec::new(),
            });
        }
        let taskkill_bin = crate::windows_system::resolve_system32_binary("taskkill.exe");
        let mut kill_soft = tokio::process::Command::new(&taskkill_bin);
        kill_soft
            .args(["/IM", proc_exe])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(4), kill_soft.status()).await;
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        if is_browser_running(browser).is_some() {
            let mut kill_hard = tokio::process::Command::new(&taskkill_bin);
            kill_hard
                .args(["/F", "/IM", proc_exe])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .creation_flags(CREATE_NO_WINDOW);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(4), kill_hard.status()).await;
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        }
    }
    #[cfg(not(windows))]
    let _ = close_browser;

    let extension = list_browser_extensions().await.into_iter().find(|item| {
        item.path.eq_ignore_ascii_case(ext_path)
            && item.browser == browser
            && item.name == name
            && !item.managed_by_policy
    });
    let size_bytes = if path.is_dir() {
        dir_size_bounded(&path, 500)
    } else {
        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
    };
    if path.exists() {
        move_to_recycle_bin(&path).await?;
    }
    if let Some(item) = extension {
        crate::leftovers::identity::remember_extension(item);
    }
    // Best-effort cleanup of Preferences / extensions.json metadata when browser is closed.
    if is_browser_running(browser).is_none() && !ext_id_check.is_empty() {
        if let Some(ext_root) = path.parent() {
            if let Some(profile_dir) = ext_root.parent() {
                let prefs = profile_dir.join("Preferences");
                if is_safe_profile_json_target(&prefs) {
                    if let Ok(raw) = tokio::fs::read_to_string(&prefs).await {
                        if let Ok(mut json) = serde_json::from_str::<Value>(&raw) {
                            if let Some(settings) = json
                                .pointer_mut("/extensions/settings")
                                .and_then(Value::as_object_mut)
                            {
                                if settings.remove(&ext_id_check).is_some() {
                                    write_safe_profile_json(&prefs, &json).await;
                                }
                            }
                        }
                    }
                }
                let ff_ext = profile_dir.join("extensions.json");
                if is_safe_profile_json_target(&ff_ext) {
                    if let Ok(raw) = tokio::fs::read_to_string(&ff_ext).await {
                        if let Ok(mut json) = serde_json::from_str::<Value>(&raw) {
                            if let Some(addons) = json.get_mut("addons").and_then(Value::as_array_mut) {
                                let before = addons.len();
                                addons.retain(|a| {
                                    a.get("id")
                                        .and_then(Value::as_str)
                                        .map(|id| !id.eq_ignore_ascii_case(&ext_id_check))
                                        .unwrap_or(true)
                                });
                                if addons.len() != before {
                                    write_safe_profile_json(&ff_ext, &json).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = append_uninstall_history(UninstallHistoryEntry {
        id: random_id("uninst"),
        program_name: format!("{name} ({browser})"),
        publisher: browser.to_string(),
        version: "—".into(),
        mode: "extension".into(),
        bytes_freed: size_bytes,
        leftovers_removed: 1,
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        duration_ms: 120,
        success: true,
    })
    .await;

    Ok(UninstallOutcome {
        program_name: name.to_string(),
        success: true,
        bytes_freed: size_bytes,
        leftovers_removed: 1,
        message: "Tarayıcı eklentisi kaldırıldı.".into(),
        requires_reboot: false,
        exit_code: Some(0),
        browser_running: false,
        error_kind: String::new(),
        active_processes: Vec::new(),
    })
}

fn is_safe_profile_json_target(target: &Path) -> bool {
    if crate::windows_system::has_reparse_ancestor_or_file(target) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    crate::windows_system::file_link_count(target).is_some_and(|n| n <= 1)
}

async fn write_safe_profile_json(target: &Path, json: &Value) {
    if !is_safe_profile_json_target(target) {
        return;
    }
    let Ok(serialized) = serde_json::to_vec(json) else {
        return;
    };
    let target_owned = target.to_path_buf();
    let write_res = tokio::task::spawn_blocking(move || -> std::io::Result<PathBuf> {
        use std::io::Write;
        if !is_safe_profile_json_target(&target_owned) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Profil dosyası reparse veya hardlink kontrolünden geçemedi.",
            ));
        }
        let (tmp_path, mut file) =
            crate::windows_system::create_exclusive_temp_file(&target_owned, "tmp.json")?;
        if let Err(err) = file.write_all(&serialized).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(tmp_path)
    })
    .await;

    if let Ok(Ok(tmp_path)) = write_res {
        if rename_atomic_windows_safe(&tmp_path, target).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
    }
}

/// Normalizes a Windows path lexically, strips trailing dots/spaces from each path segment
/// (which Win32 silently strips, e.g. `C:\Windows.\System32`), and lowercases the result.
fn normalize_windows_segments_lower(path: &Path) -> String {
    let norm = normalize_lexical(path);
    let raw = norm.to_string_lossy().replace('/', "\\");
    let trimmed = raw.trim_end_matches('\\');
    let is_unc = trimmed.starts_with(r"\\");
    let body = if is_unc {
        trimmed.trim_start_matches('\\')
    } else {
        trimmed
    };
    let mut cleaned = Vec::new();
    for (idx, seg) in body.split('\\').enumerate() {
        if idx == 0 && !is_unc && seg.ends_with(':') {
            cleaned.push(seg.to_lowercase());
        } else {
            let s = seg.trim_end_matches(['.', ' ']).to_lowercase();
            cleaned.push(s);
        }
    }
    if is_unc {
        format!(r"\\{}", cleaned.join(r"\"))
    } else {
        cleaned.join(r"\")
    }
}

/// Returns `true` if `path` or any of its ancestor directories (below drive/UNC root) is a
/// symlink, NTFS junction/reparse point, or offline cloud placeholder.
pub fn has_reparse_ancestor(path: &Path) -> bool {
    for anc in path.ancestors() {
        let s = anc.to_string_lossy();
        let trimmed = s.trim_end_matches(['\\', '/']);
        if trimmed.is_empty() || trimmed.len() <= 2 {
            break;
        }
        // Skip bare UNC roots (`\\server` or `\\server\share`) and verbatim UNC roots (`\\?\UNC\server\share`).
        if let Some(rest) = trimmed
            .get(..8)
            .filter(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"))
            .and_then(|_| trimmed.get(8..))
        {
            if rest.split(['\\', '/']).filter(|seg| !seg.is_empty()).count() <= 2 {
                break;
            }
        } else if let Some(rest) = trimmed.strip_prefix(r"\\") {
            if !rest.starts_with(r"?\")
                && rest.split(['\\', '/']).filter(|seg| !seg.is_empty()).count() <= 2
            {
                break;
            }
        } else if let Some(rest) = trimmed.strip_prefix("//") {
            if rest.split('/').filter(|seg| !seg.is_empty()).count() <= 2 {
                break;
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
        if crate::windows_system::is_path_reparse_or_offline(anc) {
            return true;
        }
    }
    false
}

/// Extracts the relative path tail after a drive prefix (`X:\`) or UNC share (`\\server\share\`).
/// Returns `None` for unsafe loopback/admin UNC shares (`\\127.0.0.1\...`, `\\localhost\...`, `C$`, etc.)
/// or bare drive/share roots.
fn extract_safe_windows_tail(lower: &str) -> Option<&str> {
    if lower.starts_with(r"\\.\") || lower.starts_with(r"\\?\") {
        return None;
    }
    if let Some(unc_rest) = lower.strip_prefix(r"\\") {
        let mut parts = unc_rest.splitn(3, '\\');
        let server = parts.next()?.trim();
        let share = parts.next()?.trim();
        let tail = parts.next().unwrap_or("").trim_end_matches('\\');
        if server.is_empty()
            || share.is_empty()
            || server.eq_ignore_ascii_case("localhost")
            || matches!(server, "127.0.0.1" | "::1" | "[::1]")
            || server.ends_with(".ipv6-literal.net")
            || share.ends_with('$')
            || tail.is_empty()
        {
            return None;
        }
        return Some(tail);
    }
    let bytes = lower.as_bytes();
    if bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return lower.get(3..).filter(|t| !t.is_empty());
    }
    None
}

/// Returns `true` if `path` targets a critical Windows profile hive or boot/page file
/// (`NTUSER.DAT`, `UsrClass.dat`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`, `bootmgr`).
pub fn is_critical_profile_or_boot_file(path: &Path) -> bool {
    let lower = normalize_windows_segments_lower(path);
    let fname = lower
        .rsplit('\\')
        .next()
        .unwrap_or("")
        .trim_end_matches(['.', ' ']);
    matches!(
        fname,
        "ntuser.dat" | "usrclass.dat" | "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "bootmgr" | "bootnxt"
    ) || fname.starts_with("ntuser.dat.")
        || fname.starts_with("usrclass.dat.")
}

/// Verifies that a directory path is safe to delete during a forced uninstall.
/// Rejects relative paths, drive roots, UNC/network drives, Windows system directories,
/// Common Files, Public/Default user roots, OneDrive personal folders, and top-level roots.
pub fn is_safe_force_uninstall_dir(path: &Path) -> bool {
    if !path.is_absolute() || crate::windows_system::is_unc_or_network_path(path) {
        return false;
    }
    let lower = normalize_windows_segments_lower(path);

    // Reject drive roots (e.g. "c:" or "c:\") and shallow paths.
    if lower.len() <= 3 {
        return false;
    }

    // Refuse anything inside Windows system directories or unsafe UNC/admin shares.
    let Some(tail) = extract_safe_windows_tail(&lower) else {
        return false;
    };
    if matches!(
        tail,
        "windows"
            | "program files"
            | "program files (x86)"
            | "program files\\common files"
            | "program files (x86)\\common files"
            | "program files\\windowsapps"
            | "programdata"
            | "programdata\\microsoft"
            | "programdata\\package cache"
            | "users"
            | "users\\public"
            | "users\\public\\desktop"
            | "users\\public\\documents"
            | "users\\public\\downloads"
            | "users\\public\\pictures"
            | "users\\public\\videos"
            | "users\\public\\music"
            | "users\\public\\accountpictures"
            | "users\\public\\libraries"
            | "users\\default"
            | "recovery"
            | "$recycle.bin"
            | "system volume information"
            | "perflogs"
    ) || tail.starts_with("windows\\")
        || tail.starts_with("program files\\windowsapps\\")
        || tail.starts_with("program files\\common files\\microsoft shared\\")
        || tail.starts_with("program files (x86)\\common files\\microsoft shared\\")
        || tail.starts_with("program files\\common files\\system\\")
        || tail.starts_with("programdata\\microsoft\\")
        || tail.starts_with("users\\default\\")
        || tail.starts_with("$recycle.bin\\")
        || tail.starts_with("system volume information\\")
    {
        return false;
    }
    // Block any direct root child under `Users\Public\` (e.g. `Users\Public\Desktop`).
    if let Some(sub) = tail.strip_prefix("users\\public\\") {
        if !sub.contains('\\') {
            return false;
        }
    }
    // Block `Users\<name>\OneDrive*` roots and their top-level personal library folders.
    if let Some(user_rest) = tail.strip_prefix("users\\") {
        let parts: Vec<&str> = user_rest.split('\\').collect();
        if parts.len() >= 2 && parts[1].starts_with("onedrive") {
            if parts.len() == 2 {
                return false;
            }
            if parts.len() == 3
                && matches!(
                    parts[2],
                    "desktop" | "documents" | "pictures" | "downloads" | "videos" | "music"
                )
            {
                return false;
            }
        }
    }
    if let Ok(win_dir) = std::env::var("SystemRoot").or_else(|_| std::env::var("WINDIR")) {
        let win_norm = normalize_lexical(Path::new(&win_dir))
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if !win_norm.is_empty()
            && (lower == win_norm || lower.starts_with(&format!(r"{win_norm}\")))
        {
            return false;
        }
    }

    for env_key in [
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "OneDrive",
        "OneDriveConsumer",
        "OneDriveCommercial",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let env_norm = normalize_lexical(Path::new(&val))
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase();
            if !env_norm.is_empty() {
                if lower == env_norm {
                    return false;
                }
                if env_key == "USERPROFILE"
                    || env_key == "OneDrive"
                    || env_key == "OneDriveConsumer"
                    || env_key == "OneDriveCommercial"
                {
                    let subs: &[&str] = if env_key == "USERPROFILE" {
                        &[
                            "desktop",
                            "documents",
                            "downloads",
                            "pictures",
                            "videos",
                            "music",
                            "appdata",
                            "appdata\\local",
                            "appdata\\roaming",
                            "appdata\\locallow",
                            "onedrive",
                            "onedrive\\desktop",
                            "onedrive\\documents",
                            "onedrive\\pictures",
                        ]
                    } else {
                        &["desktop", "documents", "pictures", "downloads", "videos", "music"]
                    };
                    for sub in subs {
                        if lower == format!(r"{env_norm}\{sub}") {
                            return false;
                        }
                    }
                }
                if env_key == "LOCALAPPDATA" {
                    if lower == format!(r"{env_norm}\programs")
                        || lower == format!(r"{env_norm}\microsoft\windowsapps")
                    {
                        return false;
                    }
                    if let Some(parent) = Path::new(&env_norm).parent() {
                        let parent_str = parent.to_string_lossy().trim_end_matches('\\').to_lowercase();
                        if !parent_str.is_empty() && lower == format!(r"{parent_str}\locallow") {
                            return false;
                        }
                    }
                }
            }
        }
    }

    true
}

/// Verifies that a single file path is safe to delete/recycle/shred.
/// Rejects relative paths, drive/share roots, UNC/network drives, critical profile/boot
/// files (`NTUSER.DAT`, `UsrClass.dat`, `pagefile.sys`, `hiberfil.sys`, `bootmgr`),
/// and any file residing inside protected Windows/system directories.
pub fn is_safe_target_file_path(path: &Path) -> bool {
    if !path.is_absolute() || crate::windows_system::is_unc_or_network_path(path) {
        return false;
    }
    if is_critical_profile_or_boot_file(path) {
        return false;
    }
    let lower = normalize_windows_segments_lower(path);
    let Some(tail) = extract_safe_windows_tail(&lower) else {
        return false;
    };
    // Reject files directly inside drive/share roots (e.g. `C:\pagefile.sys`).
    if !tail.contains('\\') {
        return false;
    }
    if tail.starts_with("windows\\")
        || tail.starts_with("program files\\")
        || tail.starts_with("program files (x86)\\")
        || tail.starts_with("programdata\\microsoft\\")
        || tail.starts_with("programdata\\package cache\\")
        || tail.starts_with("users\\default\\")
        || tail.starts_with("recovery\\")
        || tail.starts_with("$recycle.bin\\")
        || tail.starts_with("system volume information\\")
    {
        return false;
    }
    if let Ok(win_dir) = std::env::var("SystemRoot").or_else(|_| std::env::var("WINDIR")) {
        let win_norm = normalize_lexical(Path::new(&win_dir))
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if !win_norm.is_empty()
            && (lower == win_norm || lower.starts_with(&format!(r"{win_norm}\")))
        {
            return false;
        }
    }
    true
}

/// Combines system-path safety with shared launcher protection for forced uninstalls.
pub fn can_force_delete_install_dir(path: &Path, target_name: &str, target_id: &str) -> bool {
    is_safe_force_uninstall_dir(path) && !is_protected_launcher_path(path, target_name, target_id)
}

#[cfg(windows)]
fn uninstall_registry_key_exists(program_id: &str) -> bool {
    let raw_key_id = program_id.trim();
    let safe_key_id = !raw_key_id.is_empty()
        && !raw_key_id.contains('\\')
        && !raw_key_id.contains('/')
        && !raw_key_id.contains('*')
        && !raw_key_id.contains('?')
        && !raw_key_id.contains("..");
    if !safe_key_id {
        return false;
    }
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let sub = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{raw_key_id}");
    hkcu.open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
        .is_ok()
        || hklm
            .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
            .is_ok()
        || hklm
            .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_32KEY)
            .is_ok()
}

#[cfg(windows)]
async fn verify_program_still_installed(
    program_id: &str,
    exe_path: Option<&str>,
    install_location: Option<&str>,
    loc_existed_before: bool,
    key_existed_before: bool,
) -> bool {
    if key_existed_before {
        if uninstall_registry_key_exists(program_id) {
            return true;
        }
        // Only treat missing InstallLocation as extra confirmation when it actually existed before.
        if loc_existed_before {
            if let Some(loc) = install_location {
                let loc_trimmed = loc.trim();
                if !loc_trimmed.is_empty() && !Path::new(loc_trimmed).exists() {
                    return false;
                }
            }
        }
        return false;
    }

    if loc_existed_before {
        if let Some(loc) = install_location {
            let loc_trimmed = loc.trim();
            if !loc_trimmed.is_empty() && !Path::new(loc_trimmed).exists() {
                return false;
            }
        }
    }

    if let Some(exe) = exe_path {
        let trimmed = exe.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !lower.contains("msiexec") && !lower.contains("rundll32") && (trimmed.contains('\\') || trimmed.contains('/')) {
            return Path::new(trimmed).exists();
        }
    }
    true
}

#[cfg(windows)]
fn shell_execute_ex_open(target: &str, working_dir: Option<&Path>) -> bool {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut c_void,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut c_void,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: *mut c_void,
        h_process: *mut c_void,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SW_SHOWNORMAL: i32 = 1;

    let op: Vec<u16> = std::ffi::OsStr::new("open")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let file: Vec<u16> = std::ffi::OsStr::new(target)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_wide: Option<Vec<u16>> = working_dir.map(|d| {
        d.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    let mut sei = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOASYNC,
        hwnd: std::ptr::null_mut(),
        lp_verb: op.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: std::ptr::null(),
        lp_directory: dir_wide.as_ref().map(|v| v.as_ptr()).unwrap_or(std::ptr::null()),
        n_show: SW_SHOWNORMAL,
        h_inst_app: std::ptr::null_mut(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: std::ptr::null_mut(),
        h_process: std::ptr::null_mut(),
    };

    let _com = crate::windows_system::ComStaGuard::enter();
    unsafe { ShellExecuteExW(&mut sei) != 0 }
}

#[cfg(windows)]
async fn shell_execute_ex_open_async(target: String, working_dir: Option<PathBuf>) -> bool {
    tokio::task::spawn_blocking(move || shell_execute_ex_open(&target, working_dir.as_deref()))
        .await
        .unwrap_or(false)
}

#[cfg(windows)]
async fn wait_until_uninstalled(
    program_id: &str,
    exe_path: Option<&str>,
    install_location: Option<&str>,
    loc_existed_before: bool,
    key_existed_before: bool,
    max_wait: std::time::Duration,
) -> bool {
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        if !verify_program_still_installed(
            program_id,
            exe_path,
            install_location,
            loc_existed_before,
            key_existed_before,
        )
        .await
        {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[cfg(windows)]
async fn launch_elevated_uninstaller(
    program_name: &str,
    exe: &str,
    args: &[String],
    working_dir: Option<&Path>,
) -> std::result::Result<(Option<u32>, Option<i32>), crate::windows_system::ElevatedLaunchError> {
    let exe_path = PathBuf::from(exe);
    let args_owned = args.to_vec();
    let wd_owned = working_dir.map(Path::to_path_buf);
    let res = tokio::task::spawn_blocking(move || {
        crate::windows_system::run_elevated_process(
            &exe_path,
            &args_owned,
            wd_owned.as_deref(),
            1_800_000,
        )
    })
    .await;

    match res {
        Ok(Ok(code)) => Ok((None, Some(code))),
        Ok(Err(crate::windows_system::ElevatedLaunchError::Cancelled)) => {
            crate::windows_system::log_local_error(
                "uninstaller",
                &format!("Elevated UAC prompt cancelled by user for {program_name} ({exe})"),
            );
            Err(crate::windows_system::ElevatedLaunchError::Cancelled)
        }
        Ok(Err(crate::windows_system::ElevatedLaunchError::Timeout)) => {
            crate::windows_system::log_local_error(
                "uninstaller",
                &format!("Elevated uninstaller still running after 1800s for {program_name} ({exe})"),
            );
            Err(crate::windows_system::ElevatedLaunchError::Timeout)
        }
        Ok(Err(crate::windows_system::ElevatedLaunchError::Failed(msg))) => {
            crate::windows_system::log_local_error(
                "uninstaller",
                &format!("Elevated launch error for {program_name} ({exe}): {msg}"),
            );
            Err(crate::windows_system::ElevatedLaunchError::Failed(msg))
        }
        Err(join_err) => Err(crate::windows_system::ElevatedLaunchError::Failed(
            join_err.to_string(),
        )),
    }
}

/// Detects running processes whose executable resides strictly inside `install_location`.
pub fn find_running_processes_in_dir(install_location: &str) -> Vec<RunningProcessInfo> {
    let loc_trimmed = install_location.trim().trim_end_matches(['\\', '/']);
    if loc_trimmed.len() <= 3 {
        return Vec::new();
    }
    let dir_path = Path::new(loc_trimmed);
    if !dir_path.is_dir() {
        return Vec::new();
    }
    let norm_root = normalize_lexical(dir_path)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if norm_root.len() <= 3 {
        return Vec::new();
    }
    let prefix = format!("{norm_root}\\");
    let self_pid = std::process::id();

    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );
    let mut out = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == self_pid {
            continue;
        }
        let Some(exe) = proc_info.exe() else {
            continue;
        };
        let exe_norm = exe
            .to_string_lossy()
            .replace('/', "\\")
            .to_lowercase();
        if exe_norm.starts_with(&prefix) {
            out.push(RunningProcessInfo {
                pid: pid_u32,
                name: proc_info.name().to_string_lossy().into_owned(),
                exe_path: exe.to_string_lossy().into_owned(),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Validates that a Windows service `ImagePath` belongs strictly to a third-party app's
/// `install_location` and never targets Windows/Microsoft system paths.
pub fn is_safe_third_party_service_image(image_path: &str, install_location: &str) -> bool {
    let img_expanded = expand_windows_env_vars(image_path.trim());
    let loc_trimmed = install_location.trim().trim_end_matches(['\\', '/']);
    if img_expanded.is_empty() || loc_trimmed.len() <= 3 {
        return false;
    }
    let exe_str = parse_uninstall_command(&img_expanded)
        .map(|(e, _)| e)
        .unwrap_or_else(|| img_expanded.trim_matches('"').to_string());
    let exe_low = exe_str.replace('/', "\\").to_lowercase();
    if exe_low.contains(r"\windows\system32\")
        || exe_low.contains(r"\windows\syswow64\")
        || exe_low.contains("svchost.exe")
        || exe_low.starts_with(r"c:\windows\")
        || exe_low.contains(r"\microsoft\")
    {
        return false;
    }
    let loc_norm = normalize_lexical(Path::new(loc_trimmed))
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if loc_norm.len() <= 3 {
        return false;
    }
    exe_low.starts_with(&format!("{loc_norm}\\"))
}

#[cfg(windows)]
async fn stop_processes_gracefully(pids: &[u32]) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let self_pid = std::process::id();
    let targets: Vec<u32> = pids.iter().copied().filter(|&p| p != self_pid && p > 4).collect();
    let taskkill_bin = crate::windows_system::resolve_system32_binary("taskkill.exe");
    for pid in &targets {
        let mut cmd = tokio::process::Command::new(&taskkill_bin);
        cmd.args(["/PID", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), cmd.status()).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    let mut stopped = 0usize;
    for pid in &targets {
        let spid = sysinfo::Pid::from_u32(*pid);
        if sys.process(spid).is_none() {
            stopped += 1;
            continue;
        }
        let mut kill_cmd = tokio::process::Command::new(&taskkill_bin);
        kill_cmd
            .args(["/F", "/PID", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        if matches!(
            tokio::time::timeout(std::time::Duration::from_secs(3), kill_cmd.status()).await,
            Ok(Ok(s)) if s.success()
        ) {
            stopped += 1;
        }
    }
    stopped
}

#[cfg(windows)]
async fn stop_and_optionally_delete_app_services(
    install_location: &str,
    delete_service: bool,
) -> Vec<String> {
    let loc_trimmed = install_location.trim().to_string();
    if loc_trimmed.len() <= 3 {
        return Vec::new();
    }
    let matched_names = tokio::task::spawn_blocking(move || {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let Ok(svc_root) =
            hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
        else {
            return Vec::new();
        };
        let names: Vec<String> = svc_root.enum_keys().flatten().collect();
        names
            .into_par_iter()
            .filter_map(|name| {
                if name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
                {
                    return None;
                }
                let hklm_t = RegKey::predef(HKEY_LOCAL_MACHINE);
                let sk = hklm_t
                    .open_subkey_with_flags(
                        format!(r"SYSTEM\CurrentControlSet\Services\{name}"),
                        KEY_READ,
                    )
                    .ok()?;
                let img: String = sk.get_value("ImagePath").ok()?;
                if is_safe_third_party_service_image(&img, &loc_trimmed) {
                    Some(name)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();

    let sc_bin = crate::windows_system::resolve_system32_binary("sc.exe");
    let mut handled = Vec::new();
    for name in matched_names {
        let mut stop = tokio::process::Command::new(&sc_bin);
        stop.args(["stop", &name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(6), stop.status()).await;
        if delete_service {
            let mut del = tokio::process::Command::new(&sc_bin);
            del.args(["delete", &name])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .creation_flags(CREATE_NO_WINDOW);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(6), del.status()).await;
        }
        handled.push(name);
    }
    handled
}

/// Checks whether an active Windows Installer execution session is holding `Global\_MSIExecute`.
/// Avoids false 30s waits caused by an idle `msiserver` (`msiexec.exe /V`) service.
#[cfg(windows)]
fn is_msi_execute_mutex_active() -> bool {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const SYNCHRONIZE: u32 = 0x0010_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenMutexW(dw_desired_access: u32, b_inherit_handle: i32, lp_name: *const u16) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    const ERROR_ACCESS_DENIED: u32 = 5;

    let name: Vec<u16> = std::ffi::OsStr::new(r"Global\_MSIExecute")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let h = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
        if !h.is_null() {
            let _ = CloseHandle(h);
            true
        } else {
            GetLastError() == ERROR_ACCESS_DENIED
        }
    }
}

/// Waits until any active Windows Installer session finishes before starting
/// the next MSI item in a batch uninstall queue (prevents exit code `1618` collisions).
#[cfg(windows)]
pub async fn wait_for_msiexec_idle_cancellable(
    max_wait: std::time::Duration,
    cancel_flag: Option<Arc<AtomicBool>>,
) {
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        if cancel_flag
            .as_ref()
            .map(|f| f.load(Ordering::SeqCst))
            .unwrap_or(false)
        {
            break;
        }
        if !is_msi_execute_mutex_active() || std::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

/// Waits until any active Windows Installer session finishes.
#[cfg(windows)]
pub async fn wait_for_msiexec_idle(max_wait: std::time::Duration) {
    wait_for_msiexec_idle_cancellable(max_wait, None).await;
}

/// Validates an Uninstall registry subkey identifier against NUL truncation,
/// control characters, wildcards, and path traversal sequences.
pub fn is_valid_uninstall_key_id(raw_key_id: &str) -> bool {
    if raw_key_id.contains('\0') || raw_key_id.chars().any(|c| c.is_control()) {
        return false;
    }
    let trimmed = raw_key_id.trim();
    !trimmed.is_empty()
        && !trimmed.contains('\\')
        && !trimmed.contains('/')
        && !trimmed.contains('*')
        && !trimmed.contains('?')
        && !trimmed.contains("..")
}

/// Validates `.bat`/`.cmd` uninstaller argument tails against shell control operators
/// outside double quotes and variable expansion tokens (`%`, `!`, `\r`, `\n`, `\0`).
pub fn validate_bat_cmd_tail(raw_tail: &str) -> std::result::Result<String, &'static str> {
    if raw_tail.contains('\0') || raw_tail.contains('\r') || raw_tail.contains('\n') {
        return Err("Kontrol veya satır sonu karakteri reddedildi.");
    }
    if raw_tail.contains('%') || raw_tail.contains('!') {
        return Err("Ortam değişkeni genişletme operatörleri (% veya !) reddedildi.");
    }
    let mut in_quotes = false;
    for ch in raw_tail.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && matches!(ch, '&' | '|' | '>' | '<' | '^') {
            return Err("Tırnak dışı kabuk kontrol operatörü reddedildi.");
        }
    }
    if in_quotes {
        return Err("Kapatılmamış çift tırnak reddedildi.");
    }
    Ok(raw_tail.trim().to_string())
}

/// Decides whether `remove_uninstall_registry_key` may proceed given a key ID and backup keys list.
pub fn can_proceed_with_uninstall_key_removal(raw_key_id: &str, backup_keys: &[String]) -> bool {
    is_valid_uninstall_key_id(raw_key_id) && !backup_keys.is_empty()
}

#[cfg(windows)]
fn delete_uninstall_key_exact_view(registry_view: &str, key_id: &str) -> bool {
    if !is_valid_uninstall_key_id(key_id) {
        return false;
    }
    let key_id = key_id.trim();
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    type Hkey = *mut c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001u32 as usize as Hkey;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002u32 as usize as Hkey;
    const DELETE: u32 = 0x0001_0000;
    const KEY_READ_WRITE: u32 = 0x0002_0019 | 0x0002_0006;
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const KEY_WOW64_32KEY: u32 = 0x0200;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegDeleteTreeW(hkey: Hkey, lp_sub_key: *const u16) -> i32;
        fn RegDeleteKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            sam_desired: u32,
            reserved: u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    let delete_one = |root: Hkey, wow_flag: u32| -> bool {
        let parent_w: Vec<u16> = std::ffi::OsStr::new(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let child_w: Vec<u16> = std::ffi::OsStr::new(key_id)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut h_parent: Hkey = std::ptr::null_mut();
        let open_rc = unsafe {
            RegOpenKeyExW(
                root,
                parent_w.as_ptr(),
                0,
                KEY_READ_WRITE | DELETE | wow_flag,
                &mut h_parent,
            )
        };
        if open_rc != 0 || h_parent.is_null() {
            return false;
        }
        let tree_rc = unsafe { RegDeleteTreeW(h_parent, child_w.as_ptr()) };
        if tree_rc == 0 {
            unsafe {
                RegCloseKey(h_parent);
            }
            return true;
        }
        let del_rc = unsafe { RegDeleteKeyExW(h_parent, child_w.as_ptr(), wow_flag, 0) };
        unsafe {
            RegCloseKey(h_parent);
        }
        del_rc == 0
    };

    match registry_view {
        "hklm_64" => delete_one(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        "hklm_32" => delete_one(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
        "hkcu_64" => delete_one(HKEY_CURRENT_USER, KEY_WOW64_64KEY),
        "hkcu_32" => delete_one(HKEY_CURRENT_USER, KEY_WOW64_32KEY),
        _ => {
            let a = delete_one(HKEY_CURRENT_USER, KEY_WOW64_64KEY);
            let b = delete_one(HKEY_CURRENT_USER, KEY_WOW64_32KEY);
            let c = delete_one(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY);
            let d = delete_one(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY);
            a || b || c || d
        }
    }
}

#[cfg(windows)]
fn uninstall_backup_key_still_exists(key_path: &str, registry_view: &str) -> bool {
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;
    let Some(norm) = crate::backup::normalize_reg_exe_key(key_path) else {
        return false;
    };
    let upper = norm.to_ascii_uppercase();
    let (hive, sub) = if upper.starts_with(r"HKCU\") {
        (HKEY_CURRENT_USER, norm.get(5..).unwrap_or(""))
    } else if upper.starts_with(r"HKLM\") {
        (HKEY_LOCAL_MACHINE, norm.get(5..).unwrap_or(""))
    } else {
        return false;
    };
    if sub.is_empty() {
        return false;
    }
    let wow_flag = if sub.to_ascii_lowercase().contains("wow6432node") || registry_view == "hklm_32" || registry_view == "hkcu_32" {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    };
    RegKey::predef(hive)
        .open_subkey_with_flags(sub, KEY_READ | wow_flag)
        .is_ok()
}

#[cfg(windows)]
fn format_ps_registry_b64_expr(key_path: &str) -> Option<String> {
    use base64::Engine as _;
    let norm = crate::backup::normalize_reg_exe_key(key_path)?;
    let upper = norm.to_ascii_uppercase();
    let ps_path = if upper.starts_with(r"HKCU\") {
        format!(r"HKCU:\{}", norm.get(5..)?)
    } else if upper.starts_with(r"HKLM\") {
        format!(r"HKLM:\{}", norm.get(5..)?)
    } else {
        return None;
    };
    let b64 = base64::engine::general_purpose::STANDARD.encode(ps_path.as_bytes());
    Some(format!(
        "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))"
    ))
}

#[cfg(windows)]
pub async fn remove_uninstall_registry_key(
    program_id: &str,
    registry_view: &str,
    registry_path: &str,
) -> bool {
    if !is_valid_uninstall_key_id(program_id) {
        return false;
    }
    let raw_key_id = program_id.trim();

    // Derive target registry key paths for backup even when `registry_path` is empty.
    let backup_keys: Vec<String> = if !registry_path.trim().is_empty() {
        let mut v = Vec::new();
        if let Some(norm) = crate::backup::normalize_reg_exe_key(registry_path.trim()) {
            v.push(norm);
        }
        v
    } else {
        let mut derived = Vec::new();
        match registry_view {
            "hklm_64" => derived.push(format!(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{raw_key_id}"
            )),
            "hklm_32" => derived.push(format!(
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{raw_key_id}"
            )),
            "hkcu_64" | "hkcu_32" => derived.push(format!(
                r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{raw_key_id}"
            )),
            _ => {
                use winreg::enums::{
                    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
                    KEY_WOW64_64KEY,
                };
                use winreg::RegKey;
                let sub = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{raw_key_id}");
                if RegKey::predef(HKEY_CURRENT_USER)
                    .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                    .is_ok()
                {
                    derived.push(format!(r"HKCU\{sub}"));
                }
                if RegKey::predef(HKEY_LOCAL_MACHINE)
                    .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_64KEY)
                    .is_ok()
                {
                    derived.push(format!(r"HKLM\{sub}"));
                }
                if RegKey::predef(HKEY_LOCAL_MACHINE)
                    .open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_32KEY)
                    .is_ok()
                {
                    derived.push(format!(
                        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{raw_key_id}"
                    ));
                }
            }
        }
        derived
    };

    // Never delete any uninstall key if we have no validated backup target keys.
    if !can_proceed_with_uninstall_key_removal(raw_key_id, &backup_keys) {
        return false;
    }

    // Take targeted `.reg` backup before deleting the Uninstall key; abort strictly on failure.
    if let Err(e) = crate::backup::export_registry_keys_snapshot(
        Some(format!("Kaldırma Anahtarı Yedeği: {raw_key_id}")),
        &backup_keys,
    )
    .await
    {
        crate::windows_system::log_local_error(
            "uninstaller",
            &format!(
                "Aborted uninstall registry key removal because .reg backup failed | keys={backup_keys:?} | err={e}"
            ),
        );
        return false;
    }

    let key_owned = raw_key_id.to_string();
    let view_owned = registry_view.to_string();
    let _ = tokio::task::spawn_blocking(move || delete_uninstall_key_exact_view(&view_owned, &key_owned))
        .await
        .unwrap_or(false);

    // Check which backed-up target keys still exist after native deletion.
    let mut still_present: Vec<String> = backup_keys
        .iter()
        .filter(|k| uninstall_backup_key_still_exists(k, registry_view))
        .cloned()
        .collect();

    if !still_present.is_empty() {
        // Scoped PowerShell fallback strictly limited to keys that were successfully backed up.
        let ps_paths: Vec<String> = still_present
            .iter()
            .filter_map(|k| format_ps_registry_b64_expr(k))
            .collect();
        if !ps_paths.is_empty() {
            let joined = ps_paths.join(",");
            let ps = format!(
                "$OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Remove-Item -LiteralPath @({joined}) -Recurse -Force -ErrorAction Stop"
            );
            let ps_bin = crate::windows_system::resolve_system32_binary("powershell.exe");
            let mut cmd = tokio::process::Command::new(ps_bin);
            cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .creation_flags(CREATE_NO_WINDOW);
            let ps_out = tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output()).await;
            let ps_ok = matches!(&ps_out, Ok(Ok(o)) if o.status.success());
            if !ps_ok {
                let err_txt = match &ps_out {
                    Ok(Ok(o)) => String::from_utf8_lossy(&o.stderr).to_string(),
                    _ => String::new(),
                };
                crate::windows_system::log_local_error(
                    "uninstaller",
                    &format!("Scoped PS registry delete failed | keys={still_present:?} | err={err_txt}"),
                );
            }
        }

        // Re-verify actual registry state after fallback; never fake success.
        still_present = backup_keys
            .iter()
            .filter(|k| uninstall_backup_key_still_exists(k, registry_view))
            .cloned()
            .collect();
    }

    still_present.is_empty()
}

#[cfg(windows)]
async fn run_uninstaller_once(
    program: &InstalledProgram,
    exe: &str,
    args: &[String],
    raw_tail: &str,
    _expanded_uninst: &str,
    working_dir: Option<&Path>,
    cancel_flag: Option<&Arc<AtomicBool>>,
) -> std::result::Result<(Option<u32>, Option<i32>), String> {
    let exe_lower = exe.to_lowercase();
    let file_name = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let is_bat_cmd = exe_lower.ends_with(".bat") || exe_lower.ends_with(".cmd");
    let is_ps1 = exe_lower.ends_with(".ps1");
    let is_vbs = exe_lower.ends_with(".vbs");
    let is_msi = exe_lower.ends_with(".msi");
    let is_msc = exe_lower.ends_with(".msc");
    let is_rundll32 = file_name == "rundll32.exe" || file_name == "rundll32";
    let is_cmd_host = file_name == "cmd.exe" || file_name == "cmd";

    // Build concrete host executable + arguments upfront so 740 UAC elevation preserves wrappers.
    let (host_exe, elevated_args, mut cmd): (String, Vec<String>, tokio::process::Command) =
        if is_bat_cmd {
            let safe_tail = validate_bat_cmd_tail(raw_tail)
                .map_err(|e| format!("Güvenlik engeli (.bat/.cmd): {e}"))?;
            let cmd_bin = resolve_system_binary_path("cmd.exe", &program.arch);
            let mut c = tokio::process::Command::new(&cmd_bin);
            c.env("SWEEPER_BAT_PATH", exe);
            let bat_arg = if safe_tail.is_empty() {
                r#"/C ""%SWEEPER_BAT_PATH%"""#.to_string()
            } else {
                format!(r#"/C ""%SWEEPER_BAT_PATH%" {safe_tail}""#)
            };
            c.raw_arg(&bat_arg).creation_flags(CREATE_NO_WINDOW);
            (exe.to_string(), args.to_vec(), c)
        } else if is_cmd_host {
            let cmd_bin = resolve_system_binary_path(exe, &program.arch);
            let mut c = tokio::process::Command::new(&cmd_bin);
            let t_trim = raw_tail.trim();
            let t_low = t_trim.to_ascii_lowercase();
            let cmd_raw_arg = if t_low.starts_with("/c ") || t_low.starts_with("/k ") {
                let flag = if t_low.starts_with("/k ") { "/K" } else { "/C" };
                let inner = t_trim.get(3..).unwrap_or("").trim();
                let safe_inner = validate_bat_cmd_tail(inner)
                    .map_err(|e| format!("Güvenlik engeli (cmd): {e}"))?;
                format!("{flag} \"{safe_inner}\"")
            } else {
                validate_bat_cmd_tail(t_trim)
                    .map_err(|e| format!("Güvenlik engeli (cmd): {e}"))?
            };
            if !cmd_raw_arg.is_empty() {
                c.raw_arg(&cmd_raw_arg);
            }
            (
                cmd_bin,
                if cmd_raw_arg.is_empty() {
                    Vec::new()
                } else {
                    vec![cmd_raw_arg]
                },
                c,
            )
        } else if is_ps1 {
            let ps_bin = resolve_system_binary_path("powershell.exe", &program.arch);
            let mut c = tokio::process::Command::new(&ps_bin);
            let mut e_args = vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-WindowStyle".to_string(),
                "Hidden".to_string(),
                "-File".to_string(),
                exe.to_string(),
            ];
            e_args.extend(args.iter().cloned());
            c.args(&e_args).creation_flags(CREATE_NO_WINDOW);
            (ps_bin, e_args, c)
        } else if is_vbs {
            let wscript = resolve_system_binary_path("wscript.exe", &program.arch);
            let mut c = tokio::process::Command::new(&wscript);
            let mut e_args = vec!["//B".to_string(), "//Nologo".to_string(), exe.to_string()];
            e_args.extend(args.iter().cloned());
            c.args(&e_args).creation_flags(CREATE_NO_WINDOW);
            (wscript, e_args, c)
        } else if is_msi {
            let msiexec = resolve_system_binary_path("msiexec.exe", &program.arch);
            let mut c = tokio::process::Command::new(&msiexec);
            let mut e_args = vec!["/X".to_string(), exe.to_string()];
            e_args.extend(args.iter().cloned());
            c.args(&e_args);
            (msiexec, e_args, c)
        } else if is_msc {
            let mmc = resolve_system_binary_path("mmc.exe", &program.arch);
            let mut c = tokio::process::Command::new(&mmc);
            let mut e_args = vec![exe.to_string()];
            e_args.extend(args.iter().cloned());
            c.args(&e_args);
            (mmc, e_args, c)
        } else if is_rundll32 {
            let mut c = tokio::process::Command::new(exe);
            let e_args = if !raw_tail.is_empty() {
                c.raw_arg(raw_tail);
                args.to_vec()
            } else {
                Vec::new()
            };
            (exe.to_string(), e_args, c)
        } else {
            let mut c = tokio::process::Command::new(exe);
            c.args(args);
            (exe.to_string(), args.to_vec(), c)
        };

    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    match cmd.spawn() {
        Ok(mut child) => {
            let root_pid = child.id();
            let start_wait = std::time::Instant::now();
            let max_total = std::time::Duration::from_secs(1800);
            let wait_res = loop {
                if let Some(flag) = cancel_flag {
                    if flag.load(Ordering::SeqCst) {
                        let _ = child.kill().await;
                        return Err("cancelled".into());
                    }
                }
                if start_wait.elapsed() >= max_total {
                    // Do not kill a live interactive uninstaller wizard mid-run; report explicit status.
                    return match child.try_wait() {
                        Ok(Some(st)) => Ok((root_pid, st.code())),
                        Ok(None) => Err("still_running".into()),
                        Err(e) => Err(e.to_string()),
                    };
                }
                match tokio::time::timeout(std::time::Duration::from_millis(200), child.wait()).await {
                    Ok(res) => break res,
                    Err(_) => continue,
                }
            };
            match wait_res {
                Ok(st) => {
                    if let Some(pid) = root_pid {
                        let remaining = max_total.saturating_sub(start_wait.elapsed());
                        let tree_cap = remaining.min(std::time::Duration::from_secs(60));
                        if !tree_cap.is_zero() {
                            wait_for_process_tree(pid, tree_cap).await;
                        }
                    }
                    Ok((root_pid, st.code()))
                }
                Err(e) => Err(e.to_string()),
            }
        }
        Err(err) if err.raw_os_error() == Some(740) => {
            let elev_start = std::time::Instant::now();
            match launch_elevated_uninstaller(&program.name, &host_exe, &elevated_args, working_dir).await {
                Ok((pid_opt, code_opt)) => {
                    if let Some(pid) = pid_opt {
                        let remaining = std::time::Duration::from_secs(1800)
                            .saturating_sub(elev_start.elapsed())
                            .min(std::time::Duration::from_secs(60));
                        if !remaining.is_zero() {
                            wait_for_process_tree(pid, remaining).await;
                        }
                    }
                    Ok((pid_opt, code_opt))
                }
                Err(crate::windows_system::ElevatedLaunchError::Cancelled) => {
                    Ok((None, Some(1223)))
                }
                Err(crate::windows_system::ElevatedLaunchError::Timeout) => {
                    Err("still_running".into())
                }
                Err(crate::windows_system::ElevatedLaunchError::Failed(msg)) => Err(msg),
            }
        }
        Err(err) => {
            if args.is_empty() && shell_execute_ex_open_async(exe.to_string(), working_dir.map(Path::to_path_buf)).await {
                Ok((None, None))
            } else {
                Err(err.to_string())
            }
        }
    }
}

/// Runs a standard, forced, or UWP uninstall with default options (`close_running = false`).
pub async fn uninstall_program(
    program: &InstalledProgram,
    mode: &str,
) -> UninstallOutcome {
    uninstall_program_cancellable_opts(program, mode, false, true, None).await
}

/// Runs a standard, forced, or UWP uninstall and records it in Uninstall History.
pub async fn uninstall_program_with_options(
    program: &InstalledProgram,
    mode: &str,
    close_running: bool,
) -> UninstallOutcome {
    uninstall_program_cancellable_opts(program, mode, close_running, true, None).await
}

/// Runs a standard, forced, or UWP uninstall with optional `AtomicBool` cancellation for
/// protocol/launcher-delegated uninstalls (e.g. `steam://uninstall/<AppID>`).
/// When `close_running` is `false`, returns `error_kind = "active_processes"` with the
/// list of active processes running from `program.install_location` instead of killing them.
pub async fn uninstall_program_cancellable(
    program: &InstalledProgram,
    mode: &str,
    close_running: bool,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> UninstallOutcome {
    uninstall_program_cancellable_opts(program, mode, close_running, true, cancel_flag).await
}

/// Derives a safe UWP `PackageFamilyName` (`<Name>_<PublisherId>`) from a `PackageFullName`.
#[cfg(windows)]
#[allow(dead_code)]
fn derive_uwp_package_family_name(package_full_name: &str) -> Option<String> {
    let parts: Vec<&str> = package_full_name.trim().split('_').collect();
    if parts.len() < 5 {
        return None;
    }
    let name = parts.first()?.trim();
    let pub_id = parts.last()?.trim();
    if name.is_empty()
        || pub_id.is_empty()
        || name.contains('\\')
        || name.contains('/')
        || name.contains("..")
        || pub_id.contains('\\')
        || pub_id.contains('/')
        || pub_id.contains("..")
    {
        return None;
    }
    Some(format!("{name}_{pub_id}"))
}

/// Verifies that a force-uninstall target has a captured local identity and uniquely
/// matches the freshly re-read live inventory (same id, name, registry_view, registry_path).
pub(crate) fn verify_force_uninstall_target(
    identity: Option<&crate::leftovers::identity::Identity>,
    live_inventory: Option<&[InstalledProgram]>,
) -> Option<InstalledProgram> {
    let id = identity?;
    if id.program.kind == "uwp"
        || id.program.id.trim().is_empty()
        || id.program.registry_view.trim().is_empty()
        || id.program.registry_path.trim().is_empty()
    {
        return None;
    }
    let owner = id.snapshot.owner.as_ref()?;
    owner.registration.as_ref()?;
    let list = live_inventory?;
    let mut matches = list
        .iter()
        .filter(|entry| entry.id.eq_ignore_ascii_case(&id.program.id));
    let actual = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    if actual.name != id.program.name
        || actual.kind != id.program.kind
        || !actual
            .registry_view
            .eq_ignore_ascii_case(&id.program.registry_view)
        || !actual
            .registry_path
            .eq_ignore_ascii_case(&id.program.registry_path)
    {
        return None;
    }
    Some(actual.clone())
}

/// Full-featured uninstall entrypoint allowing callers to honor `check_running_processes`.
pub async fn uninstall_program_cancellable_opts(
    program: &InstalledProgram,
    mode: &str,
    close_running: bool,
    check_running: bool,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> UninstallOutcome {
    let identity = crate::leftovers::identity::capture(program).await;
    let result = uninstall_with_identity(
        program,
        mode,
        close_running,
        check_running,
        cancel_flag.clone(),
        identity.as_ref(),
    )
    .await;
    if result.success
        && !result.requires_reboot
        && !cancel_flag.is_some_and(|c| c.load(Ordering::Acquire))
    {
        if let Some(identity) = identity {
            crate::leftovers::identity::publish(identity);
        }
    }
    result
}

async fn uninstall_with_identity(
    program: &InstalledProgram,
    mode: &str,
    close_running: bool,
    check_running: bool,
    cancel_flag: Option<Arc<AtomicBool>>,
    identity: Option<&crate::leftovers::identity::Identity>,
) -> UninstallOutcome {
    let _op_guard = crate::CriticalOpGuard::enter();
    let start = std::time::Instant::now();
    let mut success = false;
    let mut requires_reboot = false;
    let mut exit_code: Option<i32> = None;
    let mut error_kind = String::new();
    let mut active_processes: Vec<RunningProcessInfo> = Vec::new();
    let mut leftovers_removed = 0usize;
    let mut bytes_freed = program.size_bytes;
    let message: String;

    #[cfg(windows)]
    {
        let loc_is_protected_launcher = !program.install_location.trim().is_empty()
            && is_protected_launcher_path(
                Path::new(program.install_location.trim()),
                &program.name,
                &program.id,
            );
        if check_running
            && !program.install_location.trim().is_empty()
            && !loc_is_protected_launcher
        {
            let running = find_running_processes_in_dir(&program.install_location);
            if !running.is_empty() {
                if !close_running {
                    let names: Vec<String> = running.iter().take(4).map(|p| p.name.clone()).collect();
                    let extra = if running.len() > 4 {
                        format!(" (+{})", running.len() - 4)
                    } else {
                        String::new()
                    };
                    error_kind = "active_processes".into();
                    active_processes = running;
                    message = format!(
                        "Program dizininde çalışan aktif süreçler var: {}{extra}. Devam etmek için süreçleri kapatın.",
                        names.join(", ")
                    );
                    let duration_ms = start.elapsed().as_millis() as u64;
                    let _ = append_uninstall_history(UninstallHistoryEntry {
                        id: random_id("uninst"),
                        program_name: program.name.clone(),
                        publisher: program.publisher.clone(),
                        version: program.version.clone(),
                        mode: mode.to_string(),
                        bytes_freed: 0,
                        leftovers_removed: 0,
                        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        duration_ms,
                        success: false,
                    })
                    .await;
                    return UninstallOutcome {
                        program_name: program.name.clone(),
                        success: false,
                        bytes_freed: 0,
                        leftovers_removed: 0,
                        message,
                        requires_reboot: false,
                        exit_code: None,
                        browser_running: false,
                        error_kind,
                        active_processes,
                    };
                }
                let pids: Vec<u32> = running.iter().map(|p| p.pid).collect();
                let stopped = stop_processes_gracefully(&pids).await;
                let services = if program.kind != "uwp" {
                    // SPEC §2.9: never delete services as a side effect of force uninstall.
                    stop_and_optionally_delete_app_services(&program.install_location, false).await
                } else {
                    Vec::new()
                };
                crate::windows_system::log_local_error(
                    "uninstaller",
                    &format!(
                        "Closed active processes/services before uninstall | program='{}' | stopped_procs={stopped}/{} | services={:?}",
                        program.name,
                        pids.len(),
                        services
                    ),
                );
            }
        }

        if program.kind == "uwp" {
            use base64::Engine as _;
            let pkg_b64 = base64::engine::general_purpose::STANDARD.encode(program.id.as_bytes());
            let ps_cmd = format!(
                "$OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $pkg = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{pkg_b64}')); Remove-AppxPackage -Package $pkg -ErrorAction Stop"
            );
            let ps_bin = crate::windows_system::resolve_system32_binary("powershell.exe");
            let mut cmd = tokio::process::Command::new(&ps_bin);
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &ps_cmd,
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW);
            let uwp_res = if let Some(ref flag) = cancel_flag {
                let output_fut = cmd.output();
                tokio::select! {
                    r = tokio::time::timeout(std::time::Duration::from_secs(60), output_fut) => Some(r),
                    _ = async {
                        while !flag.load(Ordering::SeqCst) {
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        }
                    } => None,
                }
            } else {
                Some(tokio::time::timeout(std::time::Duration::from_secs(60), cmd.output()).await)
            };
            match uwp_res {
                None => {
                    error_kind = "cancelled".into();
                    message = "Windows uygulaması kaldırma işlemi iptal edildi.".into();
                }
                Some(Ok(Ok(out))) => {
                    exit_code = out.status.code();
                    let stderr_raw = String::from_utf8_lossy(&out.stderr);
                    // Normalize PowerShell 5.1 80-column line wrapping before matching codes/messages.
                    let stderr_txt = stderr_raw
                        .replace("\r\n", " ")
                        .replace('\n', " ")
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ");
                    let err_low = stderr_txt.to_lowercase();
                    let is_non_removable = err_low.contains("0x80073cfa")
                        || err_low.contains("nonremovable")
                        || err_low.contains("part of windows");
                    if out.status.success() {
                        success = true;
                        // Best-effort remove matching provisioned package when elevated.
                        if crate::windows_system::detect_windows_elevation().await {
                            let base_raw = program.id.split('_').next().unwrap_or("");
                            if !base_raw.is_empty() {
                                let base_b64 = base64::engine::general_purpose::STANDARD.encode(base_raw.as_bytes());
                                let prov_ps = format!(
                                    "$OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $base = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{base_b64}')); Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {{ $_.PackageName -like ($base + '_*') }} | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null"
                                );
                                let mut pcmd = tokio::process::Command::new(&ps_bin);
                                pcmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &prov_ps])
                                    .stdout(std::process::Stdio::null())
                                    .stderr(std::process::Stdio::null())
                                    .kill_on_drop(true)
                                    .creation_flags(CREATE_NO_WINDOW);
                                let _ = tokio::time::timeout(std::time::Duration::from_secs(15), pcmd.status()).await;
                            }
                        }
                        // SPEC §2.9: Force uninstall no longer bulk-cleans UWP Packages\<PFN> data.
                        // Those data directories are routed to the leftover scanner/policy.
                        message = if mode == "force" {
                            "Windows uygulaması kaldırıldı. Paket verileri güvenlik nedeniyle otomatik silinmedi; kalıntı taramasından inceleyebilirsiniz.".into()
                        } else {
                            "Windows uygulaması kaldırıldı.".into()
                        };
                    } else {
                        crate::windows_system::log_local_error(
                            "uninstaller",
                            &format!(
                                "UWP uninstall failed | program='{}' | pkg='{}' | exit_code={:?} | stderr='{}'",
                                program.name, program.id, exit_code, stderr_txt
                            ),
                        );
                        if err_low.contains("0x80073cf1") || err_low.contains("not found") {
                            success = true;
                            message = "Paket zaten kaldırılmış (0x80073CF1).".into();
                        } else if err_low.contains("0x80073cf3") || err_low.contains("depend") {
                            error_kind = "uwp_dependency".into();
                            message = "Bağımlılık hatası nedeniyle kaldırılamadı (0x80073CF3).".into();
                        } else if is_non_removable {
                            error_kind = "uwp_protected".into();
                            message = "Bu uygulama Windows tarafından korunuyor (NonRemovable) ve kaldırılamaz.".into();
                        } else if err_low.contains("0x80073d02") || err_low.contains("resources it modifies are currently in use") {
                            error_kind = "uwp_in_use".into();
                            message = "Uygulama şu anda kullanımda olduğu için kaldırılamadı (0x80073D02). Kapatıp tekrar deneyin.".into();
                        } else if err_low.contains("access is denied") || err_low.contains("erişim engellendi") {
                            error_kind = "access_denied".into();
                            message = "Yönetici izni reddedildi. SweeperWin'i yönetici olarak çalıştırıp tekrar deneyin.".into();
                        } else {
                            error_kind = "uwp_error".into();
                            message = "Windows uygulaması kaldırılamadı (yönetici izni gerekebilir; ayrıntılar sweeper.log dosyasında).".into();
                        }
                    }
                }
                Some(Ok(Err(e))) => {
                    crate::windows_system::log_local_error(
                        "uninstaller",
                        &format!("UWP launch error | program='{}' | err={e}", program.name),
                    );
                    error_kind = "launch_failed".into();
                    message = "Uygulama kaldırma komutu başlatılamadı.".into();
                }
                Some(Err(_)) => {
                    crate::windows_system::log_local_error(
                        "uninstaller",
                        &format!("UWP uninstall timeout | program='{}'", program.name),
                    );
                    error_kind = "timeout".into();
                    message = "Uygulama kaldırma işlemi zaman aşımına uğradı.".into();
                }
            }
        } else if mode == "force" {
            // REVIEW #2 / SPEC §2.9: Require a verified local identity AND re-resolve the
            // live registry record immediately before deleting. Reject missing identity,
            // view mismatch, or modified/duplicated records.
            let live_inventory = desktop_inventory(true).await;
            let Some(verified) =
                verify_force_uninstall_target(identity, live_inventory.as_deref())
            else {
                error_kind = "unverified_identity".into();
                message = "Kayıt kimliği doğrulanamadı veya yerel envanterde değişti; zorla kaldırma reddedildi.".into();
                let duration_ms = start.elapsed().as_millis() as u64;
                let _ = append_uninstall_history(UninstallHistoryEntry {
                    id: random_id("uninst"),
                    program_name: program.name.clone(),
                    publisher: program.publisher.clone(),
                    version: program.version.clone(),
                    mode: mode.to_string(),
                    bytes_freed: 0,
                    leftovers_removed: 0,
                    timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    duration_ms,
                    success: false,
                })
                .await;
                return UninstallOutcome {
                    program_name: program.name.clone(),
                    success: false,
                    bytes_freed: 0,
                    leftovers_removed: 0,
                    message,
                    requires_reboot: false,
                    exit_code: None,
                    browser_running: false,
                    error_kind,
                    active_processes,
                };
            };
            let reg_removed = remove_uninstall_registry_key(
                &verified.id,
                &verified.registry_view,
                &verified.registry_path,
            )
            .await;
            if reg_removed {
                leftovers_removed = 1;
                bytes_freed = 0;
                success = true;
                exit_code = Some(0);
                message = "Yalnızca kaldırma kaydı yedeklenerek temizlendi. Kalan dosya ve servisler silinmedi; kalıntı taramasından inceleyebilirsiniz.".into();
            } else {
                success = false;
                bytes_freed = 0;
                error_kind = "force_failed".into();
                message = "Kayıt defteri anahtarı doğrulanamadı veya yedeklenemediği için silinemedi.".into();
            }
        } else if program.is_broken {
            error_kind = "ghost_entry".into();
            message = "Kaldırıcı dosyası bulunamadı (Kırık / Hayalet Kayıt). Kalan dosyaları tarayıp bu kaydı temizlemek için Zorla Kaldır / Kayıt Girdisini Temizle kullanın.".into();
        } else {
            let uninst = if !program.uninstall_string.trim().is_empty() {
                program.uninstall_string.trim()
            } else {
                program.quiet_uninstall_string.trim()
            };

            if uninst.is_empty() {
                error_kind = "ghost_entry".into();
                message = "Kaldırma komutu bulunamadı (Kırık / Hayalet Kayıt).".into();
            } else if extract_protocol_uninstall_url(uninst).is_some()
                || is_steam_or_launcher_delegated_uninstall(program)
            {
                let proto_url_opt = extract_protocol_uninstall_url(uninst);
                let steam_app_id = extract_steam_app_id(&program.id, uninst);
                let manifest_candidates = steam_app_id
                    .as_deref()
                    .map(|aid| {
                        find_steam_manifest_paths(aid, &program.install_location, uninst)
                    })
                    .unwrap_or_default();
                let initial_manifests: Vec<PathBuf> = manifest_candidates
                    .into_iter()
                    .filter(|p| p.exists())
                    .collect();

                let mut uac_cancelled = false;
                let launched = if let Some(ref proto_url) = proto_url_opt {
                    crate::windows_system::log_local_error(
                        "uninstaller",
                        &format!(
                            "Protocol uninstall started | program='{}' | raw='{}' | url='{}' | manifests={:?}",
                            program.name, uninst, proto_url, initial_manifests
                        ),
                    );
                    let explorer_bin = crate::windows_system::resolve_system32_binary("explorer.exe");
                    let elevated = crate::windows_system::detect_windows_elevation().await;
                    if elevated {
                        let via_explorer = std::process::Command::new(&explorer_bin)
                            .arg(proto_url)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                            .is_ok();
                        if via_explorer {
                            true
                        } else {
                            shell_execute_ex_open_async(proto_url.clone(), None).await
                        }
                    } else if shell_execute_ex_open_async(proto_url.clone(), None).await {
                        true
                    } else {
                        std::process::Command::new(&explorer_bin)
                            .arg(proto_url)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                            .is_ok()
                    }
                } else if let Some((raw_exe, args, _)) = parse_uninstall_command_with_tail(uninst) {
                    let exe = resolve_system_binary_path(&raw_exe, &program.arch);
                    crate::windows_system::log_local_error(
                        "uninstaller",
                        &format!(
                            "Delegated launcher uninstall started (non-blocking) | program='{}' | exe='{}' | args={:?}",
                            program.name, exe, args
                        ),
                    );
                    // Fire-and-forget: never wait for persistent launcher process tree (e.g. steam.exe / RiotClientServices.exe).
                    match std::process::Command::new(&exe)
                        .args(&args)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                    {
                        Ok(_) => true,
                        Err(e) if e.raw_os_error() == Some(740) => {
                            match launch_elevated_uninstaller(&program.name, &exe, &args, None).await {
                                Ok((_, Some(code))) if is_uninstall_exit_code_cancelled(code) => {
                                    uac_cancelled = true;
                                    false
                                }
                                Ok(_) => true,
                                Err(crate::windows_system::ElevatedLaunchError::Cancelled) => {
                                    uac_cancelled = true;
                                    false
                                }
                                Err(_) => false,
                            }
                        }
                        Err(_) => false,
                    }
                } else {
                    false
                };

                if !launched {
                    crate::windows_system::log_local_error(
                        "uninstaller",
                        &format!(
                            "Protocol/launcher launch failed | program='{}' | uac_cancelled={uac_cancelled} | raw='{}'",
                            program.name, uninst
                        ),
                    );
                    success = false;
                    if uac_cancelled {
                        exit_code = Some(1223);
                        error_kind = "cancelled".into();
                        message = "Kaldırma kullanıcı tarafından iptal edildi.".into();
                    } else {
                        error_kind = "launch_failed".into();
                        message = "Protokol tabanlı kaldırma başlatılamadı.".into();
                    }
                } else {
                    let loc_existed_before = !program.install_location.trim().is_empty()
                        && Path::new(program.install_location.trim()).exists();
                    let key_existed_before = uninstall_registry_key_exists(&program.id);
                    let program_id_poll = program.id.clone();
                    let install_loc_poll = if loc_existed_before
                        && !is_protected_launcher_path(
                            Path::new(program.install_location.trim()),
                            &program.name,
                            &program.id,
                        ) {
                        Some(program.install_location.trim().to_string())
                    } else {
                        None
                    };
                    let initial_manifests_poll = initial_manifests.clone();
                    let check_state = || -> bool {
                        // 1. Steam appmanifest_<AppID>.acf removed -> completed immediately.
                        if !initial_manifests_poll.is_empty()
                            && initial_manifests_poll.iter().any(|mp| !mp.exists())
                        {
                            return true;
                        }
                        // 2. Uninstall registry key removed (only if it existed before launch).
                        if key_existed_before && !uninstall_registry_key_exists(&program_id_poll) {
                            return true;
                        }
                        if let Some(ref loc) = install_loc_poll {
                            if !Path::new(loc).exists() {
                                return true;
                            }
                        }
                        false
                    };
                    let outcome_wait = wait_until_uninstalled_cancellable(
                        check_state,
                        cancel_flag.clone(),
                        std::time::Duration::from_millis(500),
                        std::time::Duration::from_secs(120),
                    )
                    .await;
                    match outcome_wait {
                        UninstallWaitOutcome::Completed => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Protocol/launcher uninstall completed | program='{}'",
                                    program.name
                                ),
                            );
                            success = true;
                            exit_code = Some(0);
                            message = "Oyun/uygulama kaldırıldı.".into();
                        }
                        UninstallWaitOutcome::Cancelled => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Protocol/launcher uninstall wait cancelled by user | program='{}'",
                                    program.name
                                ),
                            );
                            success = false;
                            error_kind = "cancelled".into();
                            message = "Kaldırma beklemesi kullanıcı tarafından iptal edildi.".into();
                        }
                        UninstallWaitOutcome::TimedOut => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Protocol/launcher uninstall timed out | program='{}'",
                                    program.name
                                ),
                            );
                            success = false;
                            error_kind = "protocol_timeout".into();
                            message = "İstemci kaldırma penceresi zaman aşımına uğradı veya iptal edildi.".into();
                        }
                    }
                }
            } else if let Some((raw_exe, raw_args, raw_tail)) = parse_uninstall_command_with_tail(uninst) {
                let exe = resolve_system_binary_path(&raw_exe, &program.arch);
                let is_direct_msi = exe.to_ascii_lowercase().ends_with(".msi");
                let is_msi_exec = is_direct_msi
                    || Path::new(&exe)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.eq_ignore_ascii_case("msiexec.exe") || n.eq_ignore_ascii_case("msiexec"))
                        .unwrap_or(false);
                if !is_msi_exec
                    && !program.windows_installer
                    && (exe.contains('\\') || exe.contains('/'))
                    && !Path::new(&exe).exists()
                {
                    error_kind = "ghost_entry".into();
                    message = format!(
                        "Kaldırıcı dosyası bulunamadı ({exe}). Kırık / Hayalet Kayıt olarak işaretlendi."
                    );
                } else {
                    let loc_existed_before = !program.install_location.trim().is_empty()
                        && Path::new(program.install_location.trim()).exists();
                    let key_existed_before = uninstall_registry_key_exists(&program.id);
                    let args = normalize_msi_uninstall_args(&exe, raw_args);
                    let expanded_uninst = expand_windows_env_vars(uninst);
                    let is_squirrel = exe.to_ascii_lowercase().ends_with(r"\update.exe")
                        || detect_squirrel_info(&program.install_location, uninst).is_some();
                    let working_dir: Option<PathBuf> = if is_squirrel {
                        // Avoid locking the Squirrel app root so `Update.exe --uninstall` can self-delete.
                        Some(std::env::temp_dir())
                    } else {
                        Path::new(&exe)
                            .parent()
                            .filter(|d| !d.as_os_str().is_empty() && d.is_dir())
                            .map(Path::to_path_buf)
                            .or_else(|| {
                                let loc = program.install_location.trim();
                                if !loc.is_empty() && Path::new(loc).is_dir() {
                                    Some(PathBuf::from(loc))
                                } else {
                                    None
                                }
                            })
                    };
                    let cwd_str = working_dir
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "<none>".into());

                    let launch_start = std::time::Instant::now();
                    let mut exit_result = run_uninstaller_once(
                        program,
                        &exe,
                        &args,
                        &raw_tail,
                        &expanded_uninst,
                        working_dir.as_deref(),
                        cancel_flag.as_ref(),
                    )
                    .await;

                    if is_msi_exec && matches!(exit_result, Ok((_, Some(1618)))) {
                        crate::windows_system::log_local_error(
                            "uninstaller",
                            &format!("MSI busy (1618) for '{}', retrying in 4s", program.name),
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                        exit_result = run_uninstaller_once(
                            program,
                            &exe,
                            &args,
                            &raw_tail,
                            &expanded_uninst,
                            working_dir.as_deref(),
                            cancel_flag.as_ref(),
                        )
                        .await;
                    }
                    let elapsed = launch_start.elapsed();
                    let loc_opt = Some(program.install_location.as_str());

                    match exit_result {
                        Ok((pid, Some(code))) if is_uninstall_exit_code_success(code) => {
                            success = true;
                            exit_code = Some(code);
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Uninstall succeeded | program='{}' | raw='{}' | exe='{}' | args={:?} | cwd='{}' | pid={:?} | exit_code={code} | elapsed_ms={}",
                                    program.name, uninst, exe, args, cwd_str, pid, elapsed.as_millis()
                                ),
                            );
                            if code == 3010 || code == 1641 {
                                requires_reboot = true;
                                let _ = crate::leftovers::add_pending_scan(
                                    crate::leftovers::PendingLeftoverScan {
                                        snapshot: identity.map(|i| i.for_restart()),
                                        id: String::new(),
                                        program_id: program.id.clone(),
                                        program_name: program.name.clone(),
                                        publisher: program.publisher.clone(),
                                        install_location: program.install_location.clone(),
                                        uninstall_string: program.uninstall_string.clone(),
                                        registry_path: program.registry_path.clone(),
                                        kind: program.kind.clone(),
                                        reason: format!("reboot_exit_code_{code}"),
                                        created_at: String::new(),
                                        ..Default::default()
                                    },
                                )
                                .await;
                                message = "Program kaldırıldı. Değişiklikler yeniden başlatmada tamamlanacak; kalıntı taraması yeniden başlatma sonrası için planlandı.".into();
                            } else {
                                message = "Program kaldırma işlemi tamamlandı.".into();
                            }
                        }
                        Ok((pid, Some(1605))) => {
                            let reg_removed = remove_uninstall_registry_key(
                                &program.id,
                                &program.registry_view,
                                &program.registry_path,
                            )
                            .await;
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Ghost MSI entry cleaned={reg_removed} | program='{}' | raw='{}' | exe='{}' | cwd='{}' | pid={:?} | exit_code=1605",
                                    program.name, uninst, exe, cwd_str, pid
                                ),
                            );
                            if reg_removed {
                                success = true;
                                exit_code = Some(1605);
                                message = "Ürün zaten kaldırılmış (kod: 1605); hayalet kayıt temizlendi.".into();
                            } else {
                                success = false;
                                exit_code = Some(1605);
                                error_kind = "backup_failed".into();
                                message = "Kayıt defteri yedeği alınamadığı için hayalet MSI kaydı silinemedi.".into();
                            }
                        }
                        Ok((pid, Some(1618))) => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "MSI busy after retry | program='{}' | raw='{}' | exe='{}' | cwd='{}' | pid={:?} | exit_code=1618",
                                    program.name, uninst, exe, cwd_str, pid
                                ),
                            );
                            success = false;
                            exit_code = Some(1618);
                            error_kind = "msi_busy".into();
                            message = "Başka bir Windows Installer işlemi sürüyor (kod: 1618). Lütfen birkaç saniye sonra tekrar deneyin.".into();
                        }
                        Ok((pid, Some(5))) => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Access denied | program='{}' | raw='{}' | exe='{}' | cwd='{}' | pid={:?} | exit_code=5",
                                    program.name, uninst, exe, cwd_str, pid
                                ),
                            );
                            success = false;
                            exit_code = Some(5);
                            error_kind = "access_denied".into();
                            message = "Yetki reddedildi (kod: 5). SweeperWin'i yönetici olarak çalıştırıp tekrar deneyin.".into();
                        }
                        Ok((pid, Some(code))) if is_uninstall_exit_code_cancelled(code) => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Uninstall cancelled | program='{}' | raw='{}' | exe='{}' | args={:?} | cwd='{}' | pid={:?} | exit_code={code} | elapsed_ms={}",
                                    program.name, uninst, exe, args, cwd_str, pid, elapsed.as_millis()
                                ),
                            );
                            success = false;
                            exit_code = Some(code);
                            error_kind = "cancelled".into();
                            message = "Kaldırma kullanıcı tarafından iptal edildi.".into();
                        }
                        Ok((pid, Some(code))) => {
                            let grace = if elapsed < std::time::Duration::from_secs(3) {
                                std::time::Duration::from_secs(10)
                            } else {
                                std::time::Duration::from_secs(5)
                            };
                            let uninstalled = wait_until_uninstalled(&program.id, Some(&exe), loc_opt, loc_existed_before, key_existed_before, grace).await;
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Non-zero exit code | program='{}' | raw='{}' | exe='{}' | args={:?} | cwd='{}' | pid={:?} | exit_code={code} | elapsed_ms={} | truth_check_uninstalled={uninstalled}",
                                    program.name, uninst, exe, args, cwd_str, pid, elapsed.as_millis()
                                ),
                            );
                            if uninstalled {
                                success = true;
                                exit_code = Some(code);
                                message = "Program kaldırma işlemi tamamlandı.".into();
                            } else {
                                success = false;
                                exit_code = Some(code);
                                error_kind = "exit_code".into();
                                message = format!(
                                    "Kaldırıcı hata kodu döndürdü (kod: {code}). Ayrıntılar sweeper.log dosyasına yazıldı."
                                );
                            }
                        }
                        Ok((pid, None)) => {
                            let uninstalled = wait_until_uninstalled(
                                &program.id,
                                Some(&exe),
                                loc_opt,
                                loc_existed_before,
                                key_existed_before,
                                std::time::Duration::from_secs(12),
                            )
                            .await;
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Exited without code | program='{}' | raw='{}' | exe='{}' | args={:?} | cwd='{}' | pid={:?} | exit_code=None | elapsed_ms={} | truth_check_uninstalled={uninstalled}",
                                    program.name, uninst, exe, args, cwd_str, pid, elapsed.as_millis()
                                ),
                            );
                            if uninstalled {
                                success = true;
                                message = "Program kaldırma işlemi tamamlandı.".into();
                            } else {
                                success = false;
                                error_kind = "exit_code".into();
                                message = "Kaldırıcı çıkış kodu döndürmedi ve program hâlâ kurulu görünüyor (ayrıntılar sweeper.log dosyasında).".into();
                            }
                        }
                        Err(e) if e == "cancelled" => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Uninstall cancelled | program='{}' | raw='{}' | exe='{}' | cwd='{}'",
                                    program.name, uninst, exe, cwd_str
                                ),
                            );
                            success = false;
                            error_kind = "cancelled".into();
                            message = "Kaldırma kullanıcı tarafından iptal edildi.".into();
                        }
                        Err(e) if e == "still_running" => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Interactive uninstaller still alive after 1800s | program='{}' | raw='{}' | exe='{}' | cwd='{}'",
                                    program.name, uninst, exe, cwd_str
                                ),
                            );
                            success = false;
                            error_kind = "timeout".into();
                            message = "Kaldırıcı sihirbazı hâlâ açık olduğu için bekleme sonlandırıldı (işlem kapatılmadı).".into();
                        }
                        Err(e) if e == "timeout" => {
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Timeout | program='{}' | raw='{}' | exe='{}' | cwd='{}'",
                                    program.name, uninst, exe, cwd_str
                                ),
                            );
                            success = false;
                            error_kind = "timeout".into();
                            message = "Kaldırıcı zaman aşımına uğradı.".into();
                        }
                        Err(e) => {
                            let uninstalled = wait_until_uninstalled(
                                &program.id,
                                Some(&exe),
                                loc_opt,
                                loc_existed_before,
                                key_existed_before,
                                std::time::Duration::from_secs(3),
                            )
                            .await;
                            crate::windows_system::log_local_error(
                                "uninstaller",
                                &format!(
                                    "Launch failed | program='{}' | raw='{}' | exe='{}' | cwd='{}' | err={e} | truth_check_uninstalled={uninstalled}",
                                    program.name, uninst, exe, cwd_str
                                ),
                            );
                            if uninstalled {
                                success = true;
                                message = "Program kaldırma işlemi tamamlandı.".into();
                            } else {
                                success = false;
                                error_kind = "launch_failed".into();
                                message = "Kaldırıcı başlatılamadı. Zorla Kaldır deneyin (ayrıntılar sweeper.log dosyasında).".into();
                            }
                        }
                    }
                }
            } else {
                crate::windows_system::log_local_error(
                    "uninstaller",
                    &format!("Failed parsing UninstallString for '{}': '{}'", program.name, uninst),
                );
                error_kind = "ghost_entry".into();
                message = "Kaldırma komutu ayrıştırılamadı (Kırık / Hayalet Kayıt).".into();
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (program, mode, close_running, cancel_flag);
        success = true;
        leftovers_removed = 1;
        exit_code = Some(0);
        message = "Simülasyon ortamında kaldırıldı.".into();
    }

    let duration_ms = start.elapsed().as_millis() as u64;
    let _ = append_uninstall_history(UninstallHistoryEntry {
        id: random_id("uninst"),
        program_name: program.name.clone(),
        publisher: program.publisher.clone(),
        version: program.version.clone(),
        mode: mode.to_string(),
        bytes_freed: if success { bytes_freed } else { 0 },
        leftovers_removed,
        timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        duration_ms,
        success,
    })
    .await;

    UninstallOutcome {
        program_name: program.name.clone(),
        success,
        bytes_freed: if success { bytes_freed } else { 0 },
        leftovers_removed,
        message,
        requires_reboot,
        exit_code,
        browser_running: false,
        error_kind,
        active_processes,
    }
}
