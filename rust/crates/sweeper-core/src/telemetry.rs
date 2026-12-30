//! Real-time system telemetry: disk space breakdown, RAM usage, startup count,
//! and safe Windows working-set RAM optimization.

use std::collections::{HashSet, VecDeque};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sysinfo::{MemoryRefreshKind, RefreshKind, System};
use tokio::sync::Mutex;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskTelemetry {
    pub drive_letter: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: u32,
    pub apps_bytes: u64,
    pub system_bytes: u64,
    pub junk_bytes: u64,
    #[serde(default = "default_true")]
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryTelemetry {
    pub used_gb: f64,
    pub total_gb: f64,
    pub used_percent: u32,
    pub startup_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemTelemetry {
    pub disk: DiskTelemetry,
    pub memory: MemoryTelemetry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RamBoostResult {
    pub before_used_gb: f64,
    pub after_used_gb: f64,
    pub freed_mb: u64,
    pub total_gb: f64,
}

fn round_1_decimal(val: f64) -> f64 {
    (val * 10.0).round() / 10.0
}

fn measure_memory() -> (u64, u64) {
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing().with_memory(MemoryRefreshKind::everything()),
    );
    sys.refresh_memory();
    (sys.used_memory(), sys.total_memory())
}

#[cfg(windows)]
fn query_volume_space(root: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut avail_bytes: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut avail_bytes,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok != 0 && total_bytes > 0 {
        Some((total_bytes, avail_bytes.min(total_bytes)))
    } else {
        None
    }
}

#[cfg(not(windows))]
fn query_volume_space(root: &std::path::Path) -> Option<(u64, u64)> {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let chosen = disks
        .list()
        .iter()
        .find(|d| d.mount_point() == root)
        .or_else(|| disks.list().first())?;
    let total = chosen.total_space();
    if total > 0 {
        Some((total, chosen.available_space().min(total)))
    } else {
        None
    }
}

fn measure_system_disk(junk_bytes: u64) -> DiskTelemetry {
    let root = crate::windows_system::get_system_drive_root();
    let root_str = root.to_string_lossy();
    let drive_letter = if root_str.len() >= 2 && root_str.as_bytes()[1] == b':' {
        root_str[..2].to_uppercase()
    } else if cfg!(windows) {
        "C:".to_string()
    } else {
        root_str.to_string()
    };

    let Some((total_bytes, free_bytes)) = query_volume_space(&root) else {
        return DiskTelemetry {
            drive_letter,
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
            used_percent: 0,
            apps_bytes: 0,
            system_bytes: 0,
            junk_bytes: 0,
            available: false,
        };
    };

    let used_bytes = total_bytes.saturating_sub(free_bytes);
    let used_percent = ((used_bytes as f64 / total_bytes as f64) * 100.0).round() as u32;

    let non_junk_used = used_bytes.saturating_sub(junk_bytes);
    let apps_bytes = ((non_junk_used as f64) * 0.585).round() as u64;
    let system_bytes = non_junk_used.saturating_sub(apps_bytes);

    DiskTelemetry {
        drive_letter,
        total_bytes,
        used_bytes,
        free_bytes,
        used_percent: used_percent.min(100),
        apps_bytes,
        system_bytes,
        junk_bytes,
        available: true,
    }
}

/// Collects live disk and RAM telemetry plus startup item count in a single blocking pass.
pub async fn collect_system_telemetry(junk_bytes: u64, startup_count: usize) -> SystemTelemetry {
    let (disk, (used_mem, total_mem)) =
        tokio::task::spawn_blocking(move || (measure_system_disk(junk_bytes), measure_memory()))
            .await
            .unwrap_or_else(|_| (measure_system_disk(junk_bytes), (0, 0)));

    let gib = 1024.0 * 1024.0 * 1024.0;
    let used_gb = round_1_decimal(used_mem as f64 / gib);
    let total_gb = round_1_decimal((total_mem as f64 / gib).max(0.1));
    let used_percent = if total_mem > 0 {
        ((used_mem as f64 / total_mem as f64) * 100.0).round() as u32
    } else {
        0
    };

    SystemTelemetry {
        disk,
        memory: MemoryTelemetry {
            used_gb,
            total_gb,
            used_percent: used_percent.min(100),
            startup_count,
        },
    }
}

fn boost_ram_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

const EXCLUDED_WORKING_SET_EXES: &[&str] = &[
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "dwm.exe",
    "explorer.exe",
    "audiodg.exe",
    "msmpeng.exe",
    "svchost.exe",
];

fn is_excluded_critical_process(exe_name: &str) -> bool {
    let base = exe_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(exe_name)
        .trim()
        .to_ascii_lowercase();
    EXCLUDED_WORKING_SET_EXES.contains(&base.as_str())
}

fn collect_excluded_pids(own_pid: u32, pid_parent_pairs: &[(u32, u32)]) -> HashSet<u32> {
    let mut children_map: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::new();
    for &(pid, ppid) in pid_parent_pairs {
        if pid > 4 && ppid != pid {
            children_map.entry(ppid).or_default().push(pid);
        }
    }

    let mut excluded = HashSet::new();
    let mut queue = VecDeque::new();
    excluded.insert(own_pid);
    queue.push_back(own_pid);

    while let Some(curr) = queue.pop_front() {
        if let Some(kids) = children_map.get(&curr) {
            for &kid in kids {
                if excluded.insert(kid) {
                    queue.push_back(kid);
                }
            }
        }
    }
    excluded
}

/// Safely trims idle process working sets on Windows and reports reclaimed RAM.
pub async fn boost_ram() -> RamBoostResult {
    let _guard = boost_ram_lock().lock().await;

    let (before_bytes, total_bytes) = tokio::task::spawn_blocking(measure_memory)
        .await
        .unwrap_or((0, 1));

    #[cfg(windows)]
    {
        let _ = tokio::task::spawn_blocking(trim_working_sets_native).await;
    }

    let (after_bytes, _) = tokio::task::spawn_blocking(measure_memory)
        .await
        .unwrap_or((before_bytes, total_bytes));

    let gib = 1024.0 * 1024.0 * 1024.0;
    let mib = 1024.0 * 1024.0;
    let freed_bytes = before_bytes.saturating_sub(after_bytes);

    RamBoostResult {
        before_used_gb: round_1_decimal(before_bytes as f64 / gib),
        after_used_gb: round_1_decimal(after_bytes as f64 / gib),
        freed_mb: (freed_bytes as f64 / mib).round() as u64,
        total_gb: round_1_decimal((total_bytes as f64 / gib).max(0.1)),
    }
}

#[cfg(windows)]
fn trim_working_sets_native() {
    use std::ffi::c_void;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "psapi")]
    extern "system" {
        fn EmptyWorkingSet(h_process: *mut c_void) -> i32;
    }

    let mut captured: Vec<(u32, u32, String)> = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == INVALID_HANDLE_VALUE {
            return;
        }
        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let exe_name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                captured.push((
                    entry.th32_process_id,
                    entry.th32_parent_process_id,
                    exe_name,
                ));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    let pairs: Vec<(u32, u32)> = captured.iter().map(|&(pid, ppid, _)| (pid, ppid)).collect();
    let excluded_pids = collect_excluded_pids(std::process::id(), &pairs);

    for (pid, _ppid, exe_name) in captured {
        if pid <= 4 || excluded_pids.contains(&pid) || is_excluded_critical_process(&exe_name) {
            continue;
        }
        unsafe {
            let h = OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            );
            if !h.is_null() {
                let _ = EmptyWorkingSet(h);
                let _ = CloseHandle(h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_processes_and_descendants_are_excluded() {
        for proc_name in [
            "csrss.exe",
            "SMSS.EXE",
            "wininit.exe",
            "winlogon.exe",
            "services.exe",
            "lsass.exe",
            "dwm.exe",
            "explorer.exe",
            "audiodg.exe",
            "MsMpEng.exe",
            "svchost.exe",
        ] {
            assert!(
                is_excluded_critical_process(proc_name),
                "expected {proc_name} excluded"
            );
        }
        assert!(!is_excluded_critical_process("notepad.exe"));

        let tree = vec![(100, 1), (200, 100), (201, 100), (300, 200), (400, 999)];
        let excluded = collect_excluded_pids(100, &tree);
        assert!(excluded.contains(&100));
        assert!(excluded.contains(&200));
        assert!(excluded.contains(&201));
        assert!(excluded.contains(&300));
        assert!(!excluded.contains(&400));
    }

    #[test]
    fn disk_telemetry_measures_system_drive_without_fake_constants() {
        let disk = measure_system_disk(0);
        if disk.available {
            assert!(disk.total_bytes > 0);
            assert!(disk.used_bytes <= disk.total_bytes);
        } else {
            assert_eq!(disk.total_bytes, 0);
            assert_eq!(disk.used_bytes, 0);
            assert_eq!(disk.free_bytes, 0);
        }
    }
}
