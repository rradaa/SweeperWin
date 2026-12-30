use super::*;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

const IDENTITY_TTL_SECS: u64 = 2_700; // SPEC §2.3
const SEALED_HEX_MAX_LEN: usize = 256 * 1024; // SPEC §2.3: 256 KiB max hex
const CAPTURE_MAX_DEPTH: usize = 5; // SPEC §2.2
const CAPTURE_MAX_ENTRIES: usize = 8_192; // SPEC §2.2
const CAPTURE_MAX_EXES: usize = 256; // SPEC §2.2
const CAPTURE_MAX_BASELINES: usize = 512; // SPEC §2.2
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(5); // SPEC §2.2

// Only the local inventory can establish an identity. Disk records are discovery hints.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Snapshot {
    pub version: u8,
    pub operation: String,
    pub sealed: String,
    pub registry_view: String,
    pub root_id: Option<(u64, u64, u32)>,
    pub profile: String,
    pub msi_product: Option<String>,
    pub browser: String,
    pub executables: Vec<String>,
    // V2 fields (SPEC §2)
    pub owner: Option<OwnerKey>,
    pub binaries: Vec<BinaryRef>,
    pub before: Vec<Baseline>,
    pub coverage: Vec<ProviderResult>,
    /// True when the snapshot exceeded 256 KiB hex limit or could not be sealed.
    pub seal_warning: Option<String>,
    /// Independent pre-uninstall registry tree inventory (bound to hive, SID, access view).
    pub pre_registry_trees: Vec<registry::PreUninstallRegistryTree>,
}

#[derive(Clone, Debug)]
pub(crate) struct Identity {
    pub program: InstalledProgram,
    pub snapshot: Snapshot,
    pub root: String,
    pub created: Instant,
    /// True when `root` was derived heuristically (e.g. missing InstallLocation).
    pub root_inferred: bool,
}

static RECENT: LazyLock<Mutex<Vec<Identity>>> = LazyLock::new(Default::default);

fn same(a: &InstalledProgram, b: &InstalledProgram) -> bool {
    !a.id.is_empty()
        && a.id.eq_ignore_ascii_case(&b.id)
        && a.name == b.name
        && a.kind == b.kind
        && a.install_location.eq_ignore_ascii_case(&b.install_location)
        && a.registry_path.eq_ignore_ascii_case(&b.registry_path)
        && a.registry_view == b.registry_view
}

/// Builds a unique `OwnerKey` from a verified local inventory entry.
pub(super) fn build_owner_key(program: &InstalledProgram, sid: String) -> OwnerKey {
    let registration = if program.kind != "uwp" && program.kind != "extension" {
        RegKeyId::parse(&program.registry_path).map(|mut k| {
            if program.registry_view.eq_ignore_ascii_case("x86")
                || program.registry_view.contains("32")
            {
                k.view = View::X86;
            } else if k.hive == Hive::Hklm && k.view == View::Shared {
                k.view = View::X64;
            }
            k
        })
    } else {
        None
    };
    let msi_product = program.windows_installer.then(|| program.id.clone());
    let pfn = (program.kind == "uwp")
        .then(|| extract_uwp_package_family_name(&program.id))
        .flatten();
    let profile = (program.kind == "extension" && !program.install_location.is_empty())
        .then(|| PathBuf::from(&program.install_location));
    OwnerKey {
        sid,
        kind: program.kind.clone(),
        program_id: program.id.clone(),
        registration,
        msi_product,
        pfn,
        browser: None,
        profile,
    }
}

/// Derives a discovery-only root path when `InstallLocation` is missing.
/// Never derives a root from a shared launcher or host binary.
fn derive_discovery_root(program: &InstalledProgram) -> Option<String> {
    let icon_exe = program
        .display_icon
        .split(',')
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('"');
    if let Ok(p) = crate::security::validate_safe_target_path(icon_exe) {
        if !is_shared_launcher_or_host(&p.to_string_lossy()) {
            if let Some(parent) = p.parent() {
                if is_safe_force_uninstall_dir(parent) {
                    return Some(parent.to_string_lossy().into_owned());
                }
            }
        }
    }
    if let Some((exe, _)) = crate::security::parse_direct_exe_command(&program.uninstall_string) {
        if !is_shared_launcher_or_host(&exe) {
            if let Some(parent) = Path::new(&exe).parent() {
                if is_safe_force_uninstall_dir(parent) {
                    return Some(parent.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

fn dir_baseline_digest(path: &Path, id: FileId) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(id.volume.to_le_bytes());
    d.update(id.index.to_le_bytes());
    let canon = normalize_lexical(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    d.update(canon.as_bytes());
    d.finalize().into()
}

fn file_baseline_digest(path: &Path) -> Option<[u8; 32]> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).into())
}

#[cfg(windows)]
fn capture_baselines(
    root: &Path,
    executables: &[String],
    started: Instant,
) -> (Vec<Baseline>, ProviderResult) {
    let mut before = Vec::new();
    let mut visited = 0u64;
    let mut issues = Vec::new();
    let mut coverage = Coverage::Complete;

    let exe_set: HashSet<String> = executables
        .iter()
        .map(|e| e.trim().replace('/', "\\").to_ascii_lowercase())
        .collect();

    // 1. Install directory baseline (fixed volume, index, canonical path)
    if let Some((vol, idx, _links)) = crate::windows_system::file_identity(root) {
        let fid = FileId {
            volume: vol,
            index: idx,
        };
        before.push(Baseline {
            target: Target::Fs {
                path: root.to_path_buf(),
                id: fid,
            },
            binary: None,
            digest: dir_baseline_digest(root, fid),
        });
    }

    // 2. Standard shortcuts (Known Folders: Desktop, Start Menu, Common Desktop, Common Start Menu)
    let shortcut_folders = [
        crate::windows_system::KnownFolder::Desktop,
        crate::windows_system::KnownFolder::StartMenuPrograms,
        crate::windows_system::KnownFolder::CommonDesktop,
        crate::windows_system::KnownFolder::CommonStartMenuPrograms,
    ];
    for folder in shortcut_folders {
        if started.elapsed() >= CAPTURE_TIMEOUT || before.len() >= CAPTURE_MAX_BASELINES {
            coverage = Coverage::Partial;
            issues.push(if started.elapsed() >= CAPTURE_TIMEOUT {
                Issue::Timeout
            } else {
                Issue::Limit
            });
            break;
        }
        let Some(base) = crate::windows_system::known_folder_path(folder) else {
            continue;
        };
        if !base.is_dir() || crate::windows_system::has_reparse_ancestor_or_file(&base) {
            continue;
        }
        let mut stack = vec![(base, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if started.elapsed() >= CAPTURE_TIMEOUT || before.len() >= CAPTURE_MAX_BASELINES {
                coverage = Coverage::Partial;
                issues.push(if started.elapsed() >= CAPTURE_TIMEOUT {
                    Issue::Timeout
                } else {
                    Issue::Limit
                });
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                visited = visited.saturating_add(1);
                if before.len() >= CAPTURE_MAX_BASELINES || started.elapsed() >= CAPTURE_TIMEOUT {
                    coverage = Coverage::Partial;
                    break;
                }
                let p = entry.path();
                if crate::windows_system::is_path_reparse_or_offline(&p) {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() && depth < 3 {
                    stack.push((p, depth + 1));
                } else if ft.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                {
                    let Some(target) = parse_lnk_target_path(&p) else {
                        continue;
                    };
                    let norm_t = target.replace('/', "\\").to_ascii_lowercase();
                    if !exe_set.contains(&norm_t) {
                        continue;
                    }
                    let Some((vol, idx, _)) = crate::windows_system::file_identity(&p) else {
                        continue;
                    };
                    let Some(digest) = file_baseline_digest(&p) else {
                        continue;
                    };
                    before.push(Baseline {
                        target: Target::Fs {
                            path: p,
                            id: FileId {
                                volume: vol,
                                index: idx,
                            },
                        },
                        binary: Some(PathBuf::from(target)),
                        digest,
                    });
                }
            }
        }
    }

    // 3. Registry Run/RunOnce, App Paths, Preferences, and User PATH baseline
    use winreg::enums::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let run_specs: &[(&RegKey, Hive, View, u32, &str)] = &[
        (
            &hkcu,
            Hive::Hkcu,
            View::Shared,
            KEY_READ,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            &hkcu,
            Hive::Hkcu,
            View::Shared,
            KEY_READ,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            &hklm,
            Hive::Hklm,
            View::X64,
            KEY_READ | KEY_WOW64_64KEY,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            &hklm,
            Hive::Hklm,
            View::X64,
            KEY_READ | KEY_WOW64_64KEY,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            &hklm,
            Hive::Hklm,
            View::X86,
            KEY_READ | KEY_WOW64_32KEY,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            &hklm,
            Hive::Hklm,
            View::X86,
            KEY_READ | KEY_WOW64_32KEY,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];
    for &(reg_root, hive, view, flags, sub) in run_specs {
        if before.len() >= CAPTURE_MAX_BASELINES || started.elapsed() >= CAPTURE_TIMEOUT {
            coverage = Coverage::Partial;
            break;
        }
        let Ok(key) = reg_root.open_subkey_with_flags(sub, flags) else {
            continue;
        };
        for (name, raw) in key.enum_values().flatten() {
            visited = visited.saturating_add(1);
            let Ok(val) = key.get_value::<String, _>(&name) else {
                continue;
            };
            let Some((exe, _)) = crate::security::parse_direct_exe_command(&val) else {
                continue;
            };
            if exe_set.contains(&exe.replace('/', "\\").to_ascii_lowercase()) {
                before.push(Baseline {
                    target: Target::Reg {
                        key: RegKeyId::new_simple(hive, view, sub.to_string()),
                        value: Some(name),
                    },
                    binary: Some(PathBuf::from(exe)),
                    digest: policy::reg_digest(&raw),
                });
            }
        }
    }

    // User PATH raw value baseline (preserves type & exact bytes)
    if let Ok(env_key) = hkcu.open_subkey_with_flags("Environment", KEY_READ) {
        if let Ok(raw) = env_key.get_raw_value("Path") {
            before.push(Baseline {
                target: Target::Reg {
                    key: RegKeyId::new_simple(Hive::Hkcu, View::Shared, "Environment"),
                    value: Some("Path".into()),
                },
                binary: None,
                digest: policy::reg_digest(&raw),
            });
        }
    }

    (
        before,
        ProviderResult {
            provider: Provider::Links,
            coverage,
            visited,
            issues,
        },
    )
}

#[cfg(not(windows))]
fn capture_baselines(
    _root: &Path,
    _executables: &[String],
    _started: Instant,
) -> (Vec<Baseline>, ProviderResult) {
    (
        Vec::new(),
        ProviderResult {
            provider: Provider::Links,
            coverage: Coverage::Unavailable,
            visited: 0,
            issues: vec![Issue::Unsupported],
        },
    )
}

pub(crate) async fn capture(p: &InstalledProgram) -> Option<Identity> {
    if let Ok(mut old) = RECENT.lock() {
        old.retain(|i| !i.program.id.eq_ignore_ascii_case(&p.id));
    }
    if p.id.is_empty()
        || (p.kind != "uwp" && (p.registry_path.is_empty() || p.registry_view.is_empty()))
    {
        return None;
    }
    let all = if p.kind == "uwp" {
        crate::programs::list_uwp_apps().await
    } else {
        crate::programs::desktop_inventory(true).await?
    };
    let mut matches = all
        .iter()
        .filter(|entry| entry.id.eq_ignore_ascii_case(&p.id));
    let actual = matches.next()?;
    if matches.next().is_some() || !same(p, actual) {
        return None;
    }
    let program = actual.clone();
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let sid = crate::windows_system::current_user_sid().unwrap_or_default();
        let owner = build_owner_key(&program, sid);
        let mut coverage = Vec::new();
        let mut root = program.install_location.clone();
        let mut root_inferred = false;
        let mut executables = Vec::new();
        let mut binaries = Vec::new();
        let mut before = Vec::new();

        if program.kind != "uwp" {
            // If install_location is missing, preserve verified registry identity
            // and derive a discovery-only root without failing identity capture.
            if root.trim().is_empty() {
                if let Some(derived) = derive_discovery_root(&program) {
                    root = derived;
                    root_inferred = true;
                }
            }

            let dir = Path::new(&root);
            let root_usable = !root.trim().is_empty()
                && is_safe_force_uninstall_dir(dir)
                && !crate::windows_system::has_reparse_ancestor_or_file(dir)
                && !is_path_conflicting_with_installed(
                    dir,
                    &build_protected_install_paths(&all, &program.name, &program.id),
                );

            if root_usable {
                // Priority 1: verified DisplayIcon
                let mut priority_paths = Vec::new();
                let icon = program
                    .display_icon
                    .split(',')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_matches('"');
                if !icon.is_empty() {
                    priority_paths.push(PathBuf::from(icon));
                }

                // Priority 2 & 3: bin/version dirs then deterministic sorted BFS
                // Limits: depth 0..=5, 8,192 entries, 256 EXEs, 5s timeout
                let mut queue = VecDeque::from([(dir.to_owned(), 0usize)]);
                let mut visited = 0u64;
                let mut file_cov = Coverage::Complete;
                let mut file_issues = Vec::new();
                let mut discovered_files = Vec::new();

                while let Some((base, depth)) = queue.pop_front() {
                    if started.elapsed() >= CAPTURE_TIMEOUT {
                        file_cov = Coverage::Partial;
                        file_issues.push(Issue::Timeout);
                        break;
                    }
                    if visited >= CAPTURE_MAX_ENTRIES as u64 {
                        file_cov = Coverage::Partial;
                        file_issues.push(Issue::Limit);
                        break;
                    }
                    let Ok(entries) = std::fs::read_dir(&base) else {
                        file_cov = Coverage::Partial;
                        if !file_issues.contains(&Issue::Denied) {
                            file_issues.push(Issue::Denied);
                        }
                        continue;
                    };
                    let mut children = Vec::new();
                    for e in entries.flatten() {
                        visited = visited.saturating_add(1);
                        if visited > CAPTURE_MAX_ENTRIES as u64 {
                            file_cov = Coverage::Partial;
                            if !file_issues.contains(&Issue::Limit) {
                                file_issues.push(Issue::Limit);
                            }
                            break;
                        }
                        children.push(e.path());
                    }
                    children.sort();
                    for path in children {
                        if crate::windows_system::is_path_reparse_or_offline(&path) {
                            continue;
                        }
                        let Ok(meta) = std::fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if meta.is_dir() {
                            if depth < CAPTURE_MAX_DEPTH {
                                let name_low = path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(|s| s.to_ascii_lowercase())
                                    .unwrap_or_default();
                                if !skip_leftover_tree(&name_low) {
                                    // Prioritize bin / app / version directories
                                    if name_low == "bin"
                                        || name_low == "app"
                                        || name_low.starts_with("app-")
                                        || name_low.starts_with('v')
                                    {
                                        queue.push_front((path, depth + 1));
                                    } else {
                                        queue.push_back((path, depth + 1));
                                    }
                                }
                            }
                        } else if meta.is_file() {
                            discovered_files.push(path);
                        }
                    }
                }

                priority_paths.extend(discovered_files);
                for path in priority_paths {
                    if executables.len() >= CAPTURE_MAX_EXES {
                        file_cov = Coverage::Partial;
                        if !file_issues.contains(&Issue::Limit) {
                            file_issues.push(Issue::Limit);
                        }
                        break;
                    }
                    let Some(raw) = path.to_str() else {
                        continue;
                    };
                    let low = raw.to_ascii_lowercase();
                    if !low.ends_with(".exe") {
                        continue;
                    }
                    // Exclude uninstallers and shared hosts/launchers
                    let file_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    if file_name.starts_with("unins")
                        || file_name.contains("uninstall")
                        || is_shared_launcher_or_host(raw)
                    {
                        continue;
                    }
                    if owned_path(raw, &root)
                        && !crate::windows_system::has_reparse_ancestor_or_file(&path)
                        && path.is_file()
                        && !executables.contains(&low)
                    {
                        executables.push(low);
                        if let Some((volume, index, _)) =
                            crate::windows_system::file_identity(&path)
                        {
                            binaries.push(BinaryRef {
                                path,
                                id: FileId { volume, index },
                            });
                        }
                    }
                }

                coverage.push(ProviderResult {
                    provider: Provider::Files,
                    coverage: file_cov,
                    visited,
                    issues: file_issues,
                });

                let (baselines, link_cov) = capture_baselines(dir, &executables, started);
                before = baselines;
                coverage.push(link_cov);
            } else if !root.trim().is_empty() {
                coverage.push(ProviderResult {
                    provider: Provider::Files,
                    coverage: Coverage::Unavailable,
                    visited: 0,
                    issues: vec![Issue::Denied],
                });
            }
        }

        // Capture independent pre-uninstall registry tree inventory for the program's
        // registration and dedicated Software\<publisher>\<name> / Software\<name> roots.
        let mut pre_reg_roots: Vec<RegKeyId> = Vec::new();
        if let Some(ref reg) = owner.registration {
            pre_reg_roots.push(reg.clone());
        }
        if !program.name.trim().is_empty() && program.kind != "uwp" && program.kind != "extension" {
            let p_name = program.name.trim();
            let p_pub = program.publisher.trim();
            if !p_pub.is_empty() {
                let sub = format!(r"Software\{p_pub}\{p_name}");
                pre_reg_roots.push(RegKeyId::new_simple(Hive::Hkcu, View::Shared, sub.clone()));
                pre_reg_roots.push(RegKeyId::new_simple(Hive::Hklm, View::X64, sub.clone()));
                pre_reg_roots.push(RegKeyId::new_simple(Hive::Hklm, View::X86, sub));
            } else {
                let sub = format!(r"Software\{p_name}");
                pre_reg_roots.push(RegKeyId::new_simple(Hive::Hkcu, View::Shared, sub.clone()));
                pre_reg_roots.push(RegKeyId::new_simple(Hive::Hklm, View::X64, sub.clone()));
                pre_reg_roots.push(RegKeyId::new_simple(Hive::Hklm, View::X86, sub));
            }
        }
        let pre_registry_trees = if !pre_reg_roots.is_empty() {
            let backend = registry::windows::WindowsRegistryBackend::new();
            let cancel = std::sync::atomic::AtomicBool::new(false);
            registry::walk::capture_pre_uninstall_registry_inventory(
                &backend,
                &pre_reg_roots,
                &cancel,
            )
        } else {
            Vec::new()
        };

        let snapshot = Snapshot {
            version: 2,
            operation: random_id("uninstall"),
            msi_product: program.windows_installer.then(|| program.id.clone()),
            registry_view: program.registry_view.clone(),
            root_id: if !root.trim().is_empty() {
                crate::windows_system::file_identity(Path::new(&root))
            } else {
                None
            },
            executables,
            owner: Some(owner),
            binaries,
            before,
            coverage,
            pre_registry_trees,
            ..Default::default()
        };
        Some(Identity {
            program,
            snapshot,
            root,
            created: Instant::now(),
            root_inferred,
        })
    })
    .await
    .ok()
    .flatten()
}

pub(crate) fn publish(mut i: Identity) {
    i.created = Instant::now();
    if let Ok(mut v) = RECENT.lock() {
        v.retain(|old| old.program.id != i.program.id);
        v.insert(0, i);
        v.truncate(64);
    }
}

pub(super) fn lookup(req: &LeftoverScanRequest) -> Option<Identity> {
    RECENT
        .lock()
        .ok()?
        .iter()
        .find(|i| {
            i.created.elapsed() < Duration::from_secs(IDENTITY_TTL_SECS)
                && i.program.id == req.program_id
                && i.program.name == req.program_name
                && (i.program.kind != "extension"
                    || (i.snapshot.browser == req.browser && i.snapshot.profile == req.profile))
                && i.program.kind.eq_ignore_ascii_case(&req.kind)
                && i.root.eq_ignore_ascii_case(&req.install_location)
        })
        .cloned()
}

/// Checks whether a previously captured identity conflicts with currently active programs
/// or inventory availability.
/// - Complete empty inventory (`Coverage::Complete` + `active.is_empty()`) is VALID, not a conflict!
/// - `Coverage::Unavailable` / `Partial` / `Cancelled` denies authority (returns `true`).
pub(super) fn conflicts_with_coverage(
    id: &Identity,
    active: &[InstalledProgram],
    inventory_coverage: Coverage,
) -> bool {
    if inventory_coverage != Coverage::Complete {
        return true;
    }
    if id.program.kind == "desktop" && !id.root.is_empty() {
        let root = Path::new(&id.root);
        if !is_safe_force_uninstall_dir(root)
            || crate::windows_system::has_reparse_ancestor_or_file(root)
        {
            return true;
        }
        match root.try_exists() {
            Ok(true)
                if id.snapshot.root_id.is_none()
                    || id.snapshot.root_id != crate::windows_system::file_identity(root) =>
            {
                return true;
            }
            Err(_) => return true,
            _ => (),
        }
    }
    if id.program.kind == "extension" && !matches!(Path::new(&id.root).try_exists(), Ok(false)) {
        return true;
    }
    active.iter().any(|p| {
        if p.id.eq_ignore_ascii_case(&id.program.id) {
            return true;
        }
        if id.program.kind == "uwp" && p.kind == "uwp" {
            return extract_uwp_package_family_name(&p.id).is_some_and(|a| {
                extract_uwp_package_family_name(&id.program.id)
                    .is_some_and(|b| a.eq_ignore_ascii_case(&b))
            });
        }
        !id.root.is_empty()
            && !p.install_location.is_empty()
            && is_path_conflicting_with_installed(
                Path::new(&id.root),
                &[p.install_location
                    .trim_end_matches('\\')
                    .replace('/', "\\")
                    .to_lowercase()],
            )
    })
}

pub(super) fn conflicts(id: &Identity, active: &[InstalledProgram]) -> bool {
    // Preserve strict default: empty active list without explicit coverage info is treated as unavailable.
    let cov = if active.is_empty() {
        Coverage::Unavailable
    } else {
        Coverage::Complete
    };
    conflicts_with_coverage(id, active, cov)
}

pub(crate) fn remember_extension(item: crate::programs::BrowserExtensionItem) {
    let sid = crate::windows_system::current_user_sid().unwrap_or_default();
    let program = InstalledProgram {
        id: item.id.clone(),
        name: item.name,
        kind: "extension".into(),
        install_location: item.path.clone(),
        ..Default::default()
    };
    let owner = OwnerKey {
        sid,
        kind: "extension".into(),
        program_id: item.id,
        registration: None,
        msi_product: None,
        pfn: None,
        browser: Some(item.browser.clone()),
        profile: Some(PathBuf::from(&item.profile)),
    };
    let snapshot = Snapshot {
        version: 2,
        operation: random_id("extension"),
        browser: item.browser,
        profile: item.profile,
        owner: Some(owner),
        ..Default::default()
    };
    publish(Identity {
        program,
        snapshot,
        root: item.path,
        created: Instant::now(),
        root_inferred: false,
    });
}

// Protect the scope and pre-uninstall object IDs while the machine restarts.
// No cleanup authorization is persisted. The next scan rebuilds every proof.
#[cfg(windows)]
fn dpapi(mut data: Vec<u8>, protect: bool) -> Option<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    if data.is_empty() || data.len() > 128 * 1024 {
        return None;
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input stays live for the synchronous call. DPAPI allocates the
    // output with LocalAlloc; copy it before releasing the buffer exactly once.
    unsafe {
        let ok = if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            return None;
        }
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Some(bytes)
    }
}
#[cfg(not(windows))]
fn dpapi(_: Vec<u8>, _: bool) -> Option<Vec<u8>> {
    None
}

#[derive(Serialize, Deserialize)]
struct Resume {
    version: u8,
    captured: i64,
    sid: String,
    id: String,
    name: String,
    kind: String,
    root: String,
    publisher: String,
    registry: String,
    snapshot: Snapshot,
}

impl Identity {
    pub(crate) fn for_restart(&self) -> Snapshot {
        self.for_restart_at(Utc::now().timestamp())
    }

    pub(crate) fn for_restart_at(&self, now_ts: i64) -> Snapshot {
        let p = &self.program;
        let mut snap = self.snapshot.clone();
        snap.sealed.clear();
        snap.version = 2;
        let sid = snap
            .owner
            .as_ref()
            .map(|o| o.sid.clone())
            .or_else(crate::windows_system::current_user_sid)
            .unwrap_or_default();
        let data = Resume {
            version: 2,
            captured: now_ts,
            sid,
            id: p.id.clone(),
            name: p.name.clone(),
            kind: p.kind.clone(),
            root: self.root.clone(),
            publisher: p.publisher.clone(),
            registry: p.registry_path.clone(),
            snapshot: snap,
        };
        let sealed_opt = serde_json::to_vec(&data)
            .ok()
            .and_then(|bytes| dpapi(bytes, true))
            .map(hex::encode);
        match sealed_opt {
            Some(hex_str) if hex_str.len() <= SEALED_HEX_MAX_LEN => Snapshot {
                version: 2,
                sealed: hex_str,
                ..Default::default()
            },
            Some(_) => {
                // SPEC §2.3: never truncate sealed hex; emit unauthorized pending record + warning.
                Snapshot {
                    version: 2,
                    sealed: String::new(),
                    seal_warning: Some(
                        "Bekleyen kimlik kaydı 256 KiB sınırını aştığı için yetkisiz olarak kaydedildi."
                            .into(),
                    ),
                    ..Default::default()
                }
            }
            None => Snapshot {
                version: 2,
                sealed: String::new(),
                seal_warning: Some(
                    "Bekleyen kimlik mühürlenemedi; yalnızca ipucu olarak saklandı.".into(),
                ),
                ..Default::default()
            },
        }
    }
}

pub(super) fn resume(req: &LeftoverScanRequest, s: &Snapshot) -> Option<Identity> {
    resume_at(
        req,
        s,
        Utc::now().timestamp(),
        crate::windows_system::current_user_sid().as_deref(),
    )
}

pub(super) fn resume_at(
    req: &LeftoverScanRequest,
    s: &Snapshot,
    now_ts: i64,
    expected_sid: Option<&str>,
) -> Option<Identity> {
    // Only V2 sealed snapshots can grant authority. V1 or unsealed records are hints only.
    if s.version != 2 || s.sealed.is_empty() || s.sealed.len() > SEALED_HEX_MAX_LEN {
        return None;
    }
    let decoded = hex::decode(&s.sealed).ok()?;
    let data: Resume = serde_json::from_slice(&dpapi(decoded, false)?).ok()?;
    if data.version != 2 || data.snapshot.version != 2 {
        return None;
    }
    // Reject future timestamps and records older than 7 days.
    let age = now_ts.checked_sub(data.captured)?;
    if !(0..=7 * 86400).contains(&age) {
        return None;
    }
    // SID must match when available.
    if let Some(cur_sid) = expected_sid {
        if !cur_sid.is_empty() && !data.sid.is_empty() && data.sid != cur_sid {
            return None;
        }
    }
    if data.id != req.program_id
        || data.name != req.program_name
        || data.kind != req.kind
        || data.root != req.install_location
        || (data.kind == "extension"
            && (req.profile != data.snapshot.profile || req.browser != data.snapshot.browser))
    {
        return None;
    }
    let program = InstalledProgram {
        id: data.id,
        name: data.name,
        kind: data.kind,
        install_location: data.root.clone(),
        registry_path: data.registry,
        registry_view: data.snapshot.registry_view.clone(),
        publisher: data.publisher,
        ..Default::default()
    };
    Some(Identity {
        program,
        root: data.root,
        snapshot: data.snapshot,
        created: Instant::now(),
        root_inferred: false,
    })
}
