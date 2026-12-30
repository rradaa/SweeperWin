use super::*;

// Some uninstall records omit InstallLocation. Use only the uninstaller's
// executable, never one of its arguments, and require an exact product folder.
pub(super) fn infer_location(req: &LeftoverScanRequest) -> Option<String> {
    if !matches!(req.level, LeftoverScanLevel::Advanced) || !req.install_location.trim().is_empty()
    {
        return None;
    }
    let (exe, _) = crate::programs::parse_uninstall_command(&req.uninstall_string)?;
    let path = Path::new(&exe);
    if !path.is_absolute()
        || !exe.to_ascii_lowercase().ends_with(".exe")
        || is_shared_launcher_or_host(&exe)
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let folder = path.parent()?;
    let name = compact_app_name(folder.file_name()?.to_str()?);
    if is_short_or_common_runtime_token(&name)
        || is_stopword(&name)
        || is_launcher_stopword(&name)
        || !extract_program_tokens(&req.program_name, "", "", "")
            .iter()
            .any(|t| compact_app_name(t) == name)
    {
        return None;
    }
    let roots = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(std::env::var_os("LOCALAPPDATA").map(|local| PathBuf::from(local).join("Programs")));
    for root in roots {
        if root.is_absolute()
            && root.parent().is_some()
            && crate::security::is_path_confined(&root, folder)
        {
            return Some(folder.to_str()?.into());
        }
    }
    None
}

// Recognize complete product names followed by known storage conventions.
// Do not accept arbitrary prefixes (Widget must not match WidgetPro).
pub(super) fn storage_hint(
    name: &str,
    is_dir: bool,
    aliases: &[(String, &String)],
) -> Option<String> {
    let (base, purpose) = if is_dir {
        if let Some((exe, hash)) = [".exe_url_", ".exe_strongname_", ".exe_path_"]
            .iter()
            .find_map(|marker| name.split_once(marker))
        {
            if !(8..=128).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return None;
            }
            (exe, ".NET kullanıcı ayarları")
        } else {
            [
                ("-updater", "Güncelleme önbelleği"),
                ("_updater", "Güncelleme önbelleği"),
                ("-cache", "Uygulama önbelleği"),
                ("_cache", "Uygulama önbelleği"),
                (".cache", "Uygulama önbelleği"),
                ("-logs", "Uygulama günlükleri"),
                ("_logs", "Uygulama günlükleri"),
                (".exe.webview2", "WebView2 uygulama verileri"),
            ]
            .iter()
            .find_map(|(suffix, label)| name.strip_suffix(suffix).map(|base| (base, *label)))?
        }
    } else {
        let (stem, ext) = name.rsplit_once('.')?;
        match ext {
            "ini" | "cfg" | "conf" | "config" | "json" | "toml" | "yaml" | "yml" => (
                stem.strip_suffix(".exe").unwrap_or(stem),
                "Uygulama ayar dosyası",
            ),
            "etl" | "trace" | "log" => (stem, "Uygulama günlüğü"),
            "lock" | "pid" => (stem, "Kilit veya işlem dosyası"),
            _ if ext.len() <= 4 && !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_digit()) => {
                (stem.strip_suffix(".log")?, "Arşivlenmiş günlük")
            }
            _ => return None,
        }
    };
    let key = compact_app_name(base);
    let (_, token) = aliases.iter().find(|(alias, _)| *alias == key)?;
    Some(format!("{purpose} • {token}"))
}

pub(super) fn executable_for_install(value: &str, install: &str) -> Option<String> {
    if !value.to_ascii_lowercase().ends_with(".exe")
        || !owned_path(value, install)
        || is_shared_launcher_or_host(value)
    {
        return None;
    }
    let path = expand_windows_env_vars(value);
    Some(Path::new(&path).file_name()?.to_str()?.to_lowercase())
}

// Only enumerate individual values keyed by a full executable path.
// Never offer the containing Windows preference key.
#[cfg(windows)]
pub(super) fn executable_preferences(
    install: &str,
    binaries: &mut HashSet<String>,
) -> Vec<LeftoverItem> {
    use winreg::{
        enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ},
        RegKey,
    };
    let mut items = Vec::new();
    let layers = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
    for (hive, prefix, subkey, reason) in [
        (
            HKEY_CURRENT_USER,
            "HKCU",
            layers,
            "Kullanıcı uyumluluk ayarları",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            layers,
            "Sistem uyumluluk ayarları",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\DirectX\UserGpuPreferences",
            "Grafik işlemcisi tercihi",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted",
            "Kalıcı uyumluluk kaydı",
        ),
    ] {
        let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for (name, _) in key.enum_values().take(4096).flatten() {
            let Some(exe) = executable_for_install(&name, install) else {
                continue;
            };
            let path = format!(r"{prefix}:\{subkey}::{name}");
            if !is_safe_registry_path(&path) {
                continue;
            }
            binaries.insert(exe);
            items.push(LeftoverItem {
                decision: Decision::from_source(policy::Source::Preference),
                id: random_id("lo_pref"),
                category: LeftoverCategory::Registry,
                kind: "registry_value".into(),
                path,
                size_bytes: 0,
                confidence: LeftoverConfidence::Probable,
                score: 78,
                selected_by_default: false,
                reason: reason.into(),
                match_detail: format!("Kurulum klasöründeki çalıştırılabilir dosya ({name})"),
                risk_flags: vec!["Uygulamaya özel Windows tercihi".into()],
                registry: None,
            });
        }
    }
    items
}

#[cfg(windows)]
pub(super) fn nested_preferences(
    key: &winreg::RegKey,
    path: &str,
    flags: u32,
    budget: &mut usize,
    inspect: &mut impl FnMut(&winreg::RegKey, &str),
) {
    // Two additional levels beneath an identified product or vendor.
    for sub in key.enum_keys().take(64).flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(child) = key.open_subkey_with_flags(&sub, flags) else {
            continue;
        };
        let child_path = format!(r"{path}\{sub}");
        inspect(&child, &child_path);
        for version in child.enum_keys().take(32).flatten() {
            if *budget == 0 {
                break;
            }
            *budget -= 1;
            if let Ok(inner) = child.open_subkey_with_flags(&version, flags) {
                inspect(&inner, &format!(r"{child_path}\{version}"));
            }
        }
    }
}

pub(super) fn report_dumps(report: &Path) -> Vec<LeftoverItem> {
    let Some(root) = report.parent() else {
        return Vec::new();
    };
    if crate::windows_system::has_reparse_ancestor_or_file(root) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .take(64)
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let extension = path.extension()?.to_str()?.to_ascii_lowercase();
            if !matches!(extension.as_str(), "dmp" | "mdmp" | "hdmp") {
                return None;
            }
            dump_item(&path, "Uygulamaya ait Windows hata raporunun eki")
        })
        .collect()
}

fn dump_item(path: &Path, detail: &str) -> Option<LeftoverItem> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || crate::windows_system::is_path_reparse_or_offline(path) {
        return None;
    }
    Some(LeftoverItem {
        decision: Default::default(),
        id: random_id("lo_dump"),
        category: LeftoverCategory::FileSystem,
        kind: "file".into(),
        path: path.to_str()?.into(),
        size_bytes: meta.len(),
        confidence: LeftoverConfidence::Review,
        score: 58,
        selected_by_default: false,
        reason: "Çökme dökümü".into(),
        match_detail: detail.into(),
        risk_flags: vec!["Tanılama verileri silinecek".into()],
        registry: None,
    })
}

// A WER AppPath identifies a binary, but another app can use the same
// executable name. Never automatically select a dump based on its filename.
pub(super) fn crash_dumps(root: &Path, binaries: &HashSet<String>) -> Vec<LeftoverItem> {
    if binaries.is_empty()
        || !root.is_absolute()
        || crate::windows_system::has_reparse_ancestor_or_file(root)
    {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .take(4096)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().to_str()?.to_lowercase();
            let (stem, extension) = name.rsplit_once('.')?;
            if !matches!(extension, "dmp" | "mdmp" | "hdmp") {
                return None;
            }
            let (exe, pid) = stem.rsplit_once('.')?;
            if !binaries.contains(exe)
                || !pid.bytes().all(|b| b.is_ascii_digit())
                || pid.parse::<u32>().ok()? == 0
            {
                return None;
            }
            let mut item = dump_item(
                &entry.path(),
                "Windows kaydındaki uygulama dosyasıyla eşleşiyor",
            )?;
            item.risk_flags
                .push("Başka bir uygulama aynı dosya adını kullanabilir".into());
            Some(item)
        })
        .collect()
}

// Mirror only a specific installation below a known Program Files root.
// Never offer VirtualStore itself, a drive root or a shared vendor tree.
pub(super) fn virtual_store(local: &Path, install: &Path) -> Option<LeftoverItem> {
    if !local.is_absolute()
        || !install.is_absolute()
        || install
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let normalized = normalize_lexical(install)
        .to_str()?
        .replace('/', "\\")
        .to_lowercase();
    let (_, tail) = normalized.split_once(":\\")?;
    let known_root = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .any(|key| {
            std::env::var(key).is_ok_and(|base| {
                let base = base.replace('/', "\\").to_lowercase();
                let base = base.trim_end_matches('\\');
                base.len() > 3 && normalized.starts_with(&format!("{base}\\"))
            })
        });
    if !known_root || tail.contains(':') || tail.starts_with('\\') {
        return None;
    }
    let path = local.join("VirtualStore").join(tail);
    if !is_safe_force_uninstall_dir(&path)
        || crate::windows_system::has_reparse_ancestor_or_file(&path)
        || !path.is_dir()
        || crate::security::is_protected_browser_data_path(path.to_str()?)
    {
        return None;
    }
    Some(LeftoverItem {
        decision: Default::default(),
        id: random_id("lo_virtual"),
        category: LeftoverCategory::FileSystem,
        kind: "directory".into(),
        path: path.to_str()?.into(),
        size_bytes: dir_size_bounded(&path, 2000),
        confidence: LeftoverConfidence::Probable,
        score: 82,
        selected_by_default: false,
        reason: "Windows VirtualStore".into(),
        match_detail: format!("Kurulum yolunun sanal kopyası ({})", install.display()),
        risk_flags: vec!["Kullanıcı ayarları veya kayıtlı veriler içerebilir".into()],
        registry: None,
    })
}

pub(super) fn excluded_paths(settings: &crate::settings::AppSettings) -> Vec<String> {
    normalize_exclusions(&settings.excluded_paths)
}

pub(super) fn normalize_exclusions(paths: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in paths {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw = trimmed.trim_start_matches(r"\\?\");
        let norm = normalize_lexical(Path::new(raw))
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if norm.len() > 2 && !out.contains(&norm) {
            out.push(norm.clone());
        }
        #[cfg(windows)]
        if let Ok(long_path) = crate::windows_system::resolve_long_path_no_follow(Path::new(raw)) {
            let long_norm = crate::windows_system::comparable_windows_path(&long_path);
            if long_norm.len() > 2 && !out.contains(&long_norm) {
                out.push(long_norm);
            }
        }
    }
    out
}
