use super::*;
use identity::Identity;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Decision {
    pub selectable: bool,
    pub evidence: Vec<String>,
    #[serde(skip)]
    pub(super) source: Source,
    // Never accept an authorization from IPC, serialized history or a pending scan.
    #[serde(skip)]
    proof: Option<Box<Proof>>,
}
#[derive(Clone, Debug, Default)]
pub(super) enum Source {
    #[default]
    Hint,
    Profile,
    Executable(String),
    Command(String),
    Preference,
    Report(#[allow(dead_code)] String),
    Task(String),
    Service(String),
}
#[derive(Clone, Debug)]
#[allow(dead_code)]
struct Proof {
    operation: String,
    owner: Identity,
    target: String,
    category: LeftoverCategory,
    kind: String,
    stamp: [u8; 32],
    issued: Instant,
}

fn inspect_tree(
    path: &Path,
    job: &Job,
    mut visit: impl FnMut(&Path, bool, (u64, u64, u32), Option<[u8; 32]>),
) -> Option<[u8; 32]> {
    if !path.is_absolute() || crate::windows_system::has_reparse_ancestor_or_file(path) {
        return None;
    }
    let mut stack = vec![path.to_owned()];
    let mut digest = Sha256::new();
    let mut count = 0;
    while let Some(p) = stack.pop() {
        if !job.step() || crate::windows_system::is_path_reparse_or_offline(&p) {
            return None;
        }
        let meta = std::fs::symlink_metadata(&p)
            .inspect_err(|e| job.io(e))
            .ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if meta.is_dir() {
            let (vol, index, links) = crate::windows_system::file_identity(&p)?;
            visit(&p, true, (vol, index, links), None);
            digest.update(format!("D|{:?}|{vol}|{index}", p));
            let mut children = Vec::new();
            for child in std::fs::read_dir(&p).inspect_err(|e| job.io(e)).ok()? {
                count += 1;
                if count > 8192 || job.cancelled() {
                    job.issue("Klasör doğrulama sınırı");
                    return None;
                }
                children.push(child.inspect_err(|e| job.io(e)).ok()?.path());
            }
            children.sort();
            stack.extend(children);
        } else if meta.is_file() {
            // REVIEW #3: Hash full file contents from a non-following, write-denying handle.
            let (info, content_hash) = crate::windows_system::read_verified_file_digest(&p)?;
            if info.links != 1 {
                return None;
            }
            visit(&p, false, (info.volume, info.index, info.links), Some(content_hash));
            digest.update(format!("F|{:?}|{}|{}", p, info.volume, info.index));
            digest.update(content_hash);
        } else {
            return None;
        }
    }
    Some(digest.finalize().into())
}

fn tree(path: &Path, job: &Job) -> Option<[u8; 32]> {
    inspect_tree(path, job, |_, _, _, _| {})
}

// Delete only the names in the verified walk. A new child makes remove_dir fail
// rather than being silently swept up by a recursive delete.
/// SPEC §2.6 pure scoring helper.
/// Each signal counts at most once; `ExactName` and `Token` are mutually exclusive.
#[allow(dead_code)]
pub(crate) fn compute_score(signals: &[Signal]) -> u8 {
    let mut has_direct = false;
    let mut has_pre = false;
    let mut has_exact = false;
    let mut has_pub = false;
    let mut has_tok = false;
    for s in signals {
        match s {
            Signal::Direct => has_direct = true,
            Signal::PreExisting => has_pre = true,
            Signal::ExactName => has_exact = true,
            Signal::Publisher => has_pub = true,
            Signal::Token => has_tok = true,
            Signal::Hint => {}
        }
    }
    let mut total: u16 = 0;
    if has_direct {
        total += 65;
    }
    if has_pre {
        total += 30;
    }
    if has_exact {
        total += 12;
    } else if has_tok {
        total += 4;
    }
    if has_pub {
        total += 8;
    }
    total.min(100) as u8
}

/// SPEC §2.6 4-tier priority verdict table. First matching rule wins.
#[allow(dead_code)]
pub(crate) fn compute_verdict(
    signals: &[Signal],
    risks: &BTreeSet<Risk>,
    in_allowlist: bool,
    has_proof: bool,
    is_default_eligible: bool,
) -> Verdict {
    // Rule 1: protected / excluded / shared / unsafe / conflict -> Suppress
    if risks.iter().any(|r| {
        matches!(
            r,
            Risk::Protected | Risk::Excluded | Risk::Shared | Risk::UnsafePath | Risk::Conflict
        )
    }) {
        return Verdict {
            score: 0,
            confidence: LeftoverConfidence::Review,
            action: Action::Suppress,
            risks: risks.clone(),
        };
    }

    let raw_score = compute_score(signals);
    let has_direct = signals.contains(&Signal::Direct);
    let has_pre = signals.contains(&Signal::PreExisting);

    // Suppress publisher-only or generic token-only matches.
    let only_weak = !has_direct
        && !has_pre
        && !signals.contains(&Signal::ExactName)
        && !signals.contains(&Signal::Hint);
    if only_weak {
        return Verdict {
            score: 0,
            confidence: LeftoverConfidence::Review,
            action: Action::Suppress,
            risks: risks.clone(),
        };
    }

    // Rule 2: no Direct, inferred, incomplete, changed, unsupported, unverified, or missing proof stamp
    let has_rule2_risk = risks.iter().any(|r| {
        matches!(
            r,
            Risk::Inferred | Risk::Incomplete | Risk::Changed | Risk::Unsupported | Risk::Unverified
        )
    });
    if !has_direct || has_rule2_risk || (in_allowlist && !has_proof) {
        return Verdict {
            score: raw_score.min(59),
            confidence: LeftoverConfidence::Review,
            action: Action::ReportOnly,
            risks: risks.clone(),
        };
    }

    // Rule 3: Direct present, but no PreExisting, or UserData risk, or outside allowlist
    if !has_pre || risks.contains(&Risk::UserData) || !in_allowlist {
        return Verdict {
            score: raw_score.min(94),
            confidence: LeftoverConfidence::Probable,
            action: Action::ReportOnly,
            risks: risks.clone(),
        };
    }

    // Rule 4: 95..=100, Direct + PreExisting, riskless, valid Proof, allowlisted
    let action = if is_default_eligible {
        Action::Default
    } else {
        Action::Manual
    };
    Verdict {
        score: raw_score.clamp(95, 100),
        confidence: LeftoverConfidence::Certain,
        action,
        risks: risks.clone(),
    }
}

pub(super) fn remove_permanent(item: &LeftoverItem, job: &Job) -> std::io::Result<()> {
    let interrupted = || std::io::Error::from(std::io::ErrorKind::Interrupted);
    let proof = item.decision.proof.as_ref().ok_or_else(interrupted)?;
    let mut entries = Vec::new();
    let digest = inspect_tree(Path::new(&item.path), job, |path, is_dir, id, content_hash| {
        entries.push((path.to_path_buf(), is_dir, id, content_hash));
    });
    if digest != Some(proof.stamp) {
        return Err(interrupted());
    }
    for (path, is_dir, id, content_hash) in entries.into_iter().rev() {
        if !job.step()
            || crate::windows_system::has_reparse_ancestor_or_file(&path)
            || crate::windows_system::file_identity(&path) != Some(id)
        {
            return Err(interrupted());
        }
        #[cfg(windows)]
        {
            crate::windows_system::delete_verified_handle(&path, id.0, id.1, is_dir, content_hash)?;
        }
        #[cfg(not(windows))]
        {
            let _ = content_hash;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Verified handle deletion is only supported on Windows",
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn value(path: &str) -> Option<[u8; 32]> {
    let (k, v) = path.split_once("::")?;
    let raw = read_key(k)?.get_raw_value(v).ok()?;
    Some(reg_digest(&raw))
}
#[cfg(windows)]
fn read_key(k: &str) -> Option<winreg::RegKey> {
    use winreg::{enums::*, RegKey};
    let (hive, sub) = k.split_once(":\\")?;
    let root = match hive {
        "HKCU" => HKEY_CURRENT_USER,
        "HKLM" => HKEY_LOCAL_MACHINE,
        _ => return None,
    };
    let (view, sub) = if let Some(tail) = sub.strip_prefix("SOFTWARE\\WOW6432Node\\") {
        (KEY_WOW64_32KEY, format!("SOFTWARE\\{tail}"))
    } else {
        (KEY_WOW64_64KEY, sub.to_owned())
    };
    RegKey::predef(root)
        .open_subkey_with_flags(sub, KEY_READ | view)
        .ok()
}
#[cfg(windows)]
pub(super) fn reg_digest(raw: &winreg::RegValue) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(format!("{:?}", raw.vtype));
    d.update(&raw.bytes);
    d.finalize().into()
}
#[cfg(windows)]
pub(super) fn tasks_root() -> PathBuf {
    crate::windows_system::resolve_system32_binary("schtasks.exe").with_file_name("Tasks")
}

#[cfg(windows)]
fn task_stamp(item: &LeftoverItem) -> Option<[u8; 32]> {
    let Source::Task(expected) = &item.decision.source else {
        return None;
    };
    let rel = item.path.strip_prefix('\\')?;
    if rel.is_empty()
        || rel.to_lowercase().starts_with("microsoft\\")
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    let path = tasks_root().join(rel);
    if crate::windows_system::has_reparse_ancestor_or_file(&path)
        || path.metadata().ok()?.len() > 256 * 1024
    {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let text = decode_xml_text_bytes(&bytes).to_ascii_lowercase();
    let cmds = extract_task_xml_commands(&bytes);
    if cmds.len() != 1
        || expand_windows_env_vars(&cmds[0]) != *expected
        || text.matches("<exec>").count() != 1
        || [
            "<comhandler",
            "<sendemail",
            "<showmessage",
            "<!--",
            "<![cdata[",
        ]
        .iter()
        .any(|v| text.contains(v))
    {
        return None;
    }
    Some(Sha256::digest(&bytes).into())
}
#[cfg(windows)]
fn service_stamp(item: &LeftoverItem) -> Option<[u8; 32]> {
    let Source::Service(expected) = &item.decision.source else {
        return None;
    };
    if item.path.is_empty()
        || !item
            .path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return None;
    }
    // Live SCM state check: must be stopped with zero dependent services.
    if let Some(live) = crate::windows_system::query_service_live_state(&item.path) {
        if !live.is_stopped || live.dependent_count > 0 {
            return None;
        }
    }
    let key = read_key(&format!(
        r"HKLM:\SYSTEM\CurrentControlSet\Services\{}",
        item.path
    ))?;
    // Only an own-process, demand/auto-start service. Never a driver or shared host.
    if key.get_value::<u32, _>("Type").ok()? != 16
        || !matches!(key.get_value::<u32, _>("Start").ok()?, 2 | 3)
        || key.get_value::<String, _>("ImagePath").ok()? != *expected
    {
        return None;
    }
    let mut values = key.enum_values().collect::<Result<Vec<_>, _>>().ok()?;
    values.sort_by(|a, b| a.0.cmp(&b.0));
    let mut digest = Sha256::new();
    for (name, raw) in values {
        digest.update(name);
        digest.update(reg_digest(&raw))
    }
    Some(digest.finalize().into())
}
fn stamp(item: &LeftoverItem, job: &Job) -> Option<[u8; 32]> {
    match item.category {
        LeftoverCategory::FileSystem | LeftoverCategory::Shortcut => {
            tree(Path::new(&item.path), job)
        }
        #[cfg(windows)]
        LeftoverCategory::Registry if item.kind == "registry_value" => value(&item.path),
        #[cfg(windows)]
        LeftoverCategory::Service => service_stamp(item),
        #[cfg(windows)]
        LeftoverCategory::ScheduledTask => task_stamp(item),
        #[cfg(windows)]
        LeftoverCategory::Environment => value(r"HKCU:\Environment::Path"),
        _ => None,
    }
}
fn exe_match(id: &Identity, path: &str) -> bool {
    id.snapshot
        .executables
        .iter()
        .any(|exe| exe.eq_ignore_ascii_case(path.trim_matches('"')))
}
fn is_empty_dir(path: &Path) -> bool {
    let Ok(mut rd) = std::fs::read_dir(path) else {
        return false;
    };
    rd.next().is_none()
}

fn is_plain_desktop_or_start_menu_lnk(path: &Path) -> bool {
    let low = normalize_lexical(path)
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if low.contains(r"\startup\")
        || low.contains(r"\recent\")
        || low.contains(r"\quick launch\")
        || low.contains(r"\taskbar\")
    {
        return false;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    is_plain_local_lnk_bytes(&bytes)
}

fn allowed(item: &LeftoverItem, id: &Identity) -> bool {
    let p = Path::new(&item.path);
    match item.category {
        // SPEC §2.7: UWP/extension/profile data is strictly ReportOnly.
        LeftoverCategory::FileSystem if matches!(id.program.kind.as_str(), "extension" | "uwp") => {
            false
        }
        LeftoverCategory::FileSystem => {
            if !id.root_inferred && item.path.eq_ignore_ascii_case(&id.root) {
                let leaf = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                let name = compact_app_name(leaf);
                return id.snapshot.root_id.is_some()
                    && id.snapshot.root_id == crate::windows_system::file_identity(p)
                    && is_empty_dir(p)
                    && !is_short_or_common_runtime_token(&name)
                    && !is_stopword(&name)
                    && normalize_publisher_name(leaf)
                        != normalize_publisher_name(&id.program.publisher)
                    && !id.snapshot.executables.is_empty()
                    && compact_app_name(&strip_version_and_qualifiers(&id.program.name)) == name;
            }
            // Non-empty children, WER, dumps, VirtualStore, storage hints -> ReportOnly.
            false
        }
        LeftoverCategory::Shortcut => {
            item.kind == "lnk_file"
                && is_plain_desktop_or_start_menu_lnk(p)
                && parse_lnk_target_path(p).is_some_and(|exe| {
                    exe_match(id, &exe) && matches!(Path::new(&exe).try_exists(), Ok(false))
                })
        }
        LeftoverCategory::Registry if item.kind == "registry_value" => {
            let Some((key_part, name)) = item.path.split_once("::") else {
                return false;
            };
            if let Some(reg_id) = RegKeyId::parse(key_part) {
                if crate::security::is_protected_registry_write_subkey(&reg_id.subkey) {
                    return false;
                }
            }
            match &item.decision.source {
                Source::Preference => exe_match(id, name),
                Source::Executable(exe) => exe_match(id, exe),
                Source::Command(cmd) => crate::security::parse_direct_exe_command(cmd)
                    .is_some_and(|(exe, _)| exe_match(id, &exe)),
                _ => false,
            }
        }
        LeftoverCategory::Service => matches!(&item.decision.source, Source::Service(cmd) if
            is_safe_third_party_service_image(cmd, &id.root)
            && crate::security::parse_direct_exe_command(cmd)
                .is_some_and(|(exe, _)| exe_match(id, &exe) && matches!(Path::new(&exe).try_exists(), Ok(false)))),
        LeftoverCategory::ScheduledTask => matches!(&item.decision.source, Source::Task(exe) if
            exe_match(id, exe) && matches!(Path::new(exe).try_exists(), Ok(false))),
        LeftoverCategory::Environment => {
            !id.root.is_empty() && item.path.eq_ignore_ascii_case(&id.root)
        }
        // Registry key trees, Firewall rules, Associations -> strictly ReportOnly.
        _ => false,
    }
}
impl Decision {
    pub(super) fn from_source(source: Source) -> Self {
        Self {
            source,
            ..Self::default()
        }
    }

    /// Sets selectability strictly from a verified server-side `RegistryPlan`.
    pub(super) fn set_registry_selectable(&mut self, selectable: bool) {
        self.selectable = selectable;
    }
}
fn item_provider(category: LeftoverCategory) -> Provider {
    match category {
        LeftoverCategory::FileSystem => Provider::Files,
        LeftoverCategory::Shortcut => Provider::Links,
        LeftoverCategory::Registry => Provider::Registry,
        LeftoverCategory::ScheduledTask => Provider::Tasks,
        LeftoverCategory::Service => Provider::Services,
        LeftoverCategory::Environment => Provider::Environment,
        LeftoverCategory::Firewall => Provider::Firewall,
    }
}

/// Checks that mandatory providers (`Inventory` and the item's own provider) are `Complete`
/// when reported in `job.coverage()` or `id.snapshot.coverage`.
fn mandatory_providers_complete(item: &LeftoverItem, id: &Identity, job: &Job) -> bool {
    let prov = item_provider(item.category);
    for res in job.coverage().iter().chain(id.snapshot.coverage.iter()) {
        if (res.provider == Provider::Inventory || res.provider == prov)
            && res.coverage != Coverage::Complete
        {
            return false;
        }
    }
    true
}

/// REVIEW #1: Computes the canonical baseline digest for a pre-uninstall directory record.
pub(crate) fn dir_baseline_digest(path: &Path, id: FileId) -> [u8; 32] {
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

/// REVIEW #1: Verifies that `item` matches an authentic pre-uninstall `Baseline` in
/// `id.snapshot.before` (same V2 operation, object identity, and content/value digest).
/// Objects created after uninstall (e.g. a newly dropped `.lnk` or `Run` value) return `false`.
pub(super) fn matches_preexisting_baseline(
    item: &LeftoverItem,
    id: &Identity,
    job: &Job,
) -> bool {
    if id.snapshot.version != 2 || id.snapshot.operation.is_empty() {
        return false;
    }
    let item_path = Path::new(&item.path);
    match item.category {
        LeftoverCategory::FileSystem if item.kind == "directory" => {
            let Some((vol, idx, _)) = crate::windows_system::file_identity(item_path) else {
                return false;
            };
            let fid = FileId {
                volume: vol,
                index: idx,
            };
            let expected_digest = dir_baseline_digest(item_path, fid);
            let item_norm = normalize_lexical(item_path)
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            id.snapshot.before.iter().any(|b| match &b.target {
                Target::Fs { path, id: bid } => {
                    let b_norm = normalize_lexical(path)
                        .to_string_lossy()
                        .replace('/', "\\")
                        .trim_end_matches('\\')
                        .to_ascii_lowercase();
                    *bid == fid && b_norm == item_norm && b.digest == expected_digest
                }
                _ => false,
            })
        }
        LeftoverCategory::Shortcut => {
            let Some((info, content_digest)) =
                crate::windows_system::read_verified_file_digest(item_path)
            else {
                return false;
            };
            let fid = FileId {
                volume: info.volume,
                index: info.index,
            };
            let item_norm = normalize_lexical(item_path)
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            id.snapshot.before.iter().any(|b| match &b.target {
                Target::Fs { path, id: bid } => {
                    let b_norm = normalize_lexical(path)
                        .to_string_lossy()
                        .replace('/', "\\")
                        .to_ascii_lowercase();
                    *bid == fid && b_norm == item_norm && b.digest == content_digest
                }
                _ => false,
            })
        }
        #[cfg(windows)]
        LeftoverCategory::Registry if item.kind == "registry_value" => {
            let Some((key_str, val_name)) = item.path.split_once("::") else {
                return false;
            };
            let Some(reg_id) = RegKeyId::parse(key_str) else {
                return false;
            };
            let Some(cur_digest) = value(&item.path) else {
                return false;
            };
            id.snapshot.before.iter().any(|b| match &b.target {
                Target::Reg {
                    key,
                    value: Some(bv),
                } => {
                    key.hive == reg_id.hive
                        && key.view == reg_id.view
                        && key.subkey.eq_ignore_ascii_case(&reg_id.subkey)
                        && bv == val_name
                        && b.digest == cur_digest
                }
                _ => false,
            })
        }
        #[cfg(windows)]
        LeftoverCategory::Environment => {
            let Some(cur_digest) = value(r"HKCU:\Environment::Path") else {
                return false;
            };
            id.snapshot.before.iter().any(|b| match &b.target {
                Target::Reg {
                    key,
                    value: Some(bv),
                } => {
                    key.hive == Hive::Hkcu
                        && key.subkey.eq_ignore_ascii_case("Environment")
                        && bv.eq_ignore_ascii_case("Path")
                        && b.digest == cur_digest
                }
                _ => false,
            })
        }
        #[cfg(windows)]
        LeftoverCategory::ScheduledTask => {
            let Some(cur_digest) = task_stamp(item) else {
                return false;
            };
            id.snapshot.before.iter().any(|b| match &b.target {
                Target::Task(name) => name.eq_ignore_ascii_case(&item.path) && b.digest == cur_digest,
                _ => false,
            })
        }
        #[cfg(windows)]
        LeftoverCategory::Service => {
            let Some(cur_digest) = service_stamp(item) else {
                return false;
            };
            id.snapshot.before.iter().any(|b| match &b.target {
                Target::Service(name) => {
                    name.eq_ignore_ascii_case(&item.path) && b.digest == cur_digest
                }
                _ => false,
            })
        }
        _ => {
            let _ = job;
            false
        }
    }
}

pub(super) fn apply(items: &mut [LeftoverItem], identity: Option<&Identity>, job: &Job) {
    let paths = items
        .iter()
        .filter(|it| {
            matches!(
                it.category,
                LeftoverCategory::FileSystem | LeftoverCategory::Shortcut
            )
        })
        .map(|it| it.path.to_lowercase())
        .collect::<Vec<_>>();
    for item in items {
        item.selected_by_default = false;
        let in_allowlist = identity.is_some_and(|id| !job.cancelled() && allowed(item, id));
        let pre_existing = identity.is_some_and(|id| {
            in_allowlist && matches_preexisting_baseline(item, id, job)
        });
        let providers_ok = identity.is_some_and(|id| mandatory_providers_complete(item, id, job));

        let proof = if in_allowlist && pre_existing && providers_ok {
            identity.and_then(|id| {
                if job.cancelled() {
                    return None;
                }
                if item.kind == "directory" {
                    let prefix = format!("{}\\", item.path.trim_end_matches('\\').to_lowercase());
                    if paths.iter().any(|p| p.starts_with(&prefix)) {
                        return None;
                    }
                }
                let stamp = stamp(item, job)?;
                #[cfg(windows)]
                if let Source::Command(expected) | Source::Executable(expected) =
                    &item.decision.source
                {
                    let (key, name) = item.path.split_once("::")?;
                    if read_key(key)?.get_value::<String, _>(name).ok()?.as_str()
                        != expected.as_str()
                    {
                        return None;
                    }
                }
                Some(Box::new(Proof {
                    operation: id.snapshot.operation.clone(),
                    owner: id.clone(),
                    stamp,
                    kind: item.kind.clone(),
                    target: item.path.clone(),
                    category: item.category,
                    issued: Instant::now(),
                }))
            })
        } else {
            None
        };

        // REVIEW #1: Route every candidate through SPEC §2.6 compute_verdict().
        let mut signals = Vec::new();
        if in_allowlist {
            signals.push(Signal::Direct);
        }
        if pre_existing {
            signals.push(Signal::PreExisting);
        }
        if !in_allowlist {
            signals.push(Signal::Hint);
        }

        let mut risks = BTreeSet::new();
        if let Some(id) = identity {
            if id.root_inferred {
                risks.insert(Risk::Inferred);
            }
            if !providers_ok {
                risks.insert(Risk::Incomplete);
            }
        }
        if in_allowlist && pre_existing && providers_ok && proof.is_none() {
            risks.insert(Risk::Unverified);
        }

        let is_default_eligible = item.category == LeftoverCategory::Shortcut
            && is_plain_desktop_or_start_menu_lnk(Path::new(&item.path))
            && item.risk_flags.is_empty();
        let verdict = compute_verdict(
            &signals,
            &risks,
            in_allowlist,
            proof.is_some(),
            is_default_eligible,
        );

        let selectable = matches!(verdict.action, Action::Manual | Action::Default) && proof.is_some();
        item.decision.selectable = selectable;
        item.decision.proof = if selectable { proof } else { None };
        item.score = if selectable {
            verdict.score
        } else {
            item.score.min(verdict.score)
        };
        item.confidence = verdict.confidence;
        item.selected_by_default = matches!(verdict.action, Action::Default) && selectable;

        if selectable {
            item.decision
                .evidence
                .push("Kaldırma öncesi kimlik doğrulandı".into());
            if !item.selected_by_default && item.risk_flags.is_empty() {
                item.risk_flags.push("Yalnızca elle seçim".into());
            }
        } else if in_allowlist && !pre_existing {
            if !item.risk_flags.iter().any(|f| f.contains("ön kayıt")) {
                item.risk_flags
                    .push("Yalnızca rapor • kaldırma öncesi ön kayıt yok".into());
            }
        } else if !item.risk_flags.iter().any(|f| f.contains("Yalnızca rapor")) {
            item.risk_flags
                .push("Yalnızca rapor • silme doğrulanamadı".into());
        }
    }
}

pub(super) fn unchanged(item: &LeftoverItem, job: &Job) -> bool {
    item.decision
        .proof
        .as_ref()
        .is_some_and(|proof| stamp(item, job) == Some(proof.stamp))
}
pub(super) fn valid(
    item: &LeftoverItem,
    req: &(String, String, String),
    active: &[InstalledProgram],
    job: &Job,
) -> bool {
    let Some(proof) = &item.decision.proof else {
        return false;
    };
    let id = &proof.owner;
    if id.created.elapsed().as_secs() > 2700
        || crate::settings::is_program_excluded(
            &id.program.name,
            &id.root,
            &crate::settings::load_settings_sync(),
        )
    {
        return false;
    }
    proof.target == item.path
        && proof.category == item.category
        && proof.kind == item.kind
        && proof.operation == id.snapshot.operation
        && id.program.id == req.0
        && id.program.name == req.1
        && id.program.kind == req.2
        && !job.cancelled()
        && !identity::conflicts(id, active)
        && allowed(item, id)
        && matches_preexisting_baseline(item, id, job)
        && mandatory_providers_complete(item, id, job)
        && stamp(item, job) == Some(proof.stamp)
}
#[cfg(windows)]
pub(super) fn expected(item: &LeftoverItem) -> Option<[u8; 32]> {
    item.decision.proof.as_ref().map(|p| p.stamp)
}

pub(super) fn pending(item: &LeftoverItem) -> Option<PendingLeftoverScan> {
    let id = &item.decision.proof.as_ref()?.owner;
    let p = &id.program;
    Some(PendingLeftoverScan {
        program_id: p.id.clone(),
        program_name: p.name.clone(),
        kind: p.kind.clone(),
        install_location: id.root.clone(),
        publisher: p.publisher.clone(),
        registry_path: p.registry_path.clone(),
        snapshot: Some(id.for_restart()),
        browser: id.snapshot.browser.clone(),
        profile: id.snapshot.profile.clone(),
        reason: "locked_rescan".into(),
        ..Default::default()
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;
    fn owner(root: &Path, kind: &str) -> Identity {
        let program = InstalledProgram {
            id: "Studio_1.0_x64__publisher".into(),
            name: "Studio".into(),
            kind: kind.into(),
            install_location: root.to_string_lossy().into_owned(),
            publisher: "Acme".into(),
            ..Default::default()
        };
        Identity {
            root: program.install_location.clone(),
            program,
            created: Instant::now(),
            root_inferred: false,
            snapshot: identity::Snapshot {
                version: 2,
                operation: "test".into(),
                executables: vec![root.join("worker.exe").to_string_lossy().to_lowercase()],
                root_id: crate::windows_system::file_identity(root),
                ..Default::default()
            },
        }
    }
    fn sample(path: &Path) -> LeftoverItem {
        LeftoverItem {
            decision: Decision::from_source(Source::Profile),
            id: "t".into(),
            category: LeftoverCategory::FileSystem,
            path: path.to_string_lossy().into_owned(),
            kind: "directory".into(),
            size_bytes: 0,
            confidence: LeftoverConfidence::Certain,
            score: 99,
            selected_by_default: true,
            reason: "fixture".into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
        registry: None,
        }
    }
    fn active() -> Vec<InstalledProgram> {
        vec![InstalledProgram {
            id: "Other_pub".into(),
            kind: "uwp".into(),
            ..Default::default()
        }]
    }
    fn scope(i: &Identity) -> (String, String, String) {
        (
            i.program.id.clone(),
            i.program.name.clone(),
            i.program.kind.clone(),
        )
    }

    #[tokio::test]
    async fn verified_lifecycle_preserves_other_and_replaced_files() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("SweeperFixtureStudio");
        fs::create_dir(&dir)?;
        let exe = dir.join("worker.exe");
        fs::write(&exe, "fixture")?;
        let other = tmp.path().join("other");
        fs::write(&other, "keep")?;
        let mut id = owner(&dir, "desktop");
        id.program.name = "SweeperFixtureStudio".into();
        id.program.id = random_id("studio");
        if let Some((vol, idx, _)) = crate::windows_system::file_identity(&dir) {
            let fid = FileId { volume: vol, index: idx };
            id.snapshot.before.push(Baseline {
                target: Target::Fs { path: dir.clone(), id: fid },
                binary: None,
                digest: dir_baseline_digest(&dir, fid),
            });
        }
        let req = LeftoverScanRequest {
            program_id: id.program.id.clone(),
            program_name: id.program.name.clone(),
            install_location: id.root.clone(),
            kind: "desktop".into(),
            level: LeftoverScanLevel::Safe,
            ..Default::default()
        };
        identity::publish(id);
        fs::remove_file(&exe)?;
        let report = scan_leftovers(req.clone(), &[]).await;
        let target = report
            .items
            .into_iter()
            .find(|item| item.path.eq_ignore_ascii_case(&req.install_location))
            .ok_or_else(|| std::io::Error::other("missing registered folder"))?;
        assert!(
            target.decision.selectable && !target.selected_by_default,
            "{:?} {:?}",
            report.issues,
            target.risk_flags
        );
        let mut clean = LeftoverCleanRequest {
            program_id: req.program_id.clone(),
            program_name: req.program_name.clone(),
            kind: req.kind.clone(),
            browser: String::new(),
            items: vec![target],
            delete_mode: LeftoverDeleteMode::Permanent,
            schedule_locked_on_reboot: false,
            registry_plan: None,
        };
        fs::write(dir.join("changed"), "personal")?;
        assert_eq!(
            clean_verified(clean.clone(), Job::default())
                .await
                .deleted_count,
            0
        );
        assert!(dir.join("changed").exists());
        fs::remove_file(dir.join("changed"))?;
        let report = scan_leftovers(req, &[]).await;
        clean.items = report
            .items
            .into_iter()
            .filter(|i| Path::new(&i.path) == dir)
            .collect();
        let result = clean_verified(clean, Job::default()).await;
        assert_eq!(result.deleted_count, 1, "{:?}", result.verification);
        assert!(!dir.exists() && other.exists());
        Ok(())
    }
    #[test]
    fn manual_profiles_are_never_automatic_or_replayable() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("Studio_publisher");
        fs::create_dir(&path)?;
        let id = owner(tmp.path(), "uwp");
        let job = Job::default();
        let mut items = [sample(&path)];
        apply(&mut items, Some(&id), &job);
        let item = &items[0];
        // SPEC §2.7: UWP/extension profile data is strictly report-only.
        assert!(
            !item.decision.selectable && !item.selected_by_default && !item.risk_flags.is_empty()
        );
        assert!(!valid(item, &scope(&id), &active(), &job));
        let replay: LeftoverItem = serde_json::from_slice(&serde_json::to_vec(item)?)?;
        assert!(!valid(&replay, &scope(&id), &active(), &job));
        assert!(!valid(
            item,
            &scope(&id),
            std::slice::from_ref(&id.program),
            &job
        ));
        fs::write(path.join("new.txt"), "personal")?;
        assert!(!valid(item, &scope(&id), &active(), &job));
        Ok(())
    }
    #[test]
    fn protected_descendant_and_shared_leaf_veto_parent() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("SweeperFixtureStudio");
        fs::create_dir(&dir)?;
        let mut id = owner(&dir, "desktop");
        id.program.name = "SweeperFixtureStudio".into();
        let job = Job::default();
        let mut items = [sample(&dir), sample(&dir.join("private"))];
        apply(&mut items, Some(&id), &job);
        assert!(items
            .iter()
            .all(|i| !i.decision.selectable && !i.selected_by_default));
        id.program.publisher = id.program.name.clone();
        apply(&mut items[..1], Some(&id), &job);
        assert!(!items[0].decision.selectable);
        assert!(identity::conflicts(
            &id,
            &[InstalledProgram {
                install_location: dir.join("sibling").to_string_lossy().into_owned(),
                ..Default::default()
            }]
        ));
        Ok(())
    }
    #[test]
    fn changed_registration_data_cannot_reuse_preview() {
        let mut v = winreg::RegValue {
            vtype: winreg::enums::REG_SZ,
            bytes: b"old".to_vec().into(),
        };
        let old = reg_digest(&v);
        v.bytes = b"new".to_vec().into();
        assert_ne!(old, reg_digest(&v));
        v.bytes = b"old".to_vec().into();
        v.vtype = winreg::enums::REG_EXPAND_SZ;
        assert_ne!(old, reg_digest(&v));
    }
    #[test]
    fn replacement_hardlinks_and_cancellation_fail_closed() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("data");
        fs::write(&path, "one")?;
        let job = Job::default();
        let before = tree(&path, &job);
        assert!(before.is_some());
        fs::rename(&path, tmp.path().join("old"))?;
        fs::write(&path, "one")?;
        assert_ne!(before, tree(&path, &job));
        fs::hard_link(&path, tmp.path().join("alias"))?;
        assert!(tree(&path, &job).is_none());
        job.cancel();
        assert!(tree(tmp.path(), &job).is_none());
        Ok(())
    }
    #[test]
    fn restart_scope_rejects_modified_or_unrelated_records() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let id = owner(tmp.path(), "desktop");
        let mut snapshot = id.for_restart();
        let mut req = LeftoverScanRequest {
            program_id: id.program.id.clone(),
            program_name: id.program.name.clone(),
            install_location: id.root.clone(),
            kind: "desktop".into(),
            ..Default::default()
        };
        assert!(identity::resume(&req, &snapshot).is_some());
        req.program_id.push('2');
        assert!(identity::resume(&req, &snapshot).is_none());
        req.program_id.pop();
        snapshot.sealed.push_str("ff");
        snapshot.sealed.replace_range(..2, "ff");
        assert!(identity::resume(&req, &snapshot).is_none());
        assert!(identity::resume(&req, &identity::Snapshot::default()).is_none());
        Ok(())
    }
    #[test]
    fn captured_executable_finds_dump_without_wer_and_never_selects_by_name() -> std::io::Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let id = owner(tmp.path(), "desktop");
        fs::write(tmp.path().join("worker.exe.99.dmp"), "demo")?;
        fs::write(tmp.path().join("otherworker.exe.99.dmp"), "wrong")?;
        let names = id
            .snapshot
            .executables
            .iter()
            .filter_map(|exe| deep::executable_for_install(exe, &id.root))
            .collect();
        assert!(deep::crash_dumps(tmp.path(), &HashSet::new()).is_empty());
        let mut items = deep::crash_dumps(tmp.path(), &names);
        assert_eq!(items.len(), 1);
        apply(&mut items, Some(&id), &Job::default());
        assert!(items[0].path.ends_with("worker.exe.99.dmp") && !items[0].decision.selectable);
        Ok(())
    }
    #[test]
    fn only_exact_known_broken_shortcut_can_be_preselected() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = Path::new(r"C:\SweeperFixtureUninstalled\Studio");
        let mut id = owner(root, "desktop");
        let link = tmp.path().join("BackgroundUpdate.lnk");
        let target = b"C:\\SweeperFixtureUninstalled\\Studio\\worker.exe\0";
        let off = 28 + target.len() as u32;
        let mut bytes = vec![0; 76];
        bytes[0] = 76;
        bytes[20] = 2;
        for n in [off + 1, 28, 1, 0, 28, 0, off] {
            bytes.extend(n.to_le_bytes())
        }
        bytes.extend(target);
        bytes.push(0);
        fs::write(&link, &bytes)?;
        if let Some((info, digest)) = crate::windows_system::read_verified_file_digest(&link) {
            id.snapshot.before.push(Baseline {
                target: Target::Fs {
                    path: link.clone(),
                    id: FileId { volume: info.volume, index: info.index },
                },
                binary: Some(root.join("worker.exe")),
                digest,
            });
        }
        let job = Job::default();
        let mut items = scan_broken_shortcuts_parallel(
            &[tmp.path().to_owned()],
            &id.root,
            None,
            "Studio",
            "test",
            LeftoverScanLevel::Safe,
            &job,
        );
        assert_eq!(items.len(), 1);
        apply(&mut items, Some(&id), &job);
        assert!(items[0].selected_by_default);
        fs::write(&link, b"broken")?;
        assert!(!valid(&items[0], &scope(&id), &active(), &job));
        Ok(())
    }
}
