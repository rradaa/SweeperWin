use super::*;
use std::collections::{BTreeMap, HashMap};

/// Canonical object-level key preventing registry value folding, view collisions,
/// and duplicate FileSystem/Shortcut counting.
fn canonical_object_key(item: &LeftoverItem) -> String {
    match item.category {
        LeftoverCategory::FileSystem | LeftoverCategory::Shortcut => {
            let p = Path::new(&item.path);
            let norm = normalize_lexical(p)
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            // Group files by NTFS (volume, index) when available.
            if let Some((vol, idx, _)) = crate::windows_system::file_identity(p) {
                format!("fs:{vol:016x}:{idx:016x}")
            } else {
                format!("fs_path:{norm}")
            }
        }
        LeftoverCategory::Registry => {
            // Split ONLY the first `::` that separates key from value name.
            // Preserves `None` (key), `Some("")` (default value), and value names containing `::`.
            let (key_part, val_opt) = match item.path.split_once("::") {
                Some((k, v)) => (k, Some(v)),
                None => (item.path.as_str(), None),
            };
            let key_id = RegKeyId::parse(key_part);
            let key_str = match key_id {
                Some(id) => format!(
                    "{:?}|{:?}|{}",
                    id.hive,
                    id.view,
                    id.subkey.to_ascii_lowercase()
                ),
                None => key_part.replace('/', "\\").to_ascii_lowercase(),
            };
            match val_opt {
                None => format!("reg_key:{key_str}"),
                Some(v) => format!("reg_val:{key_str}::{v}"),
            }
        }
        LeftoverCategory::ScheduledTask => {
            format!("task:{}", item.path.trim().to_ascii_lowercase())
        }
        LeftoverCategory::Service => {
            format!("service:{}", item.path.trim().to_ascii_lowercase())
        }
        LeftoverCategory::Environment => {
            format!(
                "env:{}",
                normalize_lexical(Path::new(&item.path))
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase()
            )
        }
        LeftoverCategory::Firewall => {
            format!("fw:{}", item.path.trim().to_ascii_lowercase())
        }
    }
}

/// Computes saturating total bytes across unique filesystem object IDs
/// so parent/child rows or duplicate references are never double-counted.
pub(super) fn unique_total_bytes(items: &[LeftoverItem]) -> u64 {
    let mut seen_ids: HashSet<(u64, u64)> = HashSet::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut dir_prefixes: Vec<String> = Vec::new();
    let mut total = 0u64;

    // Directories first so child files already accounted for under a directory are skipped.
    let mut fs_items: Vec<&LeftoverItem> = items
        .iter()
        .filter(|i| {
            matches!(
                i.category,
                LeftoverCategory::FileSystem | LeftoverCategory::Shortcut
            )
        })
        .collect();
    fs_items.sort_by_key(|i| if i.kind == "directory" { 0 } else { 1 });

    for item in fs_items {
        let p = Path::new(&item.path);
        let norm = normalize_lexical(p)
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if let Some((vol, idx, _)) = crate::windows_system::file_identity(p) {
            if !seen_ids.insert((vol, idx)) {
                continue;
            }
        } else if !seen_paths.insert(norm.clone()) {
            continue;
        }
        if dir_prefixes.iter().any(|pref| norm.starts_with(pref)) {
            continue;
        }
        total = total.saturating_add(item.size_bytes);
        if item.kind == "directory" {
            dir_prefixes.push(format!("{norm}\\"));
        }
    }
    total
}

/// Object-level deterministic merge.
/// - Same file seen as both `FileSystem` and `Shortcut` prefers `Shortcut`.
/// - Same path with conflicting object identity marks changed risk flag.
/// - Deduplicates evidence strings and sorts risk flags deterministically.
/// - Never promotes repeated or conflicting entries via higher score.
pub(super) fn merge(mut items: Vec<LeftoverItem>) -> Vec<LeftoverItem> {
    items.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.reason.cmp(&b.reason))
            .then_with(|| a.match_detail.cmp(&b.match_detail))
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut path_to_key: HashMap<String, String> = HashMap::new();
    let mut out = BTreeMap::<String, LeftoverItem>::new();

    for mut item in items {
        let k = canonical_object_key(&item);
        let norm_path = if matches!(
            item.category,
            LeftoverCategory::FileSystem | LeftoverCategory::Shortcut
        ) {
            Some(
                normalize_lexical(Path::new(&item.path))
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase(),
            )
        } else {
            None
        };
        if let Some(ref np) = norm_path {
            if let Some(prev_key) = path_to_key.get(np) {
                if prev_key != &k {
                    item.risk_flags
                        .push("Nesne kimliği değişmiş olabilir".into());
                }
            } else {
                path_to_key.insert(np.clone(), k.clone());
            }
        }

        let source_text = if item.match_detail.is_empty() {
            item.reason.clone()
        } else {
            format!("{} • {}", item.reason, item.match_detail)
        };

        if let Some(existing) = out.get_mut(&k) {
            if !existing.decision.evidence.contains(&source_text) {
                existing.decision.evidence.push(source_text);
            }
            existing.decision.evidence.sort();
            // Prefer `Shortcut` category when the same physical `.lnk` appears in both FS & Shortcut.
            if existing.category == LeftoverCategory::FileSystem
                && item.category == LeftoverCategory::Shortcut
            {
                existing.category = LeftoverCategory::Shortcut;
                existing.kind = item.kind;
            }
            if matches!(existing.decision.source, policy::Source::Hint) {
                existing.decision.source = item.decision.source;
            }
            existing.risk_flags.append(&mut item.risk_flags);
            existing.risk_flags.sort();
            existing.risk_flags.dedup();
            // Keep the smaller/more conservative score on merge conflict to never promote by repetition.
            existing.score = existing.score.min(item.score);
        } else {
            if !item.decision.evidence.contains(&source_text) {
                item.decision.evidence.push(source_text);
            }
            item.risk_flags.sort();
            item.risk_flags.dedup();
            out.insert(k, item);
        }
    }

    let mut merged: Vec<LeftoverItem> = out.into_values().collect();
    // SPEC §2.5 deterministic sort: score desc, size_bytes desc, canonical key asc.
    merged.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| canonical_object_key(a).cmp(&canonical_object_key(b)))
    });
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(path: &str, reason: &str) -> LeftoverItem {
        LeftoverItem {
            decision: Decision::default(),
            id: "fixture".into(),
            category: LeftoverCategory::Registry,
            kind: "registry_value".into(),
            path: path.into(),
            reason: reason.into(),
            match_detail: String::new(),
            risk_flags: Vec::new(),
            size_bytes: 0,
            score: 50,
            confidence: LeftoverConfidence::Review,
            selected_by_default: false,
            registry: None,
        }
    }

    #[test]
    fn order_does_not_promote_repeated_or_mix_views() {
        let a = sample(r"HKLM:\Software\Run::a", "a");
        let b = sample(r"HKLM:\SOFTWARE\Run::a", "b");
        let c = sample(r"HKLM:\Software\WOW6432Node\Run::a", "c");
        let d = sample(r"HKLM:\Software\Run::b", "d");
        let mut data = vec![a.clone(), a, b, c, d];
        let first = merge(data.clone());
        data.reverse();
        assert_eq!(first.len(), 3);
        assert_eq!(first[0].decision.evidence, merge(data)[0].decision.evidence);
        assert_eq!(first[0].decision.evidence.len(), 2);
        assert_eq!(first[0].score, 50);
    }

    #[test]
    fn registry_key_default_value_and_double_colon_stay_distinct() {
        let key = sample(r"HKLM:\SOFTWARE\Acme", "key");
        let default_val = sample(r"HKLM:\SOFTWARE\Acme::", "default");
        let literal_colons = sample(r"HKLM:\SOFTWARE\Acme::foo::bar", "literal");
        let merged = merge(vec![key, default_val, literal_colons]);
        assert_eq!(merged.len(), 3);
    }
}
