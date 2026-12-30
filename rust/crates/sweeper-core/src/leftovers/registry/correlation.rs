//! Bidirectional correlation graph, GUID/MSI packed-GUID normalization,
//! strict Windows command/path parsing, and evidence-family scoring (SPEC §2).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use super::{RegistryEvidence, RegistryEvidenceField};
use crate::leftovers::LeftoverConfidence;

/// Maximum evidence points per family as defined in SPEC §2.
pub const PTS_DIRECT_VERIFIED: u8 = 65;
pub const PTS_EXCLUSIVE_INSTALL_ROOT: u8 = 35;
pub const PTS_COMPONENT_CHAIN: u8 = 25;
pub const PTS_EXACT_PRODUCT_NAME: u8 = 15;
pub const PTS_PUBLISHER: u8 = 5;
pub const PTS_BOUNDARY_TOKEN: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuidRole {
    ProductCode,
    UpgradeCode,
    PackageCode,
    ComponentId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypedGuid {
    pub role: GuidRole,
    /// Canonical lowercase hyphenated form: `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
    pub canonical: String,
}

/// Normalizes standard GUIDs, braced GUIDs, and 32-hex MSI packed GUIDs into canonical form.
pub fn normalize_guid(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '{' || c == '}');
    if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes.get(8) != Some(&b'-')
            || bytes.get(13) != Some(&b'-')
            || bytes.get(18) != Some(&b'-')
            || bytes.get(23) != Some(&b'-')
        {
            return None;
        }
        let hex_only: String = trimmed.chars().filter(|c| *c != '-').collect();
        if hex_only.len() == 32 && hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(trimmed.to_ascii_lowercase());
        }
        return None;
    }
    None
}

/// Decodes a 32-character MSI packed GUID (reversed fields) into a canonical hyphenated GUID.
/// Example: `0123456789ABCDEF...` -> standard Windows Installer byte-swap rules.
pub fn decode_msi_packed_guid(packed: &str) -> Option<String> {
    let s = packed.trim();
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let rev = |slice: &str| -> String { slice.chars().rev().collect() };
    let rev_pairs = |slice: &str| -> String {
        let bytes = slice.as_bytes();
        let mut out = String::with_capacity(slice.len());
        let mut i = 0;
        while i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            out.push(bytes[i] as char);
            i += 2;
        }
        out
    };
    let d1 = rev(s.get(0..8)?);
    let d2 = rev(s.get(8..12)?);
    let d3 = rev(s.get(12..16)?);
    let d4 = rev_pairs(s.get(16..20)?);
    let d5 = rev_pairs(s.get(20..32)?);
    Some(format!("{d1}-{d2}-{d3}-{d4}-{d5}").to_ascii_lowercase())
}

/// Encodes a canonical hyphenated GUID into a 32-character MSI packed GUID.
pub fn encode_msi_packed_guid(guid: &str) -> Option<String> {
    let norm = normalize_guid(guid)?;
    let no_dash: String = norm.chars().filter(|c| *c != '-').collect();
    if no_dash.len() != 32 {
        return None;
    }
    let rev = |slice: &str| -> String { slice.chars().rev().collect() };
    let rev_pairs = |slice: &str| -> String {
        let bytes = slice.as_bytes();
        let mut out = String::with_capacity(slice.len());
        let mut i = 0;
        while i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            out.push(bytes[i] as char);
            i += 2;
        }
        out
    };
    let d1 = rev(no_dash.get(0..8)?);
    let d2 = rev(no_dash.get(8..12)?);
    let d3 = rev(no_dash.get(12..16)?);
    let d4 = rev_pairs(no_dash.get(16..20)?);
    let d5 = rev_pairs(no_dash.get(20..32)?);
    Some(format!("{d1}{d2}{d3}{d4}{d5}").to_ascii_lowercase())
}

/// Decodes a 16-byte little-endian Windows binary GUID into canonical hyphenated lowercase form.
pub fn decode_binary_guid(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

/// Scans arbitrary binary bytes with chunk overlap for valid 16-byte binary GUIDs
/// matching any target GUID in `targets`.
pub fn find_guid_in_binary_chunked(data: &[u8], targets: &HashSet<String>) -> Vec<String> {
    if data.len() < 16 || targets.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for start in 0..=data.len() - 16 {
        if let Some(slice) = data.get(start..start + 16) {
            if let Some(g) = decode_binary_guid(slice) {
                if targets.contains(&g) && seen.insert(g.clone()) {
                    found.push(g);
                }
            }
        }
    }
    found
}

/// Extracts UTF-16LE strings from `REG_SZ`, `REG_EXPAND_SZ`, or `REG_MULTI_SZ` raw bytes,
/// preserving each string in a `REG_MULTI_SZ` separately. Returns `Err` if malformed odd bytes.
pub fn decode_utf16_strings(reg_type: u32, raw_bytes: &[u8]) -> Result<Vec<String>, &'static str> {
    if !raw_bytes.len().is_multiple_of(2) {
        return Err("odd_utf16_byte_length");
    }
    let mut units = Vec::with_capacity(raw_bytes.len() / 2);
    let mut i = 0;
    while i + 1 < raw_bytes.len() {
        units.push(u16::from_le_bytes([raw_bytes[i], raw_bytes[i + 1]]));
        i += 2;
    }
    if reg_type == 7 {
        // REG_MULTI_SZ: split on NUL, skip trailing empty terminator.
        let mut out = Vec::new();
        for part in units.split(|u| *u == 0) {
            if part.is_empty() {
                continue;
            }
            let s = String::from_utf16(part).map_err(|_| "invalid_utf16_surrogate")?;
            out.push(s);
        }
        Ok(out)
    } else {
        // REG_SZ / REG_EXPAND_SZ: trim trailing NULs.
        let trimmed = match units.iter().position(|u| *u == 0) {
            Some(pos) => &units[..pos],
            None => &units[..],
        };
        let s = String::from_utf16(trimmed).map_err(|_| "invalid_utf16_surrogate")?;
        Ok(vec![s])
    }
}

/// Parsed command components rejecting carrier hosts (`cmd`, `rundll32`, `msiexec`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    pub executable: String,
    pub args: String,
    pub is_carrier: bool,
}

pub fn parse_windows_command(raw: &str) -> Option<ParsedCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let (exe, args) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        let e = after_quote.get(..end)?.trim();
        let a = after_quote.get(end + 1..)?.trim();
        (e, a)
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let idx = lower.find(".exe")?;
        let e = trimmed.get(..idx + 4)?.trim();
        let a = trimmed.get(idx + 4..)?.trim();
        if e.contains(' ') {
            // Unquoted path with spaces is ambiguous -> treat as hint only.
            return None;
        }
        (e, a)
    };
    if !exe.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let path = Path::new(exe);
    if has_short_name_segment(exe) {
        return None;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    let is_carrier = matches!(
        file_name.as_str(),
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "rundll32.exe"
            | "msiexec.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "regsvr32.exe"
            | "explorer.exe"
            | "conhost.exe"
    );
    // Reject relative paths for non-carrier executables.
    if !is_carrier && !path.is_absolute() {
        return None;
    }
    Some(ParsedCommand {
        executable: exe.to_string(),
        args: args.to_string(),
        is_carrier,
    })
}

pub fn has_short_name_segment(path: &str) -> bool {
    path.split(['\\', '/']).any(|seg| {
        let base = seg.split('.').next().unwrap_or(seg);
        if let Some((_, suffix)) = base.rsplit_once('~') {
            !suffix.is_empty() && suffix.len() <= 4 && suffix.bytes().all(|b| b.is_ascii_digit())
        } else {
            false
        }
    })
}

/// Windows case-insensitive component-boundary match:
/// `C:\Program Files\App` matches `C:\Program Files\App\foo.exe`,
/// NEVER `C:\Program Files\App2` or `C:\Program Files\App.old`.
pub fn path_matches_boundary(base: &str, candidate: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .trim_matches('"')
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let b = norm(base);
    let c = norm(candidate);
    if b.len() < 4 || c.len() < 4 {
        return false;
    }
    c == b || c.starts_with(&format!("{b}\\"))
}

/// Checks exact token match with word/path boundaries (`App` does not match `App2`).
pub fn matches_boundary_token(haystack: &str, token: &str) -> bool {
    let tok = token.trim().to_ascii_lowercase();
    if tok.len() < 3 {
        return false;
    }
    let hay = haystack.to_ascii_lowercase();
    let is_sep = |c: char| !c.is_alphanumeric();
    let mut start = 0;
    while let Some(rel) = hay.get(start..).and_then(|s| s.find(&tok)) {
        let idx = start + rel;
        let end = idx + tok.len();
        let left_ok = hay[..idx].chars().next_back().is_none_or(is_sep);
        let right_ok = hay[end..].chars().next().is_none_or(is_sep);
        if left_ok && right_ok {
            return true;
        }
        start = idx + tok.len().max(1);
    }
    false
}

/// Bidirectional correlation graph linking Product <-> Component <-> Client,
/// and App <-> ProgID <-> CLSID <-> Server <-> AppID/TypeLib.
#[derive(Debug, Default)]
pub struct CorrelationGraph {
    edges: HashMap<String, Vec<(String, String)>>, // node -> Vec<(relation, target)>
    direct_ownership: HashSet<String>,
    shared_nodes: HashSet<String>,
}

impl CorrelationGraph {
    pub fn add_edge(&mut self, from: &str, relation: &str, to: &str, bidirectional: bool) {
        let f = from.to_ascii_lowercase();
        let t = to.to_ascii_lowercase();
        let rel = relation.to_ascii_lowercase();
        self.edges
            .entry(f.clone())
            .or_default()
            .push((rel.clone(), t.clone()));
        if bidirectional {
            self.edges
                .entry(t)
                .or_default()
                .push((format!("rev:{rel}"), f));
        }
    }

    pub fn mark_direct_owner(&mut self, node: &str) {
        self.direct_ownership.insert(node.to_ascii_lowercase());
    }

    pub fn mark_shared(&mut self, node: &str) {
        self.shared_nodes.insert(node.to_ascii_lowercase());
    }

    /// Resolves all reachable nodes from `seed_nodes` using a fixed-point queue.
    /// Visited key is `(source, relation, target)` so cycles always terminate and
    /// reverse-order discoveries are resolved. Shared nodes never propagate ownership.
    /// Checks `cancel` at every queue and edge step.
    pub fn resolve(
        &self,
        seed_nodes: &[String],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<HashMap<String, Vec<String>>, super::RegistryError> {
        use std::sync::atomic::Ordering;
        let mut chains: HashMap<String, Vec<String>> = HashMap::new();
        let mut visited_edges: HashSet<(String, String, String)> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();

        for seed in seed_nodes {
            if cancel.load(Ordering::Acquire) {
                return Err(super::RegistryError::Cancelled);
            }
            let s = seed.to_ascii_lowercase();
            chains.insert(s.clone(), vec![s.clone()]);
            queue.push_back(s);
        }

        while let Some(src) = queue.pop_front() {
            if cancel.load(Ordering::Acquire) {
                return Err(super::RegistryError::Cancelled);
            }
            if self.shared_nodes.contains(&src) {
                continue;
            }
            let Some(neighbors) = self.edges.get(&src) else {
                continue;
            };
            let base_chain = chains.get(&src).cloned().unwrap_or_default();
            for (rel, dst) in neighbors {
                if cancel.load(Ordering::Acquire) {
                    return Err(super::RegistryError::Cancelled);
                }
                if !visited_edges.insert((src.clone(), rel.clone(), dst.clone())) {
                    continue;
                }
                if self.shared_nodes.contains(dst) {
                    continue;
                }
                if !chains.contains_key(dst) {
                    let mut next_chain = base_chain.clone();
                    next_chain.push(dst.clone());
                    chains.insert(dst.clone(), next_chain);
                    queue.push_back(dst.clone());
                }
            }
        }
        Ok(chains)
    }

    pub fn is_direct_owner(&self, node: &str) -> bool {
        self.direct_ownership.contains(&node.to_ascii_lowercase())
    }
}

/// Computes SPEC §2 score for a set of registry evidence records:
/// - Take the MAX points of each independent evidence family ONCE.
/// - Cap total at 100.
/// - If only weak/indirect signals (no `direct_exe`/`direct_reg_id`/`install_root`/`component_chain`), cap at 59.
/// - Confidence: `certain` 90–100, `probable` 60–89, `review` 1–59.
pub fn score_registry_evidence(
    evidence: &[RegistryEvidence],
) -> (u8, LeftoverConfidence, usize, bool) {
    let mut best_by_family: HashMap<&str, u8> = HashMap::new();
    let mut has_direct_65 = false;
    let mut has_strong = false;

    for ev in evidence {
        if !ev.verified && ev.points >= PTS_COMPONENT_CHAIN {
            continue;
        }
        let family = ev.family.as_str();
        let entry = best_by_family.entry(family).or_insert(0);
        if ev.points > *entry {
            *entry = ev.points;
        }
        if matches!(family, "direct_exe" | "direct_reg_id")
            && ev.points >= PTS_DIRECT_VERIFIED
            && ev.verified
        {
            has_direct_65 = true;
            has_strong = true;
        } else if matches!(family, "install_root" | "component_chain") && ev.verified {
            has_strong = true;
        }
    }

    let mut total: u16 = best_by_family.values().map(|v| *v as u16).sum();
    if !has_strong {
        total = total.min(59);
    }
    let score = total.min(100) as u8;
    let confidence = if score >= 90 {
        LeftoverConfidence::Certain
    } else if score >= 60 {
        LeftoverConfidence::Probable
    } else {
        LeftoverConfidence::Review
    };
    (score, confidence, best_by_family.len(), has_direct_65)
}

#[allow(clippy::too_many_arguments)]
pub fn make_evidence(
    family: &str,
    field: RegistryEvidenceField,
    origin_id: &str,
    relation: &str,
    chain_ids: Vec<String>,
    points: u8,
    reason_code: &str,
    verified: bool,
) -> RegistryEvidence {
    RegistryEvidence {
        family: family.to_string(),
        field,
        origin_id: origin_id.to_string(),
        relation: relation.to_string(),
        chain_ids,
        points,
        reason_code: reason_code.to_string(),
        verified,
    }
}
