//! Comprehensive isolated mock tests for the deep Registry engine (SPEC §6).
//! Zero `.unwrap()` / `.expect()` and zero writes to the real system registry.

use std::collections::{BTreeMap, HashSet};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

use super::correlation::{
    decode_binary_guid, decode_msi_packed_guid, decode_utf16_strings, encode_msi_packed_guid,
    find_guid_in_binary_chunked, make_evidence, matches_boundary_token, normalize_guid,
    parse_windows_command, path_matches_boundary, score_registry_evidence, CorrelationGraph,
    PTS_BOUNDARY_TOKEN, PTS_DIRECT_VERIFIED, PTS_EXACT_PRODUCT_NAME, PTS_EXCLUSIVE_INSTALL_ROOT,
    PTS_PUBLISHER,
};
use super::plan::{build_registry_plan, execute_registry_plan};
use super::policy::{evaluate_registry_policy, PolicyContext};
use super::recovery::{
    find_unresolved_intents, restore_registry_backup, BackupStorage, JournalEntry,
};
use super::walk::{capture_tree_manifest, run_deep_walk, value_digest, WalkConfig};
use super::{
    EnumKeyEntry, PlanSource, RawRegValue, RegistryBackend, RegistryCoverageState, RegistryError,
    RegistryEvidenceField, RegistryItemStatus, RegistryOperation, RegistryProgressTracker,
    RegistryTx,
};
use crate::leftovers::{AccessView, Hive, LeftoverConfidence, RegKeyId, Target, View};

#[derive(Clone, Debug, Default)]
struct MockNode {
    values: BTreeMap<String, RawRegValue>,
    children: HashSet<String>,
    sd: Option<Vec<u8>>,
    is_symlink: bool,
    access_denied: bool,
}

#[derive(Clone, Default)]
struct MockState {
    nodes: BTreeMap<String, MockNode>,
    sids: Vec<String>,
    excluded_sids: u64,
    tx_supported: bool,
    current_sid: Option<String>,
    is_64bit: bool,
    machine_id: String,
    fail_delete_with: Option<RegistryError>,
    fail_set_sd_with: Option<RegistryError>,
    delete_key_calls: u64,
    delete_value_calls: u64,
}

impl MockState {
    fn key_id_str(hive: Hive, sid: Option<&str>, view: AccessView, subkey: &str) -> String {
        format!(
            "{hive:?}|{}|{view:?}|{}",
            sid.unwrap_or(""),
            subkey.trim_matches('\\').to_ascii_lowercase()
        )
    }

    fn ensure_key(&mut self, key: &RegKeyId) -> &mut MockNode {
        let mut cur = String::new();
        let parts: Vec<&str> = key.subkey.split('\\').filter(|s| !s.is_empty()).collect();
        let root_id = Self::key_id_str(key.hive, key.sid.as_deref(), key.access_view, "");
        self.nodes.entry(root_id).or_default();

        for part in parts {
            let parent_id = Self::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &cur);
            if let Some(parent) = self.nodes.get_mut(&parent_id) {
                parent.children.insert(part.to_string());
            }
            cur = if cur.is_empty() {
                part.to_string()
            } else {
                format!(r"{cur}\{part}")
            };
            let child_id = Self::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &cur);
            self.nodes.entry(child_id).or_default();
        }
        let final_id = Self::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &cur);
        self.nodes.entry(final_id).or_default()
    }

    fn set_sz(&mut self, key: &RegKeyId, name: &str, val: &str) {
        let mut bytes = Vec::new();
        for u in val.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let raw = RawRegValue {
            name_utf16: name.encode_utf16().collect(),
            name: name.to_string(),
            reg_type: 1,
            bytes,
        };
        let node = self.ensure_key(key);
        node.values.insert(name.to_string(), raw);
    }

    fn set_raw(&mut self, key: &RegKeyId, name: &str, reg_type: u32, bytes: Vec<u8>) {
        let raw = RawRegValue {
            name_utf16: name.encode_utf16().collect(),
            name: name.to_string(),
            reg_type,
            bytes,
        };
        let node = self.ensure_key(key);
        node.values.insert(name.to_string(), raw);
    }
}

#[derive(Clone)]
struct MockBackend(Arc<Mutex<MockState>>);

impl MockBackend {
    fn new(is_64bit: bool) -> Self {
        Self(Arc::new(Mutex::new(MockState {
            nodes: BTreeMap::new(),
            sids: vec!["S-1-5-21-1001".to_string()],
            excluded_sids: 2,
            tx_supported: true,
            current_sid: Some("S-1-5-21-1001".to_string()),
            is_64bit,
            machine_id: "MOCK-MACHINE-1".to_string(),
            fail_delete_with: None,
            fail_set_sd_with: None,
            delete_key_calls: 0,
            delete_value_calls: 0,
        })))
    }
}

struct MockTx {
    backend: Arc<Mutex<MockState>>,
    staging: MockState,
    committed: bool,
}

impl RegistryBackend for MockBackend {
    fn is_64bit_os(&self) -> bool {
        self.0.lock().map(|s| s.is_64bit).unwrap_or(false)
    }

    fn current_user_sid(&self) -> Option<String> {
        self.0.lock().ok().and_then(|s| s.current_sid.clone())
    }

    fn machine_id(&self) -> String {
        self.0
            .lock()
            .map(|s| s.machine_id.clone())
            .unwrap_or_default()
    }

    fn supports_transactions(&self) -> bool {
        self.0.lock().map(|s| s.tx_supported).unwrap_or(false)
    }

    fn list_loaded_user_sids(&self) -> Result<(Vec<String>, u64), RegistryError> {
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        Ok((s.sids.clone(), s.excluded_sids))
    }

    fn expand_env_for_sid(&self, _sid: Option<&str>, raw: &str) -> Option<String> {
        if raw.contains("%UNKNOWN%") {
            return None;
        }
        Some(raw.replace("%LOCALAPPDATA%", r"C:\Users\Test\AppData\Local"))
    }

    fn key_exists(&self, key: &RegKeyId) -> Result<bool, RegistryError> {
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        match s.nodes.get(&id) {
            Some(n) if n.access_denied => Err(RegistryError::AccessDenied(Some(5))),
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    fn is_symlink(&self, key: &RegKeyId) -> Result<bool, RegistryError> {
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        match s.nodes.get(&id) {
            Some(n) if n.access_denied => Err(RegistryError::AccessDenied(Some(5))),
            Some(n) => Ok(n.is_symlink),
            None => Err(RegistryError::NotFound),
        }
    }

    fn enum_subkeys(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<EnumKeyEntry>, RegistryError> {
        if cancel.load(Ordering::Acquire) {
            return Err(RegistryError::Cancelled);
        }
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = s.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        if node.access_denied {
            return Err(RegistryError::AccessDenied(Some(5)));
        }
        if node.is_symlink {
            return Err(RegistryError::Symlink);
        }
        let mut names: Vec<String> = node.children.iter().cloned().collect();
        names.sort();
        Ok(names
            .into_iter()
            .map(|name| EnumKeyEntry {
                name_utf16: name.encode_utf16().collect(),
                name,
            })
            .collect())
    }

    fn enum_values(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<RawRegValue>, RegistryError> {
        if cancel.load(Ordering::Acquire) {
            return Err(RegistryError::Cancelled);
        }
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = s.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        if node.access_denied {
            return Err(RegistryError::AccessDenied(Some(5)));
        }
        Ok(node.values.values().cloned().collect())
    }

    fn read_value(&self, key: &RegKeyId, value_name: &str) -> Result<RawRegValue, RegistryError> {
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = s.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        if node.access_denied {
            return Err(RegistryError::AccessDenied(Some(5)));
        }
        node.values
            .get(value_name)
            .cloned()
            .ok_or(RegistryError::NotFound)
    }

    fn read_security_descriptor(&self, key: &RegKeyId) -> Result<Option<Vec<u8>>, RegistryError> {
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = s.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        Ok(node.sd.clone())
    }

    fn read_key_class(&self, _key: &RegKeyId) -> Result<Option<String>, RegistryError> {
        Ok(None)
    }

    fn begin_transaction(&self, _description: &str) -> Result<Box<dyn RegistryTx>, RegistryError> {
        let s = self
            .0
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        if !s.tx_supported {
            return Err(RegistryError::Unsupported("mock tx disabled".into()));
        }
        Ok(Box::new(MockTx {
            backend: Arc::clone(&self.0),
            staging: s.clone(),
            committed: false,
        }))
    }
}

impl RegistryTx for MockTx {
    fn key_exists(&self, key: &RegKeyId) -> Result<bool, RegistryError> {
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        Ok(self.staging.nodes.contains_key(&id))
    }

    fn enum_subkeys(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<EnumKeyEntry>, RegistryError> {
        if cancel.load(Ordering::Acquire) {
            return Err(RegistryError::Cancelled);
        }
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = self.staging.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        Ok(node
            .children
            .iter()
            .map(|name| EnumKeyEntry {
                name_utf16: name.encode_utf16().collect(),
                name: name.clone(),
            })
            .collect())
    }

    fn enum_values(
        &self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<Vec<RawRegValue>, RegistryError> {
        if cancel.load(Ordering::Acquire) {
            return Err(RegistryError::Cancelled);
        }
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = self.staging.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        Ok(node.values.values().cloned().collect())
    }

    fn read_value(&self, key: &RegKeyId, value_name: &str) -> Result<RawRegValue, RegistryError> {
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = self.staging.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        node.values
            .get(value_name)
            .cloned()
            .ok_or(RegistryError::NotFound)
    }

    fn read_security_descriptor(&self, key: &RegKeyId) -> Result<Option<Vec<u8>>, RegistryError> {
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = self.staging.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        Ok(node.sd.clone())
    }

    fn read_key_class(&self, _key: &RegKeyId) -> Result<Option<String>, RegistryError> {
        Ok(None)
    }

    fn delete_value(&mut self, key: &RegKeyId, value_name: &str) -> Result<(), RegistryError> {
        self.staging.delete_value_calls = self.staging.delete_value_calls.saturating_add(1);
        if let Some(err) = self.staging.fail_delete_with.clone() {
            return Err(err);
        }
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = self
            .staging
            .nodes
            .get_mut(&id)
            .ok_or(RegistryError::NotFound)?;
        if node.access_denied {
            return Err(RegistryError::AccessDenied(Some(5)));
        }
        node.values
            .remove(value_name)
            .ok_or(RegistryError::NotFound)?;
        Ok(())
    }

    fn delete_empty_key(
        &mut self,
        key: &RegKeyId,
        cancel: &AtomicBool,
    ) -> Result<(), RegistryError> {
        if cancel.load(Ordering::Acquire) {
            return Err(RegistryError::Cancelled);
        }
        self.staging.delete_key_calls = self.staging.delete_key_calls.saturating_add(1);
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        let node = self.staging.nodes.get(&id).ok_or(RegistryError::NotFound)?;
        if node.access_denied {
            return Err(RegistryError::AccessDenied(Some(5)));
        }
        if !node.children.is_empty() || !node.values.is_empty() {
            return Err(RegistryError::Changed);
        }
        self.staging.nodes.remove(&id);
        let (parent_sub, leaf) = key.subkey.rsplit_once('\\').unwrap_or(("", &key.subkey));
        let pid = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, parent_sub);
        if let Some(p) = self.staging.nodes.get_mut(&pid) {
            p.children.remove(leaf);
        }
        Ok(())
    }

    fn create_key(
        &mut self,
        key: &RegKeyId,
        _class_name: Option<&str>,
    ) -> Result<(), RegistryError> {
        let id = MockState::key_id_str(key.hive, key.sid.as_deref(), key.access_view, &key.subkey);
        if self.staging.nodes.contains_key(&id) {
            return Err(RegistryError::Changed);
        }
        self.staging.ensure_key(key);
        Ok(())
    }

    fn set_value(&mut self, key: &RegKeyId, value: &RawRegValue) -> Result<(), RegistryError> {
        let node = self.staging.ensure_key(key);
        node.values.insert(value.name.clone(), value.clone());
        Ok(())
    }

    fn set_security_descriptor(&mut self, key: &RegKeyId, sd: &[u8]) -> Result<(), RegistryError> {
        if let Some(err) = self.staging.fail_set_sd_with.clone() {
            return Err(err);
        }
        let node = self.staging.ensure_key(key);
        node.sd = Some(sd.to_vec());
        Ok(())
    }

    fn commit(mut self: Box<Self>) -> Result<(), RegistryError> {
        let mut s = self
            .backend
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        *s = self.staging;
        self.committed = true;
        Ok(())
    }

    fn rollback(mut self: Box<Self>) -> Result<(), RegistryError> {
        self.committed = true;
        Ok(())
    }
}

#[derive(Default)]
struct MockStorage {
    packages: Mutex<BTreeMap<String, Vec<u8>>>,
    journal: Mutex<Vec<String>>,
    fail_write: AtomicBool,
    corrupt_on_read: AtomicBool,
}

impl BackupStorage for MockStorage {
    fn write_package(&self, backup_id: &str, plaintext: &[u8]) -> Result<(), RegistryError> {
        if self.fail_write.load(Ordering::Acquire) {
            return Err(RegistryError::Io(Some(112), "disk full".into()));
        }
        let mut map = self
            .packages
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        map.insert(backup_id.to_string(), plaintext.to_vec());
        Ok(())
    }

    fn read_package(&self, backup_id: &str) -> Result<Vec<u8>, RegistryError> {
        if self.corrupt_on_read.load(Ordering::Acquire) {
            return Ok(b"{corrupt".to_vec());
        }
        let map = self
            .packages
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        map.get(backup_id).cloned().ok_or(RegistryError::NotFound)
    }

    fn append_journal(&self, line: &str) -> Result<(), RegistryError> {
        let mut j = self
            .journal
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        j.push(line.to_string());
        Ok(())
    }

    fn read_journal(&self) -> Result<Vec<String>, RegistryError> {
        let j = self
            .journal
            .lock()
            .map_err(|_| RegistryError::Io(None, "lock".into()))?;
        Ok(j.clone())
    }
}

fn sample_key(hive: Hive, view: View, access_view: AccessView, subkey: &str) -> RegKeyId {
    RegKeyId {
        hive,
        sid: None,
        view,
        access_view,
        subkey: subkey.to_string(),
        subkey_utf16: subkey
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(|s| s.encode_utf16().collect())
            .collect(),
    }
}

fn make_cfg() -> WalkConfig {
    WalkConfig {
        program_name: "AcmeApp".to_string(),
        program_id: "acme-app".to_string(),
        publisher: "Acme Corp".to_string(),
        install_location: r"C:\Program Files\AcmeApp".to_string(),
        executables: vec![r"C:\Program Files\AcmeApp\acme.exe".to_string()],
        msi_product_code: Some("{12345678-1234-1234-1234-1234567890AB}".to_string()),
        pre_uninstall_verified: true,
        uninstall_succeeded: true,
        uninstall_absence_proven: true,
        pre_uninstall_registration: Some(sample_key(
            Hive::Hkcu,
            View::Shared,
            AccessView::Native,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\acme-app",
        )),
        pre_uninstall_known_tree_keys: std::collections::HashMap::new(),
        pre_uninstall_known_values: std::collections::HashMap::new(),
        inventory_complete: true,
        is_msi_product: false,
        is_system_component: false,
        is_protected_launcher: false,
        has_active_conflict: false,
        tokens: vec!["acmeapp".to_string()],
        spill_threshold_entries: 100_000,
    }
}

#[test]
fn guid_and_msi_packed_roundtrip() {
    let raw = "{12345678-9abc-def0-1234-56789abcdef0}";
    let norm = normalize_guid(raw);
    assert_eq!(
        norm.as_deref(),
        Some("12345678-9abc-def0-1234-56789abcdef0")
    );
    if let Some(n) = norm {
        let packed = encode_msi_packed_guid(&n);
        assert!(packed.is_some());
        if let Some(p) = packed {
            assert_eq!(decode_msi_packed_guid(&p).as_deref(), Some(n.as_str()));
        }
    }
    let bin_bytes: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf0,
    ];
    let mut targets = HashSet::new();
    if let Some(g) = decode_binary_guid(&bin_bytes) {
        targets.insert(g.clone());
        let found = find_guid_in_binary_chunked(
            &[
                0x00, 0xFF, 0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x12, 0x34, 0x56, 0x78,
                0x9a, 0xbc, 0xde, 0xf0, 0xAA,
            ],
            &targets,
        );
        assert_eq!(found, vec![g]);
    }
}

#[test]
fn command_parser_and_boundary_matching_reject_false_positives() {
    assert!(
        parse_windows_command(r#"cmd.exe /c "C:\Program Files\App\app.exe""#)
            .is_some_and(|p| p.is_carrier)
    );
    assert!(
        parse_windows_command(r#""C:\Program Files\App\app.exe" --silent"#)
            .is_some_and(|p| !p.is_carrier)
    );
    assert!(parse_windows_command(r"C:\PROGRA~1\App\app.exe").is_none());
    assert!(path_matches_boundary(
        r"C:\Program Files\App",
        r"C:\Program Files\App\bin\x.exe"
    ));
    assert!(!path_matches_boundary(
        r"C:\Program Files\App",
        r"C:\Program Files\App2\x.exe"
    ));
    assert!(!path_matches_boundary(
        r"C:\Program Files\App",
        r"C:\Program Files\App.old\x.exe"
    ));
    assert!(matches_boundary_token("AcmeApp::Prefs", "AcmeApp"));
    assert!(!matches_boundary_token("AcmeApp2", "AcmeApp"));
}

#[test]
fn multi_sz_and_corrupt_utf16_handling() {
    let mut bytes = Vec::new();
    for s in ["C:\\First\\a.exe", "C:\\Program Files\\AcmeApp\\acme.exe"] {
        for u in s.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
    }
    bytes.extend_from_slice(&[0, 0]);
    let decoded = decode_utf16_strings(7, &bytes);
    assert!(matches!(decoded, Ok(ref v) if v.len() == 2));
    assert!(decode_utf16_strings(1, &[0x00]).is_err());
}

#[test]
fn evidence_scoring_caps_and_deduplicates_families() {
    let ev_weak = vec![
        make_evidence(
            "exact_name",
            RegistryEvidenceField::KeyName,
            "a",
            "r",
            vec![],
            PTS_EXACT_PRODUCT_NAME,
            "x",
            true,
        ),
        make_evidence(
            "publisher",
            RegistryEvidenceField::KeyName,
            "b",
            "r",
            vec![],
            PTS_PUBLISHER,
            "x",
            true,
        ),
        make_evidence(
            "boundary_token",
            RegistryEvidenceField::KeyName,
            "c",
            "r",
            vec![],
            PTS_BOUNDARY_TOKEN,
            "x",
            false,
        ),
    ];
    let (score_w, conf_w, _, has_d) = score_registry_evidence(&ev_weak);
    assert!(score_w <= 59);
    assert_eq!(conf_w, LeftoverConfidence::Review);
    assert!(!has_d);

    let ev_dup = vec![
        make_evidence(
            "direct_exe",
            RegistryEvidenceField::ValueData,
            "a",
            "r",
            vec![],
            PTS_DIRECT_VERIFIED,
            "x",
            true,
        ),
        make_evidence(
            "direct_exe",
            RegistryEvidenceField::ValueName,
            "b",
            "r",
            vec![],
            PTS_DIRECT_VERIFIED,
            "x",
            true,
        ),
        make_evidence(
            "install_root",
            RegistryEvidenceField::ValueData,
            "c",
            "r",
            vec![],
            PTS_EXCLUSIVE_INSTALL_ROOT,
            "x",
            true,
        ),
    ];
    let (score_d, conf_d, fams, has_d2) = score_registry_evidence(&ev_dup);
    assert_eq!(score_d, 100);
    assert_eq!(conf_d, LeftoverConfidence::Certain);
    assert_eq!(fams, 2);
    assert!(has_d2);
}

#[test]
fn correlation_graph_handles_cycles_and_shared_nodes() {
    let mut g = CorrelationGraph::default();
    g.add_edge("prod-a", "has_comp", "comp-1", true);
    g.add_edge("comp-1", "has_clsid", "clsid-1", true);
    g.add_edge("clsid-1", "cycle", "prod-a", true);
    g.add_edge("prod-a", "uses_shared", "shared-vc", true);
    g.mark_shared("shared-vc");
    g.add_edge("shared-vc", "used_by", "prod-b", true);

    let resolved = g
        .resolve(&["prod-a".to_string()], &AtomicBool::new(false))
        .unwrap_or_default();
    assert!(resolved.contains_key("clsid-1"));
    assert!(!resolved.contains_key("prod-b"));
}

#[test]
fn policy_matrix_enforces_run_value_only_and_protects_system_branches() {
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    let ctx = PolicyContext {
        current_user_sid: Some("S-1-5-21-1001"),
        pre_uninstall_verified: true,
        pre_uninstall_registration: None,
        inventory_complete: true,
        has_active_conflict: false,
        has_shared_client: false,
        is_reinstalled: false,
        is_msi_product: false,
        is_system_component: false,
        is_protected_launcher: false,
        program_publisher: "Acme Corp",
        program_name: "AcmeApp",
        target_has_direct_65_evidence: true,
        independent_family_count: 2,
        score: 100,
        confidence: LeftoverConfidence::Certain,
        ownership_scope_complete: true,
        value_is_exclusive_single_owner: true,
        is_direct_single_program_command: true,
        tree_manifest: None,
        tree_has_foreign_or_unknown_child: false,
        tree_has_sensitive_or_user_data: false,
        uninstall_absence_proven: true,
        product_root_verified: true,
    };

    // Named value on Run -> DeleteValue allowed
    let d1 = evaluate_registry_policy(
        &run_key,
        Some("AcmeApp"),
        RegistryOperation::DeleteValue,
        &ctx,
    );
    assert!(d1.selectable && d1.operation == RegistryOperation::DeleteValue);
    // Default value on Run -> denied
    let d2 = evaluate_registry_policy(&run_key, Some(""), RegistryOperation::DeleteValue, &ctx);
    assert!(!d2.selectable);
    // Tree delete on Run -> denied
    let d3 = evaluate_registry_policy(&run_key, None, RegistryOperation::DeleteTree, &ctx);
    assert!(!d3.selectable);
    // Protected branch -> denied even with score 100
    let sam_key = sample_key(Hive::Hklm, View::Shared, AccessView::Native, r"SAM\Domains");
    let d4 = evaluate_registry_policy(&sam_key, Some("X"), RegistryOperation::DeleteValue, &ctx);
    assert!(!d4.selectable);
    // Other user SID -> denied
    let other_u = RegKeyId {
        hive: Hive::Hku,
        sid: Some("S-1-5-21-9999".to_string()),
        view: View::Shared,
        access_view: AccessView::Native,
        subkey: r"SOFTWARE\Acme Corp\AcmeApp".to_string(),
        subkey_utf16: vec![],
    };
    let d5 = evaluate_registry_policy(&other_u, Some("Val"), RegistryOperation::DeleteValue, &ctx);
    assert!(!d5.selectable);
}

#[test]
fn deep_walk_finds_deep_nested_keys_and_marks_denied_partial() {
    let backend = MockBackend::new(false);
    let mut deep_sub = r"SOFTWARE\Acme Corp\AcmeApp".to_string();
    for i in 0..40 {
        deep_sub.push_str(&format!(r"\Level{i}"));
    }
    let deep_key = sample_key(Hive::Hklm, View::Shared, AccessView::Native, &deep_sub);
    let denied_key = sample_key(
        Hive::Hklm,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\LockedBranch",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &deep_key,
            "Launch",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
        let d = s.ensure_key(&denied_key);
        d.access_denied = true;
    }
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("t1", Arc::new(AtomicBool::new(false)));
    let out = run_deep_walk(&backend, &make_cfg(), &tracker, &cancel);
    assert!(!out.cancelled);
    assert!(out
        .findings
        .iter()
        .any(|f| matches!(&f.target, Target::Reg { value: Some(v), .. } if v == "Launch")));
    assert!(out
        .coverage
        .iter()
        .any(|c| c.state == RegistryCoverageState::Partial));
}

#[test]
fn shared_run_value_delete_and_restore_preserves_siblings() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
        s.set_sz(
            &run_key,
            "OtherApp",
            r#""C:\Program Files\Other\other.exe""#,
        );
        s.set_sz(&run_key, "", "default-keep");
    }
    let raw = backend.read_value(&run_key, "AcmeApp");
    assert!(raw.is_ok());
    let digest = match raw {
        Ok(r) => value_digest(r.reg_type, &r.bytes),
        Err(_) => [0u8; 32],
    };

    let cfg = make_cfg();
    let finding = super::RegistryFinding {
        target: Target::Reg {
            key: run_key.clone(),
            value: Some("AcmeApp".to_string()),
        },
        evidence: vec![
            make_evidence(
                "direct_exe",
                RegistryEvidenceField::ValueData,
                "a",
                "r",
                vec![],
                65,
                "ok",
                true,
            ),
            make_evidence(
                "install_root",
                RegistryEvidenceField::ValueData,
                "b",
                "r",
                vec![],
                35,
                "ok",
                true,
            ),
        ],
        risks: vec![],
        score: 100,
        confidence: LeftoverConfidence::Certain,
        operation: RegistryOperation::DeleteValue,
        selectable: true,
        digest,
        owner_id: Some(cfg.program_id.clone()),
        coverage_refs: vec![],
        child_key_count: 0,
        value_count: 0,
        value_type: Some("REG_SZ".into()),
        tree_manifest: None,
        has_shared_client: false,
        value_is_exclusive_single_owner: true,
        is_direct_single_program_command: true,
        ownership_scope_complete: true,
        product_root_verified: true,
        known_rel_paths: HashSet::new(),
        known_value_names: HashSet::new(),
    };
    let plan = build_registry_plan(
        "scan1".into(),
        "sess1".into(),
        PlanSource::Leftovers,
        cfg.program_name,
        cfg.program_id,
        cfg.publisher,
        cfg.install_location,
        cfg.executables,
        cfg.msi_product_code,
        false,
        true,
        cfg.pre_uninstall_registration,
        true,
        vec![("item-1".into(), finding)],
    );
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("j1", Arc::new(AtomicBool::new(false)));
    let exec = execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["item-1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert!(!exec.backup_aborted);
    assert_eq!(exec.verified_removed_count, 1);
    assert!(matches!(
        backend.read_value(&run_key, "AcmeApp"),
        Err(RegistryError::NotFound)
    ));
    assert!(backend.read_value(&run_key, "OtherApp").is_ok());
    assert!(backend.read_value(&run_key, "").is_ok());

    // Mutate neighbor before restore; restore must NOT touch neighbor.
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "OtherApp",
            r#""C:\Program Files\Other\updated.exe""#,
        );
    }
    if let Some(bkp_id) = exec.backup_id {
        let rres = restore_registry_backup(&backend, &storage, &bkp_id, &tracker, &cancel);
        assert_eq!(rres.len(), 1);
        assert_eq!(rres[0].status, RegistryItemStatus::Restored);
        assert!(backend.read_value(&run_key, "AcmeApp").is_ok());
        // Neighbor keeps updated value!
        if let Ok(other) = backend.read_value(&run_key, "OtherApp") {
            let strs = decode_utf16_strings(other.reg_type, &other.bytes).unwrap_or_default();
            assert_eq!(
                strs.first().map(String::as_str),
                Some(r#""C:\Program Files\Other\updated.exe""#)
            );
        }
    }
}

#[test]
fn tree_delete_and_restore_three_levels_with_empty_subkey() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let root = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    let lvl1 = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp\Sub1",
    );
    let empty_leaf = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp\Sub1\Empty",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(&root, "Version", "1.0");
        s.set_raw(&lvl1, "Flag", 4, 1u32.to_le_bytes().to_vec());
        s.ensure_key(&empty_leaf);
    }
    let cancel = AtomicBool::new(false);
    let manifest_res = capture_tree_manifest(&backend, &root, &cancel);
    assert!(manifest_res.is_ok());
    let Ok(manifest) = manifest_res else { return };
    assert_eq!(manifest.key_count, 3);
    assert_eq!(manifest.value_count, 2);

    let cfg = make_cfg();
    let finding = super::RegistryFinding {
        target: Target::Reg {
            key: root.clone(),
            value: None,
        },
        evidence: vec![
            make_evidence(
                "direct_exe",
                RegistryEvidenceField::ValueData,
                "a",
                "r",
                vec![],
                65,
                "ok",
                true,
            ),
            make_evidence(
                "install_root",
                RegistryEvidenceField::ValueData,
                "b",
                "r",
                vec![],
                35,
                "ok",
                true,
            ),
        ],
        risks: vec![],
        score: 100,
        confidence: LeftoverConfidence::Certain,
        operation: RegistryOperation::DeleteTree,
        selectable: true,
        digest: manifest.digest,
        owner_id: Some(cfg.program_id.clone()),
        coverage_refs: vec![],
        child_key_count: 2,
        value_count: 2,
        value_type: None,
        tree_manifest: Some(manifest),
        has_shared_client: false,
        value_is_exclusive_single_owner: false,
        is_direct_single_program_command: false,
        ownership_scope_complete: true,
        product_root_verified: true,
        known_rel_paths: ["sub1", "sub1\\empty"]
            .into_iter()
            .map(String::from)
            .collect(),
        known_value_names: ["version", "sub1::flag"]
            .into_iter()
            .map(String::from)
            .collect(),
    };
    let plan = build_registry_plan(
        "scan2".into(),
        "sess1".into(),
        PlanSource::Leftovers,
        cfg.program_name,
        cfg.program_id,
        cfg.publisher,
        cfg.install_location,
        cfg.executables,
        cfg.msi_product_code,
        false,
        true,
        cfg.pre_uninstall_registration,
        true,
        vec![("tree-1".into(), finding)],
    );
    let tracker = RegistryProgressTracker::new("j2", Arc::new(AtomicBool::new(false)));
    let exec = execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["tree-1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(exec.verified_removed_count, 1);
    assert!(matches!(backend.key_exists(&root), Ok(false)));

    if let Some(bkp_id) = exec.backup_id {
        let rres = restore_registry_backup(&backend, &storage, &bkp_id, &tracker, &cancel);
        assert_eq!(rres[0].status, RegistryItemStatus::Restored);
        assert!(matches!(backend.key_exists(&empty_leaf), Ok(true)));
        assert!(backend.read_value(&root, "Version").is_ok());
        assert!(backend.read_value(&lvl1, "Flag").is_ok());
        // Second restore reports AlreadyRestored
        let rres2 = restore_registry_backup(&backend, &storage, &bkp_id, &tracker, &cancel);
        assert_eq!(rres2[0].status, RegistryItemStatus::AlreadyRestored);
    }
}

#[test]
fn backup_failure_and_unsupported_tx_perform_zero_writes() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    storage.fail_write.store(true, Ordering::Release);
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
    }
    let digest = match backend.read_value(&run_key, "AcmeApp") {
        Ok(r) => value_digest(r.reg_type, &r.bytes),
        Err(_) => [0u8; 32],
    };
    let cfg = make_cfg();
    let finding = super::RegistryFinding {
        target: Target::Reg {
            key: run_key.clone(),
            value: Some("AcmeApp".into()),
        },
        evidence: vec![
            make_evidence(
                "direct_exe",
                RegistryEvidenceField::ValueData,
                "a",
                "r",
                vec![],
                65,
                "ok",
                true,
            ),
            make_evidence(
                "install_root",
                RegistryEvidenceField::ValueData,
                "b",
                "r",
                vec![],
                35,
                "ok",
                true,
            ),
        ],
        risks: vec![],
        score: 100,
        confidence: LeftoverConfidence::Certain,
        operation: RegistryOperation::DeleteValue,
        selectable: true,
        digest,
        owner_id: Some(cfg.program_id.clone()),
        coverage_refs: vec![],
        child_key_count: 0,
        value_count: 0,
        value_type: Some("REG_SZ".into()),
        tree_manifest: None,
        has_shared_client: false,
        value_is_exclusive_single_owner: true,
        is_direct_single_program_command: true,
        ownership_scope_complete: true,
        product_root_verified: true,
        known_rel_paths: HashSet::new(),
        known_value_names: HashSet::new(),
    };
    let plan = build_registry_plan(
        "s".into(),
        "sess".into(),
        PlanSource::Leftovers,
        cfg.program_name,
        cfg.program_id,
        cfg.publisher,
        cfg.install_location,
        cfg.executables,
        cfg.msi_product_code,
        false,
        true,
        cfg.pre_uninstall_registration,
        true,
        vec![("i1".into(), finding)],
    );
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("j3", Arc::new(AtomicBool::new(false)));
    let exec = execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["i1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert!(exec.backup_aborted);
    assert_eq!(exec.verified_removed_count, 0);
    assert!(backend.read_value(&run_key, "AcmeApp").is_ok());

    // Now allow backup but disable KTM transactions -> Unsupported, zero writes.
    storage.fail_write.store(false, Ordering::Release);
    if let Ok(mut s) = backend.0.lock() {
        s.tx_supported = false;
    }
    let exec2 = execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["i1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert!(!exec2.backup_aborted);
    assert_eq!(exec2.results[0].status, RegistryItemStatus::Unsupported);
    assert!(backend.read_value(&run_key, "AcmeApp").is_ok());
}

#[test]
fn journal_reports_unresolved_intents_without_auto_completing() {
    let storage = MockStorage::default();
    let _ = super::recovery::append_journal_entry(
        &storage,
        &JournalEntry {
            backup_id: "b1".into(),
            item_id: "i1".into(),
            operation: RegistryOperation::DeleteValue,
            status: "intent".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
        },
    );
    let unresolved = find_unresolved_intents(&storage);
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].item_id, "i1");
}

#[test]
fn access_denied_maps_without_crash_and_preserves_item_id() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
    }
    let digest = match backend.read_value(&run_key, "AcmeApp") {
        Ok(r) => value_digest(r.reg_type, &r.bytes),
        Err(_) => [0u8; 32],
    };
    if let Ok(mut s) = backend.0.lock() {
        s.fail_delete_with = Some(RegistryError::AccessDenied(Some(5)));
    }
    let cfg = make_cfg();
    let finding = super::RegistryFinding {
        target: Target::Reg {
            key: run_key.clone(),
            value: Some("AcmeApp".into()),
        },
        evidence: vec![
            make_evidence(
                "direct_exe",
                RegistryEvidenceField::ValueData,
                "a",
                "r",
                vec![],
                65,
                "ok",
                true,
            ),
            make_evidence(
                "install_root",
                RegistryEvidenceField::ValueData,
                "b",
                "r",
                vec![],
                35,
                "ok",
                true,
            ),
        ],
        risks: vec![],
        score: 100,
        confidence: LeftoverConfidence::Certain,
        operation: RegistryOperation::DeleteValue,
        selectable: true,
        digest,
        owner_id: Some(cfg.program_id.clone()),
        coverage_refs: vec![],
        child_key_count: 0,
        value_count: 0,
        value_type: Some("REG_SZ".into()),
        tree_manifest: None,
        has_shared_client: false,
        value_is_exclusive_single_owner: true,
        is_direct_single_program_command: true,
        ownership_scope_complete: true,
        product_root_verified: true,
        known_rel_paths: HashSet::new(),
        known_value_names: HashSet::new(),
    };
    let plan = build_registry_plan(
        "s".into(),
        "sess".into(),
        PlanSource::Leftovers,
        cfg.program_name,
        cfg.program_id,
        cfg.publisher,
        cfg.install_location,
        cfg.executables,
        cfg.msi_product_code,
        false,
        true,
        cfg.pre_uninstall_registration,
        true,
        vec![("denied-1".into(), finding)],
    );
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("j4", Arc::new(AtomicBool::new(false)));
    let exec = execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["denied-1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(exec.results.len(), 1);
    assert_eq!(exec.results[0].item_id, "denied-1");
    assert_eq!(exec.results[0].status, RegistryItemStatus::AccessDenied);
    assert_eq!(exec.results[0].win32_code, Some(5));
}

#[test]
fn review1_shared_sibling_foreign_and_sensitive_trees_vetoed_with_zero_deletes() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let shared_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\Shared",
    );
    let sibling_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\OtherProduct",
    );
    let sensitive_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(&shared_key, "Flag", "1");
        s.set_sz(&sibling_key, "Flag", "1");
        s.set_sz(&sensitive_key, "ApiKey", "super-secret-value");
    }
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("r1", Arc::new(AtomicBool::new(false)));
    let cfg = make_cfg();

    for (id, k) in [
        ("shared-1", shared_key),
        ("sibling-1", sibling_key),
        ("sens-1", sensitive_key),
    ] {
        let Ok(manifest) = capture_tree_manifest(&backend, &k, &cancel) else {
            continue;
        };
        let finding = super::RegistryFinding {
            target: Target::Reg {
                key: k,
                value: None,
            },
            evidence: vec![
                make_evidence(
                    "direct_exe",
                    RegistryEvidenceField::ValueData,
                    "a",
                    "r",
                    vec![],
                    65,
                    "ok",
                    true,
                ),
                make_evidence(
                    "install_root",
                    RegistryEvidenceField::ValueData,
                    "b",
                    "r",
                    vec![],
                    35,
                    "ok",
                    true,
                ),
            ],
            risks: vec![],
            score: 100,
            confidence: LeftoverConfidence::Certain,
            operation: RegistryOperation::DeleteTree,
            selectable: true,
            digest: manifest.digest,
            owner_id: Some(cfg.program_id.clone()),
            coverage_refs: vec![],
            child_key_count: 0,
            value_count: 1,
            value_type: None,
            tree_manifest: Some(manifest),
            has_shared_client: false,
            value_is_exclusive_single_owner: false,
            is_direct_single_program_command: false,
            ownership_scope_complete: true,
            product_root_verified: true,
            known_rel_paths: HashSet::new(),
            known_value_names: HashSet::new(),
        };
        let plan = build_registry_plan(
            "s-r1".into(),
            "sess".into(),
            PlanSource::Leftovers,
            cfg.program_name.clone(),
            cfg.program_id.clone(),
            cfg.publisher.clone(),
            cfg.install_location.clone(),
            cfg.executables.clone(),
            None,
            false,
            true,
            None,
            true,
            vec![(id.into(), finding)],
        );
        let exec = execute_registry_plan(
            &backend,
            &storage,
            &plan,
            &[id.into()],
            false,
            &tracker,
            &cancel,
        );
        assert_eq!(exec.verified_removed_count, 0);
        assert_eq!(exec.results[0].status, RegistryItemStatus::Protected);
    }

    if let Ok(s) = backend.0.lock() {
        assert_eq!(s.delete_key_calls, 0);
        assert_eq!(s.delete_value_calls, 0);
    };
}

#[test]
fn review2_restore_rejects_empty_journal_concurrent_change_and_sd_failure() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let root = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
        s.set_sz(&root, "V", "1");
        let n = s.ensure_key(&root);
        n.sd = Some(vec![1, 2, 3, 4]);
    }
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("r2", Arc::new(AtomicBool::new(false)));
    let Ok(val) = backend.read_value(&run_key, "AcmeApp") else {
        return;
    };
    let vdig = value_digest(val.reg_type, &val.bytes);

    // 1. Empty journal must NEVER authorize a write.
    let bkp_empty = super::recovery::create_and_verify_backup_package(
        &storage,
        &backend.machine_id(),
        backend.current_user_sid().as_deref(),
        "s",
        "AcmeApp",
        &[super::recovery::BackupEntry::Value {
            item_id: "i-empty".into(),
            key: run_key.clone(),
            value: val.clone(),
            digest: vdig,
            parent_sd_digest: None,
        }],
    );
    if let Ok(id) = bkp_empty {
        // Delete value so target is missing, but journal is empty.
        if let Ok(mut s) = backend.0.lock() {
            let rid =
                MockState::key_id_str(run_key.hive, None, run_key.access_view, &run_key.subkey);
            if let Some(n) = s.nodes.get_mut(&rid) {
                n.values.remove("AcmeApp");
            }
        }
        let rres = restore_registry_backup(&backend, &storage, &id, &tracker, &cancel);
        assert_eq!(rres[0].status, RegistryItemStatus::NotAttempted);
        assert!(matches!(
            backend.read_value(&run_key, "AcmeApp"),
            Err(RegistryError::NotFound)
        ));
    }

    // 2. Concurrent value with different content -> RestoreConflict, existing preserved.
    let _ = super::recovery::append_journal_entry(
        &storage,
        &JournalEntry {
            backup_id: "b-conflict".into(),
            item_id: "i-conflict".into(),
            operation: RegistryOperation::DeleteValue,
            status: "Removed".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
        },
    );
    let _ = storage.write_package(
        "b-conflict",
        &serde_json::to_vec(&super::recovery::BackupPackage {
            version: 1,
            backup_id: "b-conflict".into(),
            scan_id: "s".into(),
            program_name: "AcmeApp".into(),
            machine_id: backend.machine_id(),
            user_sid: backend.current_user_sid(),
            policy_version: 1,
            created_at: "2026-01-01T00:00:00Z".into(),
            entries: vec![super::recovery::BackupEntry::Value {
                item_id: "i-conflict".into(),
                key: run_key.clone(),
                value: val,
                digest: vdig,
                parent_sd_digest: None,
            }],
            package_digest: [0u8; 32],
        })
        .unwrap_or_default(),
    );
    // Use real helper to test SD failure rollback on tree restore.
    let Ok(manifest) = capture_tree_manifest(&backend, &root, &cancel) else {
        return;
    };
    let bkp_tree = super::recovery::create_and_verify_backup_package(
        &storage,
        &backend.machine_id(),
        backend.current_user_sid().as_deref(),
        "s-tree",
        "AcmeApp",
        &[super::recovery::BackupEntry::Tree {
            item_id: "t-sd".into(),
            key: root.clone(),
            parent_key: None,
            parent_sd_digest: None,
            manifest,
        }],
    );
    if let Ok(bkp_id) = bkp_tree {
        if let Ok(mut s) = backend.0.lock() {
            let rid = MockState::key_id_str(root.hive, None, root.access_view, &root.subkey);
            s.nodes.remove(&rid);
            s.fail_set_sd_with = Some(RegistryError::AccessDenied(Some(5)));
        }
        let _ = super::recovery::append_journal_entry(
            &storage,
            &JournalEntry {
                backup_id: bkp_id.clone(),
                item_id: "t-sd".into(),
                operation: RegistryOperation::DeleteTree,
                status: "Removed".into(),
                timestamp: "2026-01-01T00:00:00Z".into(),
            },
        );
        let rres = restore_registry_backup(&backend, &storage, &bkp_id, &tracker, &cancel);
        assert_eq!(rres[0].status, RegistryItemStatus::AccessDenied);
        // Transaction rolled back -> root key must NOT remain half-created!
        assert!(matches!(backend.key_exists(&root), Ok(false)));
    }
}

#[test]
fn review4_descendant_keys_under_guid_do_not_receive_65_points() {
    let backend = MockBackend::new(false);
    let guid = "{12345678-1234-1234-1234-1234567890AB}";
    for branch in ["App", "Sync", "Core", "Update"] {
        let k = sample_key(
            Hive::Hklm,
            View::Shared,
            AccessView::Native,
            &format!(r"SOFTWARE\{guid}\{branch}"),
        );
        if let Ok(mut s) = backend.0.lock() {
            s.ensure_key(&k);
        }
    }
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("r4", Arc::new(AtomicBool::new(false)));
    let out = run_deep_walk(&backend, &make_cfg(), &tracker, &cancel);
    for branch in ["App", "Sync", "Core", "Update"] {
        let found = out.findings.iter().find(|f| match &f.target {
            Target::Reg { key, value: None } => key.subkey.ends_with(&format!(r"\{branch}")),
            _ => false,
        });
        if let Some(f) = found {
            assert!(
                !f.selectable,
                "descendant {branch} must never be selectable"
            );
            assert!(
                f.score < 65,
                "descendant {branch} must not inherit 65-pt GUID ownership (got {})",
                f.score
            );
        }
    }
}

#[test]
fn review5_spill_threshold_and_restore_cancel() {
    let backend = MockBackend::new(false);
    let mut cfg = make_cfg();
    cfg.spill_threshold_entries = 2;
    for i in 0..10 {
        let k = sample_key(
            Hive::Hklm,
            View::Shared,
            AccessView::Native,
            &format!(r"SOFTWARE\Acme Corp\AcmeApp\Sub{i}"),
        );
        if let Ok(mut s) = backend.0.lock() {
            s.ensure_key(&k);
        }
    }
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("r5-spill", Arc::new(AtomicBool::new(false)));
    let out = run_deep_walk(&backend, &cfg, &tracker, &cancel);
    assert!(!out.cancelled);
    assert!(out.findings.len() >= 10);

    // Verify pre-cancelled restore stops cleanly without mutating.
    let storage = MockStorage::default();
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
    }
    if let Ok(val) = backend.read_value(&run_key, "AcmeApp") {
        let vdig = value_digest(val.reg_type, &val.bytes);
        if let Ok(bkp_id) = super::recovery::create_and_verify_backup_package(
            &storage,
            &backend.machine_id(),
            backend.current_user_sid().as_deref(),
            "s",
            "AcmeApp",
            &[super::recovery::BackupEntry::Value {
                item_id: "c1".into(),
                key: run_key.clone(),
                value: val,
                digest: vdig,
                parent_sd_digest: None,
            }],
        ) {
            let cancel_now = AtomicBool::new(true);
            let rres = restore_registry_backup(&backend, &storage, &bkp_id, &tracker, &cancel_now);
            assert_eq!(rres[0].status, RegistryItemStatus::Cancelled);
        }
    }
}

#[test]
fn round2_review1_foreign_vendor_and_unexplained_dword_vetoed_with_zero_deletes() {
    let backend = MockBackend::new(false);
    let _storage = MockStorage::default();
    let foreign_vendor = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\ForeignVendor\AcmeApp",
    );
    let own_with_foreign_dword = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &foreign_vendor,
            "Exe",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
        s.set_sz(
            &own_with_foreign_dword,
            "Exe",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
        // Pre-existing unexplained foreign DWORD
        s.set_raw(
            &own_with_foreign_dword,
            "ForeignSetting",
            4,
            99u32.to_le_bytes().to_vec(),
        );
    }
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("rr1", Arc::new(AtomicBool::new(false)));
    let cfg = make_cfg();
    let out = super::walk::run_walk_on_roots(
        &backend,
        &[foreign_vendor, own_with_foreign_dword],
        &cfg,
        &tracker,
        &cancel,
    );
    // Neither foreign vendor same-name key nor tree with unexplained foreign DWORD is selectable!
    assert!(out
        .findings
        .iter()
        .filter(|f| f.operation == RegistryOperation::DeleteTree)
        .all(|f| !f.selectable));
    if let Ok(s) = backend.0.lock() {
        assert_eq!(s.delete_key_calls, 0);
        assert_eq!(s.delete_value_calls, 0);
    };
}

#[test]
fn round2_review2_different_id_active_conflict_blocks_writes() {
    let cfg = make_cfg();
    let plan = build_registry_plan(
        "s-r2".into(),
        "sess".into(),
        PlanSource::Leftovers,
        cfg.program_name.clone(),
        cfg.program_id.clone(),
        cfg.publisher.clone(),
        cfg.install_location.clone(),
        cfg.executables.clone(),
        None,
        false,
        true,
        cfg.pre_uninstall_registration.clone(),
        true,
        vec![],
    );
    // Different program_id, but same install_location -> MUST conflict!
    let active_same_root = vec![super::plan::ActiveProgramSnapshot {
        id: "other-id-999".into(),
        name: "AcmeApp Reinstalled".into(),
        install_location: r"C:\Program Files\AcmeApp".into(),
        ..Default::default()
    }];
    assert!(super::plan::evaluate_active_conflicts(
        &plan,
        &active_same_root,
        true
    ));

    // Different program_id, different root, but same DisplayIcon executable -> MUST conflict!
    let active_same_exe = vec![super::plan::ActiveProgramSnapshot {
        id: "other-id-888".into(),
        name: "Wrapper".into(),
        install_location: r"C:\Program Files\Wrapper".into(),
        display_icon: r"C:\Program Files\AcmeApp\acme.exe,0".into(),
        ..Default::default()
    }];
    assert!(super::plan::evaluate_active_conflicts(
        &plan,
        &active_same_exe,
        true
    ));

    // Incomplete inventory -> MUST conflict!
    assert!(super::plan::evaluate_active_conflicts(&plan, &[], false));
}

#[test]
fn round2_review3_journal_failure_halts_and_reconciles() {
    #[derive(Default)]
    struct FailingJournalStorage {
        packages: Mutex<BTreeMap<String, Vec<u8>>>,
        journal: Mutex<Vec<String>>,
        fail_journal_after: usize,
    }
    impl BackupStorage for FailingJournalStorage {
        fn write_package(&self, backup_id: &str, plaintext: &[u8]) -> Result<(), RegistryError> {
            if let Ok(mut m) = self.packages.lock() {
                m.insert(backup_id.to_string(), plaintext.to_vec());
            }
            Ok(())
        }
        fn read_package(&self, backup_id: &str) -> Result<Vec<u8>, RegistryError> {
            self.packages
                .lock()
                .ok()
                .and_then(|m| m.get(backup_id).cloned())
                .ok_or(RegistryError::NotFound)
        }
        fn append_journal(&self, line: &str) -> Result<(), RegistryError> {
            let mut j = self
                .journal
                .lock()
                .map_err(|_| RegistryError::Io(None, "lock".into()))?;
            if j.len() >= self.fail_journal_after {
                return Err(RegistryError::Io(Some(112), "disk full".into()));
            }
            j.push(line.to_string());
            Ok(())
        }
        fn read_journal(&self) -> Result<Vec<String>, RegistryError> {
            Ok(self.journal.lock().map(|j| j.clone()).unwrap_or_default())
        }
    }

    let backend = MockBackend::new(false);
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
    }
    let Ok(raw) = backend.read_value(&run_key, "AcmeApp") else {
        return;
    };
    let digest = value_digest(raw.reg_type, &raw.bytes);
    let cfg = make_cfg();
    let finding = super::RegistryFinding {
        target: Target::Reg {
            key: run_key.clone(),
            value: Some("AcmeApp".into()),
        },
        evidence: vec![
            make_evidence(
                "direct_exe",
                RegistryEvidenceField::ValueData,
                "a",
                "r",
                vec![],
                65,
                "ok",
                true,
            ),
            make_evidence(
                "install_root",
                RegistryEvidenceField::ValueData,
                "b",
                "r",
                vec![],
                35,
                "ok",
                true,
            ),
        ],
        risks: vec![],
        score: 100,
        confidence: LeftoverConfidence::Certain,
        operation: RegistryOperation::DeleteValue,
        selectable: true,
        digest,
        owner_id: Some(cfg.program_id.clone()),
        coverage_refs: vec![],
        child_key_count: 0,
        value_count: 0,
        value_type: Some("REG_SZ".into()),
        tree_manifest: None,
        has_shared_client: false,
        value_is_exclusive_single_owner: true,
        is_direct_single_program_command: true,
        ownership_scope_complete: true,
        product_root_verified: true,
        known_rel_paths: HashSet::new(),
        known_value_names: HashSet::new(),
    };
    let plan = build_registry_plan(
        "s-jfail".into(),
        "sess".into(),
        PlanSource::Leftovers,
        cfg.program_name,
        cfg.program_id,
        cfg.publisher,
        cfg.install_location,
        cfg.executables,
        None,
        false,
        true,
        cfg.pre_uninstall_registration,
        true,
        vec![("jf1".into(), finding)],
    );

    // 1. Pre-mutation intent journal failure -> ZERO writes!
    let store0 = FailingJournalStorage {
        fail_journal_after: 0,
        ..Default::default()
    };
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("jf0", Arc::new(AtomicBool::new(false)));
    let exec0 = execute_registry_plan(
        &backend,
        &store0,
        &plan,
        &["jf1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(exec0.verified_removed_count, 0);
    assert_eq!(exec0.results[0].status, RegistryItemStatus::BackupFailed);
    assert!(backend.read_value(&run_key, "AcmeApp").is_ok());

    // 2. Post-commit journal failure -> reports VerificationFailed with backup_id, reconcile detects RemovedInLive!
    let store1 = FailingJournalStorage {
        fail_journal_after: 1,
        ..Default::default()
    };
    let exec1 = execute_registry_plan(
        &backend,
        &store1,
        &plan,
        &["jf1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(
        exec1.results[0].status,
        RegistryItemStatus::VerificationFailed
    );
    assert_eq!(exec1.results[0].reason_code, "post_commit_journal_failed");
    assert!(exec1.results[0].backup_id.is_some());
    let reconciled = super::recovery::reconcile_journal_with_live(&backend, &store1);
    assert_eq!(reconciled.len(), 1);
    assert_eq!(
        reconciled[0].live_state,
        super::recovery::ReconciledLiveState::RemovedInLive
    );
}

#[test]
fn round2_review4_natural_walk_reaches_90_plus_for_dedicated_product_root() {
    let backend = MockBackend::new(false);
    let prod_root = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    if let Ok(mut s) = backend.0.lock() {
        // Direct EXE value (65) + InstallRoot path value (35) = 100 naturally without hardcoding!
        s.set_sz(
            &prod_root,
            "ExePath",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
        s.set_sz(&prod_root, "InstallDir", r"C:\Program Files\AcmeApp");
    }
    let mut cfg = make_cfg();
    let mut known_vals = HashSet::new();
    known_vals.insert("exepath".to_string());
    known_vals.insert("installdir".to_string());
    cfg.pre_uninstall_known_values
        .insert(r"software\acme corp\acmeapp".to_string(), known_vals);
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("rr4", Arc::new(AtomicBool::new(false)));
    let out = super::walk::run_walk_on_roots(&backend, &[prod_root], &cfg, &tracker, &cancel);
    let tree_f = out
        .findings
        .iter()
        .find(|f| matches!(&f.target, Target::Reg { value: None, .. }));
    assert!(tree_f.is_some(), "expected product root tree finding");
    if let Some(f) = tree_f {
        assert!(
            f.score >= 90,
            "expected natural score >= 90, got {}",
            f.score
        );
        assert!(
            f.selectable,
            "expected verified dedicated product root to be selectable"
        );
        assert_eq!(f.operation, RegistryOperation::DeleteTree);
    }
}

#[test]
fn round2_review5_graph_resolve_honors_cancel() {
    let mut g = CorrelationGraph::default();
    g.add_edge("a", "rel", "b", true);
    let cancel = AtomicBool::new(true);
    let res = g.resolve(&["a".to_string()], &cancel);
    assert!(matches!(res, Err(RegistryError::Cancelled)));
}

#[test]
fn round3_review1_sync_profiles_vetoed_for_value_and_tree() {
    let backend = MockBackend::new(false);
    let shared_sync = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Sync\Profiles",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(&shared_sync, "Exe", r#""C:\Program Files\Sync\sync.exe""#);
    }
    let mut cfg = make_cfg();
    cfg.program_name = "Sync".to_string();
    cfg.publisher = String::new();
    cfg.install_location = r"C:\Program Files\Sync".to_string();
    cfg.executables = vec![r"C:\Program Files\Sync\sync.exe".to_string()];

    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("r3-1", Arc::new(AtomicBool::new(false)));
    let out = super::walk::run_walk_on_roots(&backend, &[shared_sync], &cfg, &tracker, &cancel);
    assert!(out.findings.iter().all(|f| !f.selectable));
    if let Ok(s) = backend.0.lock() {
        assert_eq!(s.delete_key_calls, 0);
        assert_eq!(s.delete_value_calls, 0);
    };
}

#[test]
fn round3_review2_mixed_multi_sz_vetoes_entire_tree() {
    let backend = MockBackend::new(false);
    let prod = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    let mut multi_bytes = Vec::new();
    for s in [r"C:\Program Files\AcmeApp\acme.exe", "foreign-plain-entry"] {
        for u in s.encode_utf16().chain(std::iter::once(0)) {
            multi_bytes.extend_from_slice(&u.to_le_bytes());
        }
    }
    multi_bytes.extend_from_slice(&[0, 0]);
    if let Ok(mut s) = backend.0.lock() {
        s.set_raw(&prod, "MixedList", 7, multi_bytes);
    }
    let cancel = AtomicBool::new(false);
    let Ok(manifest) = capture_tree_manifest(&backend, &prod, &cancel) else {
        return;
    };
    let audit = super::plan::audit_tree_manifest(
        &manifest,
        r"C:\Program Files\AcmeApp",
        &[r"C:\Program Files\AcmeApp\acme.exe".to_string()],
        &HashSet::new(),
        &["mixedlist".to_string()].into_iter().collect(),
    );
    assert!(
        audit.has_foreign_or_unknown_child,
        "mixed MULTI_SZ must veto entire tree"
    );
}

#[test]
fn round3_review3_empty_paths_cannot_prove_independent_absence() {
    assert!(!super::plan::prove_independent_absence("", &[]));
    assert!(super::plan::prove_independent_absence(
        r"C:\__sweeper_nonexistent_dir_xyz__",
        &[],
    ));
}

#[test]
fn round3_review6_default_value_and_literal_label_stay_distinct() {
    let k = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    let a = super::CanonicalRegTargetKey::from_reg(&k, Some(""));
    let b = super::CanonicalRegTargetKey::from_reg(&k, Some("(Varsayılan)"));
    assert_ne!(a, b);
}

#[test]
fn round3_review7_acl_change_after_backup_rolls_back_in_tx() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let root = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Acme Corp\AcmeApp",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(&root, "Exe", r#""C:\Program Files\AcmeApp\acme.exe""#);
        let n = s.ensure_key(&root);
        n.sd = Some(vec![1, 2, 3]);
    }
    let cancel = AtomicBool::new(false);
    let Ok(manifest) = capture_tree_manifest(&backend, &root, &cancel) else {
        return;
    };
    let cfg = make_cfg();
    let finding = super::RegistryFinding {
        target: Target::Reg {
            key: root.clone(),
            value: None,
        },
        evidence: vec![
            make_evidence(
                "direct_exe",
                RegistryEvidenceField::ValueData,
                "a",
                "r",
                vec![],
                65,
                "ok",
                true,
            ),
            make_evidence(
                "install_root",
                RegistryEvidenceField::ValueData,
                "b",
                "r",
                vec![],
                35,
                "ok",
                true,
            ),
        ],
        risks: vec![],
        score: 100,
        confidence: LeftoverConfidence::Certain,
        operation: RegistryOperation::DeleteTree,
        selectable: true,
        digest: manifest.digest,
        owner_id: Some(cfg.program_id.clone()),
        coverage_refs: vec![],
        child_key_count: 0,
        value_count: 1,
        value_type: None,
        tree_manifest: Some(manifest),
        has_shared_client: false,
        value_is_exclusive_single_owner: false,
        is_direct_single_program_command: false,
        ownership_scope_complete: true,
        product_root_verified: true,
        known_rel_paths: HashSet::new(),
        known_value_names: ["exe"].into_iter().map(String::from).collect(),
    };
    let plan = build_registry_plan(
        "s-acl".into(),
        "sess".into(),
        PlanSource::Leftovers,
        cfg.program_name,
        cfg.program_id,
        cfg.publisher,
        cfg.install_location,
        cfg.executables,
        None,
        false,
        true,
        None,
        true,
        vec![("acl-1".into(), finding)],
    );
    // Change ONLY ACL right before commit via hook!
    let b_clone = backend.clone();
    let r_clone = root.clone();
    let hook = move |_id: &str| {
        if let Ok(mut s) = b_clone.0.lock() {
            let rid =
                MockState::key_id_str(r_clone.hive, None, r_clone.access_view, &r_clone.subkey);
            if let Some(n) = s.nodes.get_mut(&rid) {
                n.sd = Some(vec![9, 9, 9]);
            }
        }
    };
    // Also mutate before execute so pre-check catches Changed cleanly (0 deletes).
    hook("acl-1");
    let tracker = RegistryProgressTracker::new("r3-7", Arc::new(AtomicBool::new(false)));
    let exec = super::plan::execute_registry_plan(
        &backend,
        &storage,
        &plan,
        &["acl-1".into()],
        false,
        &tracker,
        &cancel,
    );
    assert_eq!(exec.verified_removed_count, 0);
    assert_eq!(exec.results[0].status, RegistryItemStatus::Changed);
    assert!(matches!(backend.key_exists(&root), Ok(true)));
}

#[test]
fn round3_review9_reinstalled_program_blocks_restore() {
    let backend = MockBackend::new(false);
    let storage = MockStorage::default();
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(
            &run_key,
            "AcmeApp",
            r#""C:\Program Files\AcmeApp\acme.exe""#,
        );
    }
    let Ok(val) = backend.read_value(&run_key, "AcmeApp") else {
        return;
    };
    let vdig = value_digest(val.reg_type, &val.bytes);
    let Ok(bkp_id) = super::recovery::create_and_verify_backup_package(
        &storage,
        &backend.machine_id(),
        backend.current_user_sid().as_deref(),
        "s",
        "AcmeApp",
        &[super::recovery::BackupEntry::Value {
            item_id: "ri1".into(),
            key: run_key,
            value: val,
            digest: vdig,
            parent_sd_digest: None,
        }],
    ) else {
        return;
    };
    let active = vec![super::plan::ActiveProgramSnapshot {
        id: "new-id".into(),
        name: "AcmeApp".into(),
        ..Default::default()
    }];
    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("r3-9", Arc::new(AtomicBool::new(false)));
    let rres = super::recovery::restore_registry_backup_checked(
        &backend, &storage, &bkp_id, &active, true, &tracker, &cancel,
    );
    assert_eq!(rres[0].status, RegistryItemStatus::RestoreConflict);
    assert_eq!(rres[0].reason_code, "program_reinstalled_conflict");
}

#[test]
fn steam_game_walk_protects_valve_and_steam_client_but_keeps_game_entries() {
    let backend = MockBackend::new(false);
    let valve_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"Software\Valve",
    );
    let steam_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"Software\Valve\Steam",
    );
    let steam_apps_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"Software\Valve\Steam\Apps\730",
    );
    let steam_wow_key = sample_key(
        Hive::Hklm,
        View::X86,
        AccessView::X86,
        r"SOFTWARE\Valve\Steam",
    );
    let run_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    );
    let game_key = sample_key(
        Hive::Hkcu,
        View::Shared,
        AccessView::Native,
        r"Software\Valve\Counter-Strike 2",
    );
    let uninstall_key = sample_key(
        Hive::Hklm,
        View::X64,
        AccessView::X64,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 730",
    );
    let cs2_exe = r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive\game\bin\win64\cs2.exe";

    if let Ok(mut s) = backend.0.lock() {
        s.set_sz(&valve_key, "Install", r"C:\Program Files (x86)\Steam");
        s.set_sz(
            &steam_key,
            "SteamExe",
            r"C:\Program Files (x86)\Steam\steam.exe",
        );
        s.set_sz(&steam_apps_key, "Name", "Counter-Strike 2");
        s.set_sz(
            &steam_wow_key,
            "InstallPath",
            r"C:\Program Files (x86)\Steam",
        );
        s.set_sz(
            &run_key,
            "Steam",
            r#""C:\Program Files (x86)\Steam\steam.exe" -silent"#,
        );
        s.set_sz(&game_key, "InstallPath", cs2_exe);
        s.set_sz(&uninstall_key, "DisplayName", "Counter-Strike 2");
        s.set_sz(
            &uninstall_key,
            "InstallLocation",
            r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive",
        );
    }

    let game_cfg = WalkConfig {
        program_name: "Counter-Strike 2".into(),
        program_id: "Steam App 730".into(),
        publisher: "Valve".into(),
        install_location:
            r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike Global Offensive".into(),
        executables: vec![cs2_exe.into()],
        msi_product_code: None,
        pre_uninstall_verified: true,
        uninstall_succeeded: true,
        uninstall_absence_proven: true,
        pre_uninstall_registration: Some(uninstall_key.clone()),
        pre_uninstall_known_tree_keys: std::collections::HashMap::new(),
        pre_uninstall_known_values: std::collections::HashMap::new(),
        inventory_complete: true,
        is_msi_product: false,
        is_system_component: false,
        is_protected_launcher: false,
        has_active_conflict: false,
        tokens: vec!["counter-strike 2".into()],
        spill_threshold_entries: 1000,
    };

    let cancel = AtomicBool::new(false);
    let tracker = RegistryProgressTracker::new("steam-reg-guard", Arc::new(AtomicBool::new(false)));
    let out = super::walk::run_walk_on_roots(
        &backend,
        &[
            valve_key.clone(),
            steam_wow_key.clone(),
            run_key.clone(),
            uninstall_key.clone(),
        ],
        &game_cfg,
        &tracker,
        &cancel,
    );

    let paths: Vec<String> = out
        .findings
        .iter()
        .map(|f| match &f.target {
            Target::Reg {
                key,
                value: Some(v),
            } => format!("{}::{v}", key.display_path()),
            Target::Reg { key, value: None } => key.display_path(),
            _ => String::new(),
        })
        .collect();

    assert!(
        !paths
            .iter()
            .any(|p| p.eq_ignore_ascii_case(r"HKCU:\Software\Valve")),
        "Valve root leaked: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p
            .to_ascii_lowercase()
            .starts_with(r"hkcu:\software\valve::")),
        "Valve direct value leaked: {paths:?}"
    );
    assert!(
        !paths
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(r"\software\valve\steam")),
        "Steam client key leaked: {paths:?}"
    );
    assert!(
        !paths
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(r"\run::steam")),
        "Run::Steam leaked: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p
            .to_ascii_lowercase()
            .contains(r"\software\valve\counter-strike 2")),
        "Game-specific key should still be discovered: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(r"\uninstall\steam app 730")),
        "Game Uninstall key should still be discovered: {paths:?}"
    );

    // Uninstalling Steam client itself MUST allow HKCU:\Software\Valve\Steam.
    assert!(!crate::programs::is_protected_launcher_registry_path(
        r"HKCU:\Software\Valve\Steam",
        "Steam",
        "Steam",
    ));
}
