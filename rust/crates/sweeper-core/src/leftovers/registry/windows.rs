//! Production Win32 + KTM transactional Registry adapter.
//!
//! Uses wide-character APIs, `ERROR_MORE_DATA` dynamic buffer growth on the same index,
//! `KEY_OPEN_LINK` symlink inspection without following, RAII handle/transaction guards,
//! and KTM transactions (`CreateTransaction`, `RegOpenKeyTransactedW`,
//! `RegCreateKeyTransactedW`, `RegDeleteKeyTransactedW`).

use std::sync::atomic::{AtomicBool, Ordering};

use super::{
    EnumKeyEntry, KeyReadSnapshot, RawRegValue, RegistryBackend, RegistryError, RegistryTx,
};
use crate::leftovers::{AccessView, Hive, RegKeyId};

pub struct WindowsRegistryBackend {
    is_64bit: bool,
    current_sid: Option<String>,
    machine_id: String,
}

impl WindowsRegistryBackend {
    pub fn new() -> Self {
        Self {
            is_64bit: cfg!(target_arch = "x86_64") || is_wow64_process(),
            current_sid: crate::windows_system::current_user_sid(),
            machine_id: read_machine_guid().unwrap_or_else(|| "unknown-machine".to_string()),
        }
    }
}

impl Default for WindowsRegistryBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
fn is_wow64_process() -> bool {
    // Check environment variable PROCESSOR_ARCHITEW6432 as a safe side-effect-free signal.
    std::env::var_os("PROCESSOR_ARCHITEW6432").is_some()
}

#[cfg(not(windows))]
fn is_wow64_process() -> bool {
    false
}

#[cfg(windows)]
fn read_machine_guid() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    use winreg::RegKey;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Cryptography",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()
        .and_then(|k| k.get_value::<String, _>("MachineGuid").ok())
}

#[cfg(not(windows))]
fn read_machine_guid() -> Option<String> {
    None
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION,
        ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION,
        HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyTransactedW, RegDeleteKeyTransactedW, RegDeleteValueW,
        RegEnumKeyExW, RegEnumValueW, RegGetKeySecurity, RegOpenKeyExW, RegOpenKeyTransactedW,
        RegQueryInfoKeyW, RegQueryValueExW, RegSetKeySecurity, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_CREATE_SUB_KEY,
        KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY,
        KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE,
    };

    const DELETE_RIGHT: u32 = 0x0001_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const REG_OPTION_OPEN_LINK: u32 = 0x0008;
    const REG_LINK_TYPE: u32 = 6;
    const MAX_VALUE_ALLOC_BYTES: usize = 64 * 1024 * 1024;
    const MAX_KEY_NAME_UNITS: usize = 4096;
    const MAX_VALUE_NAME_UNITS: usize = 32768;

    #[link(name = "ktmw32")]
    extern "system" {
        fn CreateTransaction(
            lp_transaction_attributes: *mut c_void,
            uow: *mut c_void,
            create_options: u32,
            isolation_level: u32,
            isolation_flags: u32,
            timeout: u32,
            description: *const u16,
        ) -> HANDLE;
        fn CommitTransaction(transaction_handle: HANDLE) -> i32;
        fn RollbackTransaction(transaction_handle: HANDLE) -> i32;
    }

    pub(super) struct OwnedHkey(HKEY);

    impl OwnedHkey {
        pub fn raw(&self) -> HKEY {
            self.0
        }
    }

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    pub(super) struct OwnedTx {
        handle: HANDLE,
        committed: bool,
    }

    // SAFETY: Win32 kernel transaction handles are safe to move between threads;
    // `WindowsRegistryTx` requires `&mut self` for mutating calls and closes via RAII.
    unsafe impl Send for OwnedTx {}

    impl OwnedTx {
        fn create(description: &str) -> Result<Self, RegistryError> {
            let desc_w = to_wide_nul(description);
            let h = unsafe {
                CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 30_000, desc_w.as_ptr())
            };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return Err(RegistryError::Unsupported(
                    "KTM transaction creation unavailable".to_string(),
                ));
            }
            Ok(Self {
                handle: h,
                committed: false,
            })
        }

        fn raw(&self) -> HANDLE {
            self.handle
        }

        fn commit(mut self) -> Result<(), RegistryError> {
            let ok = unsafe { CommitTransaction(self.handle) };
            self.committed = true;
            let _ = unsafe { CloseHandle(self.handle) };
            self.handle = null_mut();
            if ok == 0 {
                return Err(RegistryError::Changed);
            }
            Ok(())
        }

        fn rollback(mut self) -> Result<(), RegistryError> {
            let ok = unsafe { RollbackTransaction(self.handle) };
            self.committed = true;
            let _ = unsafe { CloseHandle(self.handle) };
            self.handle = null_mut();
            if ok == 0 {
                return Err(RegistryError::Io(None, "rollback failed".to_string()));
            }
            Ok(())
        }
    }

    impl Drop for OwnedTx {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                if !self.committed {
                    unsafe {
                        RollbackTransaction(self.handle);
                    }
                }
                unsafe {
                    CloseHandle(self.handle);
                }
                self.handle = null_mut();
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn map_win32_err(code: u32) -> RegistryError {
        match code {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => RegistryError::NotFound,
            ERROR_ACCESS_DENIED => RegistryError::AccessDenied(Some(code)),
            ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION => RegistryError::Locked(Some(code)),
            // ERROR_TRANSACTIONAL_CONFLICT (6800), ERROR_TRANSACTION_NOT_ACTIVE (6701),
            // ERROR_TRANSACTION_ALREADY_ABORTED (6703), ERROR_DIR_NOT_EMPTY (145)
            6800 | 6701 | 6703 | 145 => RegistryError::Changed,
            _ => RegistryError::Io(Some(code), format!("win32 error {code}")),
        }
    }

    fn wow_flag(access_view: AccessView) -> u32 {
        match access_view {
            AccessView::X86 => KEY_WOW64_32KEY,
            AccessView::X64 => KEY_WOW64_64KEY,
            AccessView::Native => 0,
        }
    }

    fn root_and_subkey(key: &RegKeyId) -> Result<(HKEY, Vec<u16>), RegistryError> {
        let (root, sid_prefix) = match key.hive {
            Hive::Hkcu => (HKEY_CURRENT_USER, None),
            Hive::Hklm => (HKEY_LOCAL_MACHINE, None),
            Hive::Hku => {
                let sid = key
                    .sid
                    .as_deref()
                    .ok_or_else(|| RegistryError::CorruptData("HKU missing SID".to_string()))?;
                (HKEY_USERS, Some(sid))
            }
        };
        let mut wide: Vec<u16> = Vec::new();
        if let Some(sid) = sid_prefix {
            wide.extend(sid.encode_utf16());
        }
        // Prefer lossless UTF-16 segments directly when present.
        if !key.subkey_utf16.is_empty() {
            for seg in &key.subkey_utf16 {
                if seg.is_empty() {
                    continue;
                }
                if !wide.is_empty() {
                    wide.push(b'\\' as u16);
                }
                wide.extend_from_slice(seg);
            }
        } else if !key.subkey.is_empty() {
            if !wide.is_empty() {
                wide.push(b'\\' as u16);
            }
            wide.extend(key.subkey.encode_utf16());
        }
        wide.push(0);
        Ok((root, wide))
    }

    const REG_CREATED_NEW_KEY_DISP: u32 = 1;

    /// Splits a key into predefined root hive and lossless UTF-16 segments for segment-by-segment opening.
    fn root_and_segments_w(key: &RegKeyId) -> Result<(HKEY, Vec<Vec<u16>>), RegistryError> {
        let mut segments: Vec<Vec<u16>> = Vec::new();
        let root = match key.hive {
            Hive::Hkcu => HKEY_CURRENT_USER,
            Hive::Hklm => HKEY_LOCAL_MACHINE,
            Hive::Hku => {
                let sid = key
                    .sid
                    .as_deref()
                    .ok_or_else(|| RegistryError::CorruptData("HKU missing SID".to_string()))?;
                segments.push(sid.encode_utf16().collect());
                HKEY_USERS
            }
        };
        if !key.subkey_utf16.is_empty() {
            for seg in &key.subkey_utf16 {
                if !seg.is_empty() {
                    segments.push(seg.clone());
                }
            }
        } else {
            for seg in key.subkey.split('\\').filter(|s| !s.is_empty()) {
                segments.push(seg.encode_utf16().collect());
            }
        }
        Ok((root, segments))
    }

    fn read_class_handle(h: HKEY) -> Result<Option<String>, RegistryError> {
        let mut buf: Vec<u16> = vec![0u16; 256];
        loop {
            let mut class_len = buf.len() as u32;
            let rc = unsafe {
                RegQueryInfoKeyW(
                    h,
                    buf.as_mut_ptr(),
                    &mut class_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_MORE_DATA {
                if buf.len() >= MAX_KEY_NAME_UNITS {
                    return Err(RegistryError::OutOfMemory);
                }
                buf.resize((buf.len() * 2).min(MAX_KEY_NAME_UNITS), 0);
                continue;
            }
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            if class_len == 0 {
                return Ok(None);
            }
            let slice = buf
                .get(..class_len as usize)
                .ok_or_else(|| RegistryError::CorruptData("invalid class length".to_string()))?;
            let class_str = String::from_utf16_lossy(slice);
            return if class_str.is_empty() {
                Ok(None)
            } else {
                Ok(Some(class_str))
            };
        }
    }

    fn open_key_readonly(key: &RegKeyId, open_link: bool) -> Result<OwnedHkey, RegistryError> {
        if open_link {
            return open_key_no_symlink_readonly(key, KEY_READ);
        }
        let (root, sub_w) = root_and_subkey(key)?;
        let mut h: HKEY = null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                root,
                sub_w.as_ptr(),
                0,
                KEY_READ | wow_flag(key.access_view),
                &mut h,
            )
        };
        if rc != 0 {
            return Err(map_win32_err(rc));
        }
        Ok(OwnedHkey(h))
    }

    /// Walks every segment along `key` with `REG_OPTION_OPEN_LINK` and checks `is_handle_symlink`
    /// on every segment. Any symlink or symlink-query error fails closed immediately.
    fn open_key_no_symlink_readonly(
        key: &RegKeyId,
        final_sam: u32,
    ) -> Result<OwnedHkey, RegistryError> {
        let (root, segments) = root_and_segments_w(key)?;
        let wow = wow_flag(key.access_view);
        if segments.is_empty() {
            let mut h: HKEY = null_mut();
            let rc = unsafe {
                RegOpenKeyExW(
                    root,
                    [0u16].as_ptr(),
                    REG_OPTION_OPEN_LINK,
                    final_sam | wow,
                    &mut h,
                )
            };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let guard = OwnedHkey(h);
            if is_handle_symlink(guard.raw())? {
                return Err(RegistryError::Symlink);
            }
            return Ok(guard);
        }
        let mut current: Option<OwnedHkey> = None;
        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            let sam = if is_last {
                final_sam | KEY_QUERY_VALUE | wow
            } else {
                KEY_QUERY_VALUE | wow
            };
            let parent = current.as_ref().map_or(root, OwnedHkey::raw);
            let mut seg_w = seg.clone();
            if seg_w.last() != Some(&0) {
                seg_w.push(0);
            }
            let mut h: HKEY = null_mut();
            let rc =
                unsafe { RegOpenKeyExW(parent, seg_w.as_ptr(), REG_OPTION_OPEN_LINK, sam, &mut h) };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let guard = OwnedHkey(h);
            if is_handle_symlink(guard.raw())? {
                return Err(RegistryError::Symlink);
            }
            current = Some(guard);
        }
        current.ok_or(RegistryError::NotFound)
    }

    fn open_key_tx(
        tx: &OwnedTx,
        key: &RegKeyId,
        sam: u32,
        _open_link: bool,
    ) -> Result<OwnedHkey, RegistryError> {
        let (root, segments) = root_and_segments_w(key)?;
        let wow = wow_flag(key.access_view);
        if segments.is_empty() {
            let mut h: HKEY = null_mut();
            let rc = unsafe {
                RegOpenKeyTransactedW(
                    root,
                    [0u16].as_ptr(),
                    REG_OPTION_OPEN_LINK,
                    sam | KEY_QUERY_VALUE | wow,
                    &mut h,
                    tx.raw(),
                    null(),
                )
            };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let guard = OwnedHkey(h);
            if is_handle_symlink(guard.raw())? {
                return Err(RegistryError::Symlink);
            }
            return Ok(guard);
        }
        let mut current: Option<OwnedHkey> = None;
        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            let seg_sam = if is_last {
                sam | KEY_QUERY_VALUE | wow
            } else {
                KEY_QUERY_VALUE | wow
            };
            let parent = current.as_ref().map_or(root, OwnedHkey::raw);
            let mut seg_w = seg.clone();
            if seg_w.last() != Some(&0) {
                seg_w.push(0);
            }
            let mut h: HKEY = null_mut();
            let rc = unsafe {
                RegOpenKeyTransactedW(
                    parent,
                    seg_w.as_ptr(),
                    REG_OPTION_OPEN_LINK,
                    seg_sam,
                    &mut h,
                    tx.raw(),
                    null(),
                )
            };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let guard = OwnedHkey(h);
            if is_handle_symlink(guard.raw())? {
                return Err(RegistryError::Symlink);
            }
            current = Some(guard);
        }
        current.ok_or(RegistryError::NotFound)
    }

    /// Fails closed: returns `Err` on any Win32 query error other than `ERROR_FILE_NOT_FOUND`.
    fn is_handle_symlink(h: HKEY) -> Result<bool, RegistryError> {
        let sym_name = to_wide_nul("SymbolicLinkValue");
        let mut vtype: u32 = 0;
        let mut len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                h,
                sym_name.as_ptr(),
                null_mut(),
                &mut vtype,
                null_mut(),
                &mut len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if rc == 0 || rc == ERROR_MORE_DATA {
            return Ok(vtype == REG_LINK_TYPE);
        }
        Err(map_win32_err(rc))
    }

    fn read_sd_handle(h: HKEY) -> Result<Option<Vec<u8>>, RegistryError> {
        let info =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed: u32 = 0;
        let rc1 = unsafe { RegGetKeySecurity(h, info, null_mut(), &mut needed) };
        if rc1 != 0 && rc1 != 122 {
            // 122 = ERROR_INSUFFICIENT_BUFFER
            return Err(map_win32_err(rc1));
        }
        if needed == 0 || needed > 1024 * 1024 {
            return Ok(None);
        }
        let mut sd = vec![0u8; needed as usize];
        let rc2 = unsafe {
            RegGetKeySecurity(
                h,
                info,
                sd.as_mut_ptr() as PSECURITY_DESCRIPTOR,
                &mut needed,
            )
        };
        if rc2 != 0 {
            return Err(map_win32_err(rc2));
        }
        sd.truncate(needed as usize);
        Ok(Some(sd))
    }

    fn enum_subkeys_handle(
        h: HKEY,
        cancel: &AtomicBool,
    ) -> Result<Vec<EnumKeyEntry>, RegistryError> {
        let mut out = Vec::new();
        let mut index: u32 = 0;
        let mut buf: Vec<u16> = vec![0u16; 256];
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(RegistryError::Cancelled);
            }
            let mut name_len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    h,
                    index,
                    buf.as_mut_ptr(),
                    &mut name_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA {
                if buf.len() >= MAX_KEY_NAME_UNITS {
                    return Err(RegistryError::OutOfMemory);
                }
                buf.resize((buf.len() * 2).min(MAX_KEY_NAME_UNITS), 0);
                continue;
            }
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let slice = buf
                .get(..name_len as usize)
                .ok_or_else(|| RegistryError::CorruptData("invalid key name length".to_string()))?;
            let name_utf16 = slice.to_vec();
            let name = String::from_utf16_lossy(&name_utf16);
            out.push(EnumKeyEntry { name_utf16, name });
            index = index.saturating_add(1);
        }
        Ok(out)
    }

    fn enum_values_handle(h: HKEY, cancel: &AtomicBool) -> Result<Vec<RawRegValue>, RegistryError> {
        let mut out = Vec::new();
        let mut index: u32 = 0;
        let mut name_buf: Vec<u16> = vec![0u16; 256];
        let mut data_buf: Vec<u8> = vec![0u8; 4096];
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(RegistryError::Cancelled);
            }
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut vtype: u32 = 0;
            let rc = unsafe {
                RegEnumValueW(
                    h,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null_mut(),
                    &mut vtype,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA {
                let mut grew = false;
                if (data_len as usize) > data_buf.len() {
                    let target = (data_len as usize).saturating_add(64);
                    if target > MAX_VALUE_ALLOC_BYTES {
                        return Err(RegistryError::OutOfMemory);
                    }
                    data_buf.resize(target, 0);
                    grew = true;
                }
                if (name_len as usize) >= name_buf.len().saturating_sub(1) {
                    if name_buf.len() >= MAX_VALUE_NAME_UNITS {
                        return Err(RegistryError::OutOfMemory);
                    }
                    name_buf.resize((name_buf.len() * 2).min(MAX_VALUE_NAME_UNITS), 0);
                    grew = true;
                }
                if !grew {
                    let target = (data_buf.len() * 2).min(MAX_VALUE_ALLOC_BYTES);
                    if target <= data_buf.len() {
                        return Err(RegistryError::OutOfMemory);
                    }
                    data_buf.resize(target, 0);
                }
                continue;
            }
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let name_slice = name_buf.get(..name_len as usize).ok_or_else(|| {
                RegistryError::CorruptData("invalid value name length".to_string())
            })?;
            let data_slice = data_buf.get(..data_len as usize).ok_or_else(|| {
                RegistryError::CorruptData("invalid value data length".to_string())
            })?;
            let name_utf16 = name_slice.to_vec();
            let name = String::from_utf16_lossy(&name_utf16);
            out.push(RawRegValue {
                name_utf16,
                name,
                reg_type: vtype,
                bytes: data_slice.to_vec(),
            });
            index = index.saturating_add(1);
        }
        Ok(out)
    }

    fn read_value_handle(h: HKEY, value_name: &str) -> Result<RawRegValue, RegistryError> {
        let name_w = to_wide_nul(value_name);
        let mut vtype: u32 = 0;
        let mut data_len: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                h,
                name_w.as_ptr(),
                null_mut(),
                &mut vtype,
                null_mut(),
                &mut data_len,
            )
        };
        if rc != 0 && rc != ERROR_MORE_DATA {
            return Err(map_win32_err(rc));
        }
        if (data_len as usize) > MAX_VALUE_ALLOC_BYTES {
            return Err(RegistryError::OutOfMemory);
        }
        let mut buf = vec![0u8; data_len as usize];
        let mut actual_len = data_len;
        let rc2 = unsafe {
            RegQueryValueExW(
                h,
                name_w.as_ptr(),
                null_mut(),
                &mut vtype,
                if buf.is_empty() {
                    null_mut()
                } else {
                    buf.as_mut_ptr()
                },
                &mut actual_len,
            )
        };
        if rc2 != 0 {
            return Err(map_win32_err(rc2));
        }
        buf.truncate(actual_len as usize);
        let name_utf16: Vec<u16> = value_name.encode_utf16().collect();
        Ok(RawRegValue {
            name_utf16,
            name: value_name.to_string(),
            reg_type: vtype,
            bytes: buf,
        })
    }

    impl RegistryBackend for WindowsRegistryBackend {
        fn is_64bit_os(&self) -> bool {
            self.is_64bit
        }

        fn current_user_sid(&self) -> Option<String> {
            self.current_sid.clone()
        }

        fn machine_id(&self) -> String {
            self.machine_id.clone()
        }

        fn supports_transactions(&self) -> bool {
            OwnedTx::create("SweeperWin probe").is_ok()
        }

        fn list_loaded_user_sids(&self) -> Result<(Vec<String>, u64), RegistryError> {
            let cancel = AtomicBool::new(false);
            let h = OwnedHkey(HKEY_USERS);
            // Never close predefined HKEY_USERS.
            let entries = enum_subkeys_handle(h.raw(), &cancel)?;
            std::mem::forget(h);

            let mut sids = Vec::new();
            let mut excluded = 0u64;
            for entry in entries {
                let name = entry.name.trim();
                let upper = name.to_ascii_uppercase();
                if upper == ".DEFAULT"
                    || upper == "S-1-5-18"
                    || upper == "S-1-5-19"
                    || upper == "S-1-5-20"
                    || upper == "S-1-5-18_CLASSES"
                    || upper == "S-1-5-19_CLASSES"
                    || upper == "S-1-5-20_CLASSES"
                {
                    excluded = excluded.saturating_add(1);
                    continue;
                }
                if upper.starts_with("S-1-") {
                    sids.push(name.to_string());
                } else {
                    excluded = excluded.saturating_add(1);
                }
            }
            Ok((sids, excluded))
        }

        fn expand_env_for_sid(&self, sid: Option<&str>, raw: &str) -> Option<String> {
            if !raw.contains('%') {
                return Some(raw.to_string());
            }
            // Only expand using current process environment for current user / HKLM.
            if let Some(target_sid) = sid {
                if let Some(cur) = self.current_sid.as_deref() {
                    if !cur.eq_ignore_ascii_case(target_sid) {
                        return None;
                    }
                }
            }
            let expanded = crate::programs::expand_windows_env_vars(raw);
            if expanded.contains('%') {
                // Unknown env var remains unexpanded: return None so caller treats it as hint only.
                return None;
            }
            Some(expanded)
        }

        fn key_exists(&self, key: &RegKeyId) -> Result<bool, RegistryError> {
            match open_key_readonly(key, true) {
                Ok(_) => Ok(true),
                Err(RegistryError::NotFound) => Ok(false),
                Err(e) => Err(e),
            }
        }

        fn is_symlink(&self, key: &RegKeyId) -> Result<bool, RegistryError> {
            match open_key_no_symlink_readonly(key, KEY_QUERY_VALUE) {
                Ok(h) => is_handle_symlink(h.raw()),
                Err(RegistryError::Symlink) => Ok(true),
                Err(e) => Err(e),
            }
        }

        fn read_key_snapshot(
            &self,
            key: &RegKeyId,
            cancel: &AtomicBool,
        ) -> Result<KeyReadSnapshot, RegistryError> {
            let h = open_key_no_symlink_readonly(key, KEY_READ)?;
            let subkeys = enum_subkeys_handle(h.raw(), cancel)?;
            let values = enum_values_handle(h.raw(), cancel)?;
            Ok(KeyReadSnapshot { subkeys, values })
        }

        fn enum_subkeys(
            &self,
            key: &RegKeyId,
            cancel: &AtomicBool,
        ) -> Result<Vec<EnumKeyEntry>, RegistryError> {
            let h = open_key_no_symlink_readonly(key, KEY_ENUMERATE_SUB_KEYS)?;
            enum_subkeys_handle(h.raw(), cancel)
        }

        fn enum_values(
            &self,
            key: &RegKeyId,
            cancel: &AtomicBool,
        ) -> Result<Vec<RawRegValue>, RegistryError> {
            let h = open_key_no_symlink_readonly(key, KEY_QUERY_VALUE)?;
            enum_values_handle(h.raw(), cancel)
        }

        fn read_value(
            &self,
            key: &RegKeyId,
            value_name: &str,
        ) -> Result<RawRegValue, RegistryError> {
            let h = open_key_no_symlink_readonly(key, KEY_QUERY_VALUE)?;
            read_value_handle(h.raw(), value_name)
        }

        fn read_security_descriptor(
            &self,
            key: &RegKeyId,
        ) -> Result<Option<Vec<u8>>, RegistryError> {
            let guard = open_key_no_symlink_readonly(key, READ_CONTROL)?;
            read_sd_handle(guard.raw())
        }

        fn read_key_class(&self, key: &RegKeyId) -> Result<Option<String>, RegistryError> {
            let guard = open_key_no_symlink_readonly(key, KEY_QUERY_VALUE)?;
            read_class_handle(guard.raw())
        }

        fn begin_transaction(
            &self,
            description: &str,
        ) -> Result<Box<dyn RegistryTx>, RegistryError> {
            let tx = OwnedTx::create(description)?;
            Ok(Box::new(WindowsRegistryTx { tx }))
        }
    }

    pub struct WindowsRegistryTx {
        tx: OwnedTx,
    }

    impl RegistryTx for WindowsRegistryTx {
        fn key_exists(&self, key: &RegKeyId) -> Result<bool, RegistryError> {
            match open_key_tx(&self.tx, key, KEY_READ, true) {
                Ok(_) => Ok(true),
                Err(RegistryError::NotFound) => Ok(false),
                Err(e) => Err(e),
            }
        }

        fn enum_subkeys(
            &self,
            key: &RegKeyId,
            cancel: &AtomicBool,
        ) -> Result<Vec<EnumKeyEntry>, RegistryError> {
            let h = open_key_tx(&self.tx, key, KEY_ENUMERATE_SUB_KEYS, true)?;
            enum_subkeys_handle(h.raw(), cancel)
        }

        fn enum_values(
            &self,
            key: &RegKeyId,
            cancel: &AtomicBool,
        ) -> Result<Vec<RawRegValue>, RegistryError> {
            let h = open_key_tx(&self.tx, key, KEY_QUERY_VALUE, true)?;
            enum_values_handle(h.raw(), cancel)
        }

        fn read_value(
            &self,
            key: &RegKeyId,
            value_name: &str,
        ) -> Result<RawRegValue, RegistryError> {
            let h = open_key_tx(&self.tx, key, KEY_QUERY_VALUE, true)?;
            read_value_handle(h.raw(), value_name)
        }

        fn read_security_descriptor(
            &self,
            key: &RegKeyId,
        ) -> Result<Option<Vec<u8>>, RegistryError> {
            let h = open_key_tx(&self.tx, key, READ_CONTROL, true)?;
            read_sd_handle(h.raw())
        }

        fn read_key_class(&self, key: &RegKeyId) -> Result<Option<String>, RegistryError> {
            let h = open_key_tx(&self.tx, key, KEY_QUERY_VALUE, true)?;
            read_class_handle(h.raw())
        }

        fn delete_value(&mut self, key: &RegKeyId, value_name: &str) -> Result<(), RegistryError> {
            let h = open_key_tx(&self.tx, key, KEY_SET_VALUE | KEY_QUERY_VALUE, true)?;
            let name_w = to_wide_nul(value_name);
            let rc = unsafe { RegDeleteValueW(h.raw(), name_w.as_ptr()) };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            Ok(())
        }

        fn delete_empty_key(
            &mut self,
            key: &RegKeyId,
            cancel: &AtomicBool,
        ) -> Result<(), RegistryError> {
            let (root, sub_w) = root_and_subkey(key)?;
            // Confirm empty before invoking RegDeleteKeyTransactedW.
            let h = open_key_tx(&self.tx, key, KEY_READ | DELETE_RIGHT, true)?;
            if !enum_subkeys_handle(h.raw(), cancel)?.is_empty()
                || !enum_values_handle(h.raw(), cancel)?.is_empty()
            {
                return Err(RegistryError::Changed);
            }
            drop(h);
            let rc = unsafe {
                RegDeleteKeyTransactedW(
                    root,
                    sub_w.as_ptr(),
                    wow_flag(key.access_view),
                    0,
                    self.tx.raw(),
                    null(),
                )
            };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            Ok(())
        }

        fn create_key(
            &mut self,
            key: &RegKeyId,
            class_name: Option<&str>,
        ) -> Result<(), RegistryError> {
            let (root, sub_w) = root_and_subkey(key)?;
            let class_w = class_name.map(to_wide_nul);
            let mut h: HKEY = null_mut();
            let mut disp: u32 = 0;
            let rc = unsafe {
                RegCreateKeyTransactedW(
                    root,
                    sub_w.as_ptr(),
                    0,
                    class_w
                        .as_ref()
                        .map_or(null_mut(), |v| v.as_ptr() as *mut u16),
                    REG_OPTION_NON_VOLATILE,
                    KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | wow_flag(key.access_view),
                    null(),
                    &mut h,
                    &mut disp,
                    self.tx.raw(),
                    null(),
                )
            };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            let _guard = OwnedHkey(h);
            if disp != REG_CREATED_NEW_KEY_DISP {
                return Err(RegistryError::Changed);
            }
            Ok(())
        }

        fn set_value(&mut self, key: &RegKeyId, value: &RawRegValue) -> Result<(), RegistryError> {
            let h = open_key_tx(&self.tx, key, KEY_SET_VALUE, true)?;
            let mut name_w = value.name_utf16.clone();
            if name_w.last() != Some(&0) {
                name_w.push(0);
            }
            let rc = unsafe {
                RegSetValueExW(
                    h.raw(),
                    name_w.as_ptr(),
                    0,
                    value.reg_type,
                    if value.bytes.is_empty() {
                        null()
                    } else {
                        value.bytes.as_ptr()
                    },
                    value.bytes.len() as u32,
                )
            };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            Ok(())
        }

        fn set_security_descriptor(
            &mut self,
            key: &RegKeyId,
            sd: &[u8],
        ) -> Result<(), RegistryError> {
            if sd.is_empty() {
                return Ok(());
            }
            let h = open_key_tx(&self.tx, key, WRITE_DAC | WRITE_OWNER | READ_CONTROL, true)?;
            let info =
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            let rc =
                unsafe { RegSetKeySecurity(h.raw(), info, sd.as_ptr() as PSECURITY_DESCRIPTOR) };
            if rc != 0 {
                return Err(map_win32_err(rc));
            }
            Ok(())
        }

        fn commit(self: Box<Self>) -> Result<(), RegistryError> {
            self.tx.commit()
        }

        fn rollback(self: Box<Self>) -> Result<(), RegistryError> {
            self.tx.rollback()
        }
    }
}

#[cfg(not(windows))]
impl RegistryBackend for WindowsRegistryBackend {
    fn is_64bit_os(&self) -> bool {
        false
    }
    fn current_user_sid(&self) -> Option<String> {
        None
    }
    fn machine_id(&self) -> String {
        self.machine_id.clone()
    }
    fn supports_transactions(&self) -> bool {
        false
    }
    fn list_loaded_user_sids(&self) -> Result<(Vec<String>, u64), RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn expand_env_for_sid(&self, _sid: Option<&str>, _raw: &str) -> Option<String> {
        None
    }
    fn key_exists(&self, _key: &RegKeyId) -> Result<bool, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn is_symlink(&self, _key: &RegKeyId) -> Result<bool, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn enum_subkeys(
        &self,
        _key: &RegKeyId,
        _cancel: &AtomicBool,
    ) -> Result<Vec<EnumKeyEntry>, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn enum_values(
        &self,
        _key: &RegKeyId,
        _cancel: &AtomicBool,
    ) -> Result<Vec<RawRegValue>, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn read_value(&self, _key: &RegKeyId, _value_name: &str) -> Result<RawRegValue, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn read_security_descriptor(&self, _key: &RegKeyId) -> Result<Option<Vec<u8>>, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn read_key_class(&self, _key: &RegKeyId) -> Result<Option<String>, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
    fn begin_transaction(&self, _description: &str) -> Result<Box<dyn RegistryTx>, RegistryError> {
        Err(RegistryError::Unsupported("not windows".to_string()))
    }
}
