//! Native Windows program icon extraction, PNG conversion, and persistent disk cache.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::programs::{expand_windows_env_vars, parse_uninstall_command};
use crate::windows_system::get_persistent_data_dir;

/// Maximum number of icons extracted per batch IPC call.
pub const MAX_ICON_BATCH_SIZE: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IconLookupItem {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_icon: String,
    #[serde(default)]
    pub install_location: String,
    #[serde(default)]
    pub uninstall_string: String,
}

/// Directory storing cached PNG icon files (`%APPDATA%\SweeperWin\icon_cache`).
pub fn icon_cache_dir() -> PathBuf {
    get_persistent_data_dir().join("icon_cache")
}

/// Parses a Windows `DisplayIcon` registry value into `(path, icon_index)`.
/// Handles `%VAR%` expansion, surrounding quotes, and trailing `,0` or `,-101` indices.
pub fn parse_display_icon_spec(raw: &str) -> Option<(PathBuf, i32)> {
    let expanded = expand_windows_env_vars(raw.trim());
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (raw_path, index) = if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = rest.find('"') {
            let p = rest[..end_quote].trim();
            let after = rest[end_quote + 1..].trim();
            let idx = after
                .strip_prefix(',')
                .and_then(|s| s.trim().parse::<i32>().ok())
                .unwrap_or(0);
            (p, idx)
        } else {
            (rest.trim(), 0)
        }
    } else if let Some((left, right)) = trimmed.rsplit_once(',') {
        let right_trimmed = right.trim();
        if let Ok(idx) = right_trimmed.parse::<i32>() {
            (left.trim(), idx)
        } else {
            (trimmed, 0)
        }
    } else {
        (trimmed, 0)
    };

    let clean_path = raw_path.trim().trim_matches('"').trim();
    if clean_path.is_empty() {
        return None;
    }
    Some((PathBuf::from(clean_path), index))
}

fn is_generic_host_exe(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let low = name.to_lowercase();
    matches!(
        low.as_str(),
        "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "steam.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "conhost.exe"
            | "explorer.exe"
            | "regsvr32.exe"
    )
}

fn is_uninstaller_or_helper_exe(file_name_lower: &str) -> bool {
    file_name_lower.starts_with("unins")
        || file_name_lower.contains("uninstall")
        || file_name_lower.starts_with("setup")
        || file_name_lower == "update.exe"
        || file_name_lower.starts_with("crashpad")
        || file_name_lower.contains("reporter")
        || file_name_lower.contains("vc_redist")
        || file_name_lower.contains("vcredist")
}

fn find_main_exe_in_dir(dir: &Path, program_name: &str) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let name_tokens: Vec<String> = program_name
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 3)
        .map(String::from)
        .collect();

    let entries = std::fs::read_dir(dir).ok()?;
    let mut best_match: Option<(bool, u64, PathBuf)> = None;
    let mut inspected = 0usize;

    for entry in entries.flatten() {
        inspected += 1;
        if inspected > 80 {
            break;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_exe = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if !is_exe {
            continue;
        }
        let fname_low = entry.file_name().to_string_lossy().to_lowercase();
        if is_uninstaller_or_helper_exe(&fname_low) {
            continue;
        }
        let stem_low = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let token_hit = name_tokens.iter().any(|t| stem_low.contains(t));
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);

        let better = match &best_match {
            None => true,
            Some((prev_hit, prev_size, _)) => {
                (token_hit && !*prev_hit) || (token_hit == *prev_hit && size > *prev_size)
            }
        };
        if better {
            best_match = Some((token_hit, size, path));
        }
    }

    best_match.map(|(_, _, p)| p)
}

/// Resolves the best existing icon source file and icon index for a program.
/// Priority:
/// 1. Registry `DisplayIcon`
/// 2. Main `.exe` inside `install_location`
/// 3. Executable parsed from `uninstall_string` (excluding generic hosts like `msiexec.exe`)
pub fn resolve_icon_source(
    display_icon: &str,
    install_location: &str,
    uninstall_string: &str,
    program_name: &str,
) -> Option<(PathBuf, i32)> {
    if let Some((path, index)) = parse_display_icon_spec(display_icon) {
        if path.is_file() {
            return Some((path, index));
        }
    }

    let loc = expand_windows_env_vars(install_location.trim());
    let loc_trimmed = loc.trim();
    if !loc_trimmed.is_empty() {
        if let Some(exe) = find_main_exe_in_dir(Path::new(loc_trimmed), program_name) {
            return Some((exe, 0));
        }
    }

    if let Some((exe, _)) = parse_uninstall_command(uninstall_string) {
        let p = PathBuf::from(&exe);
        if p.is_file() && !is_generic_host_exe(&p) {
            return Some((p, 0));
        }
    }

    None
}

fn cache_key_for_source(path: &Path, index: i32) -> String {
    let mtime_secs = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let material = format!(
        "{}|{}|{}",
        path.to_string_lossy().to_lowercase(),
        index,
        mtime_secs
    );
    let digest = Sha256::digest(material.as_bytes());
    hex::encode(digest)[..24].to_string()
}

fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || rgba.len() != (width as usize) * (height as usize) * 4 {
        return None;
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

#[cfg(windows)]
mod win32_icon {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use super::encode_rgba_png;

    type Hicon = *mut c_void;
    type Hbitmap = *mut c_void;
    type Hdc = *mut c_void;
    type Handle = *mut c_void;

    const SHGFI_ICON: u32 = 0x0000_0100;
    const SHGFI_LARGEICON: u32 = 0x0000_0000;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;

    #[repr(C)]
    struct IconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: Hbitmap,
        hbm_color: Hbitmap,
    }

    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: *mut c_void,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[repr(C)]
    struct ShFileInfoW {
        h_icon: Hicon,
        i_icon: i32,
        dw_attributes: u32,
        sz_display_name: [u16; 260],
        sz_type_name: [u16; 80],
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ExtractIconExW(
            lpsz_file: *const u16,
            n_icon_index: i32,
            phicon_large: *mut Hicon,
            phicon_small: *mut Hicon,
            n_icons: u32,
        ) -> u32;
        fn SHGetFileInfoW(
            psz_path: *const u16,
            dw_file_attributes: u32,
            psfi: *mut ShFileInfoW,
            cb_file_info: u32,
            u_flags: u32,
        ) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(h_icon: Hicon, piconinfo: *mut IconInfo) -> i32;
        fn DestroyIcon(h_icon: Hicon) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(h: Handle, c: i32, pv: *mut c_void) -> i32;
        fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
        fn DeleteDC(hdc: Hdc) -> i32;
        fn DeleteObject(ho: Handle) -> i32;
        fn GetDIBits(
            hdc: Hdc,
            hbm: Hbitmap,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut c_void,
            lpbmi: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
    }

    struct IconGuard(Hicon);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DestroyIcon(self.0);
                }
            }
        }
    }

    struct GdiObjGuard(Handle);
    impl Drop for GdiObjGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteObject(self.0);
                }
            }
        }
    }

    struct DcGuard(Hdc);
    impl Drop for DcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
    }

    fn to_wide(path: &Path) -> Vec<u16> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        wide
    }

    fn extract_hicon(path: &Path, index: i32) -> Option<Hicon> {
        let wide = to_wide(path);
        let mut large: Hicon = std::ptr::null_mut();
        let count =
            unsafe { ExtractIconExW(wide.as_ptr(), index, &mut large, std::ptr::null_mut(), 1) };
        if count > 0 && !large.is_null() {
            return Some(large);
        }
        if index != 0 {
            let mut large_fallback: Hicon = std::ptr::null_mut();
            let count_fb = unsafe {
                ExtractIconExW(
                    wide.as_ptr(),
                    0,
                    &mut large_fallback,
                    std::ptr::null_mut(),
                    1,
                )
            };
            if count_fb > 0 && !large_fallback.is_null() {
                return Some(large_fallback);
            }
        }

        let mut info = ShFileInfoW {
            h_icon: std::ptr::null_mut(),
            i_icon: 0,
            dw_attributes: 0,
            sz_display_name: [0u16; 260],
            sz_type_name: [0u16; 80],
        };
        let _com = crate::windows_system::ComStaGuard::enter();
        let res = unsafe {
            SHGetFileInfoW(
                wide.as_ptr(),
                0,
                &mut info,
                std::mem::size_of::<ShFileInfoW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            )
        };
        if res != 0 && !info.h_icon.is_null() {
            Some(info.h_icon)
        } else {
            None
        }
    }

    fn make_top_down_bmi(width: i32, height: i32) -> BitmapInfo {
        BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: width,
                bi_height: -height, // top-down DIB
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: (width * height * 4) as u32,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        }
    }

    pub fn extract_icon_png(path: &Path, index: i32) -> Option<Vec<u8>> {
        let hicon = extract_hicon(path, index)?;
        let _icon_guard = IconGuard(hicon);

        let mut icon_info = IconInfo {
            f_icon: 0,
            x_hotspot: 0,
            y_hotspot: 0,
            hbm_mask: std::ptr::null_mut(),
            hbm_color: std::ptr::null_mut(),
        };
        if unsafe { GetIconInfo(hicon, &mut icon_info) } == 0 {
            return None;
        }
        let _mask_guard = GdiObjGuard(icon_info.hbm_mask);
        let _color_guard = GdiObjGuard(icon_info.hbm_color);

        let target_bm = if !icon_info.hbm_color.is_null() {
            icon_info.hbm_color
        } else {
            icon_info.hbm_mask
        };
        if target_bm.is_null() {
            return None;
        }

        let mut bmp = Bitmap {
            bm_type: 0,
            bm_width: 0,
            bm_height: 0,
            bm_width_bytes: 0,
            bm_planes: 0,
            bm_bits_pixel: 0,
            bm_bits: std::ptr::null_mut(),
        };
        if unsafe {
            GetObjectW(
                target_bm,
                std::mem::size_of::<Bitmap>() as i32,
                (&mut bmp as *mut Bitmap).cast(),
            )
        } == 0
        {
            return None;
        }

        let width = bmp.bm_width;
        let height = if icon_info.hbm_color.is_null() {
            bmp.bm_height / 2
        } else {
            bmp.bm_height
        };
        if width <= 0 || height <= 0 || width > 512 || height > 512 {
            return None;
        }

        let hdc = unsafe { CreateCompatibleDC(std::ptr::null_mut()) };
        if hdc.is_null() {
            return None;
        }
        let _dc_guard = DcGuard(hdc);

        let byte_len = (width as usize) * (height as usize) * 4;
        let mut pixels = vec![0u8; byte_len];

        if !icon_info.hbm_color.is_null() {
            let mut bmi = make_top_down_bmi(width, height);
            let lines = unsafe {
                GetDIBits(
                    hdc,
                    icon_info.hbm_color,
                    0,
                    height as u32,
                    pixels.as_mut_ptr().cast(),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            };
            if lines == 0 {
                return None;
            }
        }

        // Check whether the extracted icon contains any non-zero alpha channel.
        let has_alpha =
            !icon_info.hbm_color.is_null() && pixels.as_chunks::<4>().0.iter().any(|px| px[3] != 0);

        if !has_alpha && !icon_info.hbm_mask.is_null() {
            let mut mask_pixels = vec![0u8; byte_len];
            let mut mask_bmi = make_top_down_bmi(width, height);
            let lines = unsafe {
                GetDIBits(
                    hdc,
                    icon_info.hbm_mask,
                    0,
                    height as u32,
                    mask_pixels.as_mut_ptr().cast(),
                    &mut mask_bmi,
                    DIB_RGB_COLORS,
                )
            };
            if lines > 0 {
                for (px, mpx) in pixels
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(mask_pixels.as_chunks::<4>().0.iter())
                {
                    let is_transparent = mpx[0] != 0 || mpx[1] != 0 || mpx[2] != 0;
                    px[3] = if is_transparent { 0 } else { 255 };
                }
            }
        }

        // Swizzle BGRA -> RGBA.
        for px in pixels.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
        }

        encode_rgba_png(width as u32, height as u32, &pixels)
    }
}

/// Extracts a single icon as a `data:image/png;base64,...` data URL, using disk cache.
pub fn extract_icon_data_url(
    display_icon: &str,
    install_location: &str,
    uninstall_string: &str,
    program_name: &str,
) -> Option<String> {
    let (source_path, index) = resolve_icon_source(
        display_icon,
        install_location,
        uninstall_string,
        program_name,
    )?;

    let cache_dir = icon_cache_dir();
    let cache_key = cache_key_for_source(&source_path, index);
    let cache_file = cache_dir.join(format!("{cache_key}.png"));

    if let Ok(cached_bytes) = std::fs::read(&cache_file) {
        if !cached_bytes.is_empty() {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&cached_bytes);
            return Some(format!("data:image/png;base64,{b64}"));
        }
    }

    #[cfg(windows)]
    let png_bytes = {
        let is_raw_png = source_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("png"))
            .unwrap_or(false);
        if is_raw_png {
            std::fs::read(&source_path).ok()
        } else {
            win32_icon::extract_icon_png(&source_path, index)
        }
    }?;

    #[cfg(not(windows))]
    let png_bytes: Vec<u8> = {
        let _ = (source_path, index);
        return None;
    };

    write_icon_cache_atomic_and_prune(&cache_dir, &cache_file, &png_bytes);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    Some(format!("data:image/png;base64,{b64}"))
}

fn write_icon_cache_atomic_and_prune(cache_dir: &Path, cache_file: &Path, png_bytes: &[u8]) {
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    const MAX_ICON_CACHE_FILES: usize = 500;
    const MAX_ICON_CACHE_BYTES: u64 = 50 * 1024 * 1024;
    static WRITE_COUNT: AtomicUsize = AtomicUsize::new(0);
    static PRUNE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    if crate::windows_system::has_reparse_ancestor_or_file(cache_dir) {
        return;
    }
    if std::fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let Ok((tmp, mut f)) = crate::windows_system::create_exclusive_temp_file(cache_file, "tmp.png")
    else {
        return;
    };
    let wrote = (|| -> std::io::Result<()> {
        f.write_all(png_bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if wrote.is_ok() {
        #[cfg(windows)]
        let renamed = {
            use std::os::windows::ffi::OsStrExt;
            #[link(name = "kernel32")]
            extern "system" {
                fn MoveFileExW(lp_existing: *const u16, lp_new: *const u16, dw_flags: u32) -> i32;
            }
            const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
            let src_w: Vec<u16> = tmp
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let dst_w: Vec<u16> = cache_file
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) != 0 }
        };
        #[cfg(not(windows))]
        let renamed = std::fs::rename(&tmp, cache_file).is_ok();
        if !renamed {
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
        return;
    }

    let n = WRITE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if !n.is_multiple_of(20) {
        return;
    }
    let Ok(_guard) = PRUNE_LOCK.get_or_init(|| Mutex::new(())).try_lock() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return;
    };
    let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    let mut total_bytes = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("png"))
            != Some(true)
        {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&p) {
            if meta.is_file() && !meta.file_type().is_symlink() {
                let sz = meta.len();
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                total_bytes = total_bytes.saturating_add(sz);
                files.push((p, sz, mtime));
            }
        }
    }
    if files.len() <= MAX_ICON_CACHE_FILES && total_bytes <= MAX_ICON_CACHE_BYTES {
        return;
    }
    // Sort oldest mtime first for LRU/mtime eviction.
    files.sort_by_key(|f| f.2);
    let mut remaining_files = files.len();
    for (p, sz, _) in files {
        if remaining_files <= MAX_ICON_CACHE_FILES && total_bytes <= MAX_ICON_CACHE_BYTES {
            break;
        }
        if std::fs::remove_file(&p).is_ok() {
            remaining_files = remaining_files.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(sz);
        }
    }
}

/// Extracts icons for a bounded batch of programs in parallel, returning `id -> dataUrl`.
pub fn extract_program_icons_batch(items: &[IconLookupItem]) -> HashMap<String, String> {
    items
        .iter()
        .take(MAX_ICON_BATCH_SIZE)
        .collect::<Vec<_>>()
        .into_par_iter()
        .filter_map(|item| {
            if item.id.trim().is_empty() {
                return None;
            }
            let url = extract_icon_data_url(
                &item.display_icon,
                &item.install_location,
                &item.uninstall_string,
                &item.name,
            )?;
            Some((item.id.clone(), url))
        })
        .collect()
}
