#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Self-contained Tauri v2 desktop shell for SweeperWin.
//!
//! - Zero local HTTP server, zero open TCP ports.
//! - Embeds the compiled HTML/CSS/JS frontend bundle directly inside the executable.
//! - Routes `/api/*` calls from the untouched UI straight into `sweeper-core` via Tauri IPC.
//! - Hosts a System Tray icon with Open / Quit menu items; hides to tray on close.

mod ipc_api;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ipc_api::{dispatch_api, AppBackend, IpcResponse};
use rand::RngCore;
use serde::Serialize;
use serde_json::Value;
use sweeper_core::background::{BackgroundDaemon, DataMutatedCallback};
use sweeper_core::sandbox::ensure_sandbox_initialized;
use sweeper_core::scanner::UserApprovedFiles;
use sweeper_core::store::AppStore;
use sweeper_core::updater::UpdaterService;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::DialogExt;

/// Injected before the page loads so `fetch('/api/...')` calls in the untouched UI
/// execute directly against Rust via Tauri IPC with no HTTP server or TCP port.
const FETCH_BRIDGE_JS: &str = r#"
(function () {
  const originalFetch = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    try {
      const rawUrl = typeof input === 'string'
        ? input
        : (input && typeof input.url === 'string' ? input.url : '');
      const parsedPath = rawUrl.startsWith('/api/')
        ? rawUrl
        : (rawUrl.startsWith(window.location.origin + '/api/')
            ? rawUrl.slice(window.location.origin.length)
            : null);

      if (parsedPath && window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke) {
        const method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
        let body = null;
        if (init && typeof init.body === 'string' && init.body.length > 0) {
          try { body = JSON.parse(init.body); } catch (_) { body = null; }
        }
        let desktopToken = null;
        if (init && init.headers) {
          if (typeof Headers !== 'undefined' && init.headers instanceof Headers) {
            desktopToken = init.headers.get('X-Sweeper-Desktop-Token') || init.headers.get('x-sweeper-desktop-token');
          } else if (typeof init.headers === 'object') {
            for (const key of Object.keys(init.headers)) {
              if (key.toLowerCase() === 'x-sweeper-desktop-token') {
                desktopToken = init.headers[key];
                break;
              }
            }
          }
        }

        const resp = await window.__TAURI__.core.invoke('api_request', {
          method,
          path: parsedPath,
          body,
          desktopToken,
        });

        return new Response(JSON.stringify(resp.body), {
          status: resp.status,
          headers: { 'Content-Type': 'application/json' },
        });
      }
    } catch (err) {
      return new Response(JSON.stringify({ error: String(err) }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(input, init);
  };
})();
"#;

struct DesktopState {
    backend: AppBackend,
    is_quitting: Arc<AtomicBool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopInfo {
    is_electron: bool,
    is_tauri: bool,
    platform: &'static str,
    version: &'static str,
    desktop_token: String,
}

#[tauri::command]
fn get_desktop_info(state: State<'_, DesktopState>) -> DesktopInfo {
    DesktopInfo {
        is_electron: false,
        is_tauri: true,
        platform: if cfg!(windows) {
            "win32"
        } else {
            std::env::consts::OS
        },
        version: env!("CARGO_PKG_VERSION"),
        desktop_token: state.backend.desktop_token.clone(),
    }
}

#[tauri::command]
async fn api_request(
    state: State<'_, DesktopState>,
    method: String,
    path: String,
    body: Option<Value>,
    desktop_token: Option<String>,
) -> Result<IpcResponse, String> {
    Ok(dispatch_api(
        &state.backend,
        &method,
        &path,
        body,
        desktop_token.as_deref(),
    )
    .await)
}

#[tauri::command]
async fn pick_files(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("SweeperWin — Parçalanacak Dosyaları Seçin")
        .pick_files(move |files| {
            let paths = files
                .unwrap_or_default()
                .into_iter()
                .filter_map(|fp| fp.into_path().ok())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let _ = tx.send(paths);
        });
    rx.await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_folders(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("SweeperWin — Parçalanacak Klasörleri Seçin")
        .pick_folders(move |folders| {
            let paths = folders
                .unwrap_or_default()
                .into_iter()
                .filter_map(|fp| fp.into_path().ok())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let _ = tx.send(paths);
        });
    rx.await.map_err(|e| e.to_string())
}

#[cfg(windows)]
fn system_prefers_light_theme() -> bool {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    let subkey: Vec<u16> =
        std::ffi::OsStr::new(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
    let val_name: Vec<u16> = std::ffi::OsStr::new("AppsUseLightTheme")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast::<c_void>(),
            &mut size,
        )
    };
    rc == 0 && data == 1
}

fn generate_desktop_token() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

#[cfg(windows)]
struct SingleInstanceGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
            }
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_or_focus() -> Option<SingleInstanceGuard> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SW_RESTORE: i32 = 9;
    const SW_SHOW: i32 = 5;
    const GW_OWNER: u32 = 4;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *mut c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn GetLastError() -> u32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lp_enum_func: extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetWindowTextW(h_wnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowThreadProcessId(h_wnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
        fn GetWindow(h_wnd: *mut c_void, u_cmd: u32) -> *mut c_void;
        fn IsIconic(h_wnd: *mut c_void) -> i32;
        fn ShowWindow(h_wnd: *mut c_void, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(h_wnd: *mut c_void) -> i32;
    }

    struct SearchCtx {
        found_hwnd: *mut c_void,
        query_fn: unsafe extern "system" fn(*mut c_void, u32, *mut u16, *mut u32) -> i32,
        open_fn: unsafe extern "system" fn(u32, i32, u32) -> *mut c_void,
        close_fn: unsafe extern "system" fn(*mut c_void) -> i32,
        text_fn: unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> i32,
        pid_fn: unsafe extern "system" fn(*mut c_void, *mut u32) -> u32,
        owner_fn: unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void,
    }

    extern "system" fn enum_cb(hwnd: *mut c_void, l_param: isize) -> i32 {
        let ctx = unsafe { &mut *(l_param as *mut SearchCtx) };
        // Ignore owned child/tool windows so only the primary top-level window is focused.
        if !unsafe { (ctx.owner_fn)(hwnd, GW_OWNER) }.is_null() {
            return 1;
        }
        let mut title_buf = [0u16; 128];
        let tlen = unsafe { (ctx.text_fn)(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
        if tlen <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&title_buf[..tlen as usize]);
        if !title.eq_ignore_ascii_case("SweeperWin") {
            return 1;
        }
        let mut pid: u32 = 0;
        unsafe { (ctx.pid_fn)(hwnd, &mut pid) };
        if pid == 0 {
            return 1;
        }
        let proc_h = unsafe { (ctx.open_fn)(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if !proc_h.is_null() {
            let mut path_buf = [0u16; 520];
            let mut size = path_buf.len() as u32;
            let ok = unsafe { (ctx.query_fn)(proc_h, 0, path_buf.as_mut_ptr(), &mut size) };
            unsafe { (ctx.close_fn)(proc_h) };
            if ok != 0 && size > 0 {
                let exe = String::from_utf16_lossy(&path_buf[..size as usize]).to_ascii_lowercase();
                if exe.contains("sweeper") {
                    ctx.found_hwnd = hwnd;
                    return 0;
                }
            }
        }
        1
    }

    let focus_existing = || {
        let mut ctx = SearchCtx {
            found_hwnd: std::ptr::null_mut(),
            query_fn: QueryFullProcessImageNameW,
            open_fn: OpenProcess,
            close_fn: CloseHandle,
            text_fn: GetWindowTextW,
            pid_fn: GetWindowThreadProcessId,
            owner_fn: GetWindow,
        };
        unsafe {
            EnumWindows(enum_cb, (&mut ctx as *mut SearchCtx) as isize);
            if !ctx.found_hwnd.is_null() {
                // Only SW_RESTORE if minimized; preserve maximized state with SW_SHOW otherwise.
                let cmd = if IsIconic(ctx.found_hwnd) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                };
                ShowWindow(ctx.found_hwnd, cmd);
                SetForegroundWindow(ctx.found_hwnd);
            }
        }
    };

    let name_w: Vec<u16> = std::ffi::OsStr::new("Local\\SweeperWin_SingleInstance_Mutex")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name_w.as_ptr()) };
    let last_err = unsafe { GetLastError() };
    let guard = SingleInstanceGuard(handle);
    if (handle.is_null() && last_err == ERROR_ACCESS_DENIED)
        || (!handle.is_null() && last_err == ERROR_ALREADY_EXISTS)
    {
        focus_existing();
        drop(guard); // Ensures CloseHandle runs on duplicate instance.
        return None;
    }
    Some(guard)
}

fn persist_main_window_bounds_sync(app: &tauri::AppHandle) {
    let Some(window) = tauri::Manager::get_webview_window(app, "main") else {
        return;
    };
    let minimized = window.is_minimized().unwrap_or(false);
    if minimized {
        return;
    }
    let maximized = window.is_maximized().unwrap_or(false);
    let pos_size = if maximized {
        None
    } else if let (Ok(p), Ok(s)) = (window.outer_position(), window.inner_size()) {
        if p.x > -32_000 && p.y > -32_000 && s.width >= 320 && s.height >= 240 {
            Some((p.x, p.y, s.width.max(960), s.height.max(640)))
        } else {
            return;
        }
    } else {
        return;
    };
    let _ = sweeper_core::settings::update_settings_sync(|cur| {
        if !cur.remember_window_bounds {
            return;
        }
        if maximized {
            let prev = cur
                .window_bounds
                .clone()
                .unwrap_or(sweeper_core::settings::WindowBounds {
                    x: 100,
                    y: 100,
                    width: 1280,
                    height: 820,
                    maximized: true,
                });
            cur.window_bounds = Some(sweeper_core::settings::WindowBounds {
                maximized: true,
                ..prev
            });
        } else if let Some((x, y, width, height)) = pos_size {
            cur.window_bounds = Some(sweeper_core::settings::WindowBounds {
                x,
                y,
                width,
                height,
                maximized: false,
            });
        }
    });
}

fn drain_and_exit(app: &tauri::AppHandle, quitting_flag: &AtomicBool) {
    ipc_api::cancel_all_active_operations();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while sweeper_core::has_active_critical_ops() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    persist_main_window_bounds_sync(app);
    quitting_flag.store(true, Ordering::SeqCst);
    app.exit(0);
}

#[cfg(windows)]
fn confirm_quit_during_active_op() -> bool {
    use std::os::windows::ffi::OsStrExt;
    const MB_YESNO: u32 = 0x0000_0004;
    const MB_ICONWARNING: u32 = 0x0000_0030;
    const IDYES: i32 = 6;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            h_wnd: *mut std::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    let text_w: Vec<u16> = std::ffi::OsStr::new(
        "Aktif bir temizlik veya kaldırma işlemi sürüyor. Yine de çıkmak istiyor musunuz?",
    )
    .encode_wide()
    .chain(std::iter::once(0))
    .collect();
    let cap_w: Vec<u16> = std::ffi::OsStr::new("SweeperWin")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text_w.as_ptr(),
            cap_w.as_ptr(),
            MB_YESNO | MB_ICONWARNING,
        ) == IDYES
    }
}

fn main() -> anyhow::Result<()> {
    sweeper_core::windows_system::harden_process_dll_search_order();

    #[cfg(windows)]
    let _instance_mutex = match acquire_single_instance_or_focus() {
        Some(h) => h,
        None => return Ok(()),
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    sweeper_core::windows_system::harden_local_data_directory_sync();

    let desktop_token = generate_desktop_token();
    let is_quitting = Arc::new(AtomicBool::new(false));
    let is_quitting_setup = Arc::clone(&is_quitting);

    let store = Arc::new(AppStore::open_default());
    let approved_files = Arc::new(UserApprovedFiles::new());
    let daemon = Arc::new(BackgroundDaemon::new(
        Arc::clone(&store),
        Arc::clone(&approved_files),
    ));
    let updater = Arc::new(UpdaterService::new(Arc::clone(&store)));

    let app_handle_slot = Arc::new(std::sync::OnceLock::new());
    let backend = AppBackend {
        store: Arc::clone(&store),
        daemon: Arc::clone(&daemon),
        updater: Arc::clone(&updater),
        approved_files,
        preview: Default::default(),
        desktop_token,
        app_handle: Arc::clone(&app_handle_slot),
    };

    let init_daemon = Arc::clone(&daemon);
    let init_updater = Arc::clone(&updater);
    let init_store = Arc::clone(&store);

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(DesktopState {
            backend,
            is_quitting: Arc::clone(&is_quitting),
        })
        .invoke_handler(tauri::generate_handler![
            get_desktop_info,
            api_request,
            pick_files,
            pick_folders
        ])
        .setup(move |app| {
            let _ = app_handle_slot.set(app.handle().clone());
            let open_item = MenuItem::with_id(app, "open", "SweeperWin'i Aç", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item =
                MenuItem::with_id(app, "quit", "SweeperWin'den Çık", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &sep, &quit_item])?;

            let quitting_tray = Arc::clone(&is_quitting_setup);
            let mut tray_builder = TrayIconBuilder::new()
                .tooltip("SweeperWin — Windows Sistem Temizleyici")
                .menu(&menu)
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "quit" => {
                        if ipc_api::has_active_critical_ops() {
                            #[cfg(windows)]
                            if !confirm_quit_during_active_op() {
                                return;
                            }
                        }
                        let app_clone = app.clone();
                        let q_clone = Arc::clone(&quitting_tray);
                        std::thread::spawn(move || {
                            drain_and_exit(&app_clone, &q_clone);
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;

            let app_settings = sweeper_core::settings::load_settings_sync();
            let bg_color = match app_settings.theme_mode.as_str() {
                "light" => tauri::window::Color(245, 247, 250, 255),
                "amoled" => tauri::window::Color(0, 0, 0, 255),
                "system" => {
                    #[cfg(windows)]
                    let is_light = system_prefers_light_theme();
                    #[cfg(not(windows))]
                    let is_light = false;
                    if is_light {
                        tauri::window::Color(245, 247, 250, 255)
                    } else {
                        tauri::window::Color(9, 10, 13, 255)
                    }
                }
                _ => tauri::window::Color(9, 10, 13, 255),
            };
            let mut win_builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("SweeperWin")
                    .min_inner_size(960.0, 640.0)
                    .background_color(bg_color)
                    .initialization_script(FETCH_BRIDGE_JS)
                    .visible(false);

            let mut restore_physical_bounds: Option<(i32, i32, u32, u32, bool)> = None;
            if app_settings.remember_window_bounds {
                if let Some(ref b) = app_settings.window_bounds {
                    let mut wx = b.x;
                    let mut wy = b.y;
                    let mut ww = b.width.max(960);
                    let mut wh = b.height.max(640);
                    let mut intersects_monitor = false;
                    if let Ok(monitors) = app.available_monitors() {
                        if !monitors.is_empty() {
                            for m in &monitors {
                                let wa = m.work_area();
                                let mx1 = wa.position.x;
                                let my1 = wa.position.y;
                                let mx2 = mx1.saturating_add(wa.size.width as i32);
                                let my2 = my1.saturating_add(wa.size.height as i32);
                                let wx2 = wx.saturating_add(ww as i32);
                                let horiz_overlap = wx2.min(mx2).saturating_sub(wx.max(mx1));
                                let title_top = wy.max(my1);
                                let title_bot = wy.saturating_add(40).min(my2);
                                let title_visible =
                                    wy >= my1 && title_bot.saturating_sub(title_top) >= 40;
                                if horiz_overlap >= 120 && title_visible {
                                    intersects_monitor = true;
                                    break;
                                }
                            }
                            if !intersects_monitor {
                                // Rescue into primary monitor work_area (excluding taskbar).
                                let wa = monitors[0].work_area();
                                ww = ww.min(wa.size.width.max(960));
                                wh = wh.min(wa.size.height.max(640));
                                wx =
                                    wa.position.x + ((wa.size.width.saturating_sub(ww)) / 2) as i32;
                                wy = wa.position.y
                                    + ((wa.size.height.saturating_sub(wh)) / 2) as i32;
                            }
                        }
                    }
                    // Reject sentinel minimized coordinates (e.g. -32000).
                    if wx > -32_000 && wy > -32_000 {
                        restore_physical_bounds = Some((wx, wy, ww, wh, b.maximized));
                        win_builder = win_builder.inner_size(1280.0, 820.0);
                    } else {
                        win_builder = win_builder.inner_size(1280.0, 820.0).maximized(true);
                    }
                } else {
                    win_builder = win_builder.inner_size(1280.0, 820.0).maximized(true);
                }
            } else {
                win_builder = win_builder.inner_size(1280.0, 820.0).maximized(true);
            }

            if let Some(icon) = app.default_window_icon() {
                win_builder = win_builder.icon(icon.clone())?;
            }
            let win = win_builder.build()?;
            // Under PerMonitorV2: set_position FIRST, then set_size, then maximize, then show()
            // so WM_DPICHANGED never double-scales physical window size.
            if let Some((wx, wy, ww, wh, maximized)) = restore_physical_bounds {
                let _ = win.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(
                    wx, wy,
                )));
                let _ = win.set_size(tauri::Size::Physical(tauri::PhysicalSize::new(ww, wh)));
                if maximized {
                    let _ = win.maximize();
                }
            }
            let _ = win.show();

            let exit_handle = app.handle().clone();
            let notify_handle = app.handle().clone();
            let exit_flag = Arc::clone(&is_quitting_setup);
            tauri::async_runtime::spawn(async move {
                let _ = ensure_sandbox_initialized().await;
                let _ = init_store.shared_state().await;
                let exit_hook = Arc::new(move || {
                    drain_and_exit(&exit_handle, &exit_flag);
                });
                init_updater
                    .set_before_installer_exit_hook(Some(exit_hook))
                    .await;
                let notifier: DataMutatedCallback = Arc::new(move || {
                    let _ = notify_handle.emit("data-mutated", ());
                });
                let _handle = init_daemon.spawn_with_notifier(notifier);
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let minimized = window.is_minimized().unwrap_or(false);
                if !minimized {
                    let maximized = window.is_maximized().unwrap_or(false);
                    if maximized {
                        tauri::async_runtime::spawn(async move {
                            let _ = sweeper_core::settings::update_settings(|cur| {
                                if !cur.remember_window_bounds {
                                    return;
                                }
                                let prev = cur.window_bounds.clone().unwrap_or(
                                    sweeper_core::settings::WindowBounds {
                                        x: 100,
                                        y: 100,
                                        width: 1280,
                                        height: 820,
                                        maximized: true,
                                    },
                                );
                                cur.window_bounds = Some(sweeper_core::settings::WindowBounds {
                                    maximized: true,
                                    ..prev
                                });
                            })
                            .await;
                        });
                    } else if let (Ok(p), Ok(s)) = (window.outer_position(), window.inner_size()) {
                        if p.x > -32_000 && p.y > -32_000 && s.width >= 320 && s.height >= 240 {
                            let (x, y, width, height) =
                                (p.x, p.y, s.width.max(960), s.height.max(640));
                            tauri::async_runtime::spawn(async move {
                                let _ = sweeper_core::settings::update_settings(move |cur| {
                                    if !cur.remember_window_bounds {
                                        return;
                                    }
                                    cur.window_bounds =
                                        Some(sweeper_core::settings::WindowBounds {
                                            x,
                                            y,
                                            width,
                                            height,
                                            maximized: false,
                                        });
                                })
                                .await;
                            });
                        }
                    }
                }
                let state = window.state::<DesktopState>();
                if !state.is_quitting.load(Ordering::SeqCst) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())?;

    Ok(())
}
