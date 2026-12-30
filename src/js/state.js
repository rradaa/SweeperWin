import { api } from './api.js';
import { resolveLang } from './i18n.js';
import { DEFAULT_DASHBOARD_CATEGORIES } from './operationModel.js';
import { applyAppearance, DEFAULT_APPEARANCE } from './theme.js';

export const DEFAULT_APP_SETTINGS = {
  autoScanLeftovers: true,
  defaultScanLevel: 'moderate',
  autoSelectSafeLeftovers: true,
  defaultDeleteMode: 'recycle_bin',
  checkRunningProcesses: true,
  preUninstallRestorePoint: false,
  excludedPaths: [],
  excludedPrograms: [],
  startupTab: 'dashboard',
  rememberWindowBounds: true,
  windowBounds: null,
  ...DEFAULT_APPEARANCE,
};

export const LOGO_MAP = {
  siyah: '/assets/logos/logo-dark.png',
  mavi: '/assets/logos/logo-blue.png',
  beyaz: '/assets/logos/logo-light.png',
};

export const state = {
  activeView: 'dashboard',
  theme: 'siyah',
  lang: 'tr',
  system: null,
  appState: null,
  settings: { ...DEFAULT_APP_SETTINGS },
  scanResult: null,
  telemetry: null,
  shredQueue: [],
  updateResult: null,
  updateInstallStatus: null,
  updateDismissed: false,
  selectedCategories: new Set(DEFAULT_DASHBOARD_CATEGORIES),
  toast: null,
  pendingScans: [],
  pendingBannerDismissed: false,
  // Target-scoped session operations & results (survive view navigation)
  operations: new Map(), // key -> { target, operationId, phase, startedAt, result }
  dashboardResult: null,
  dashboardScanInvalidated: false,
};

export function setOperationRecord(key, record) {
  if (!key) return;
  if (!record) {
    state.operations.delete(key);
    return;
  }
  state.operations.set(key, record);
}

export function getOperationRecord(key) {
  return state.operations.get(key) || null;
}

export function clearOperationRecord(key) {
  state.operations.delete(key);
}

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function emit(event = 'update') {
  for (const fn of listeners) {
    try {
      fn(event);
    } catch (err) {
      console.error(`[state.emit] listener failed for "${event}":`, err);
    }
  }
}

export function escapeHtml(str) {
  const text = String(str ?? '');
  if (!/[&<>"']/.test(text)) return text;
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  const kb = n / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)} MB`;
  const gb = mb / 1024;
  if (gb < 1024) return `${gb >= 100 ? gb.toFixed(1) : gb.toFixed(2)} GB`;
  const tb = gb / 1024;
  return `${tb >= 100 ? tb.toFixed(1) : tb.toFixed(2)} TB`;
}

export function formatShortDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return escapeHtml(String(iso));
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  const hh = String(d.getHours()).padStart(2, '0');
  const min = String(d.getMinutes()).padStart(2, '0');
  return `${dd}.${mm}.${yyyy} • ${hh}:${min}`;
}

export function normalizeTheme(raw) {
  if (raw === 'beyaz' || raw === 'light') return 'beyaz';
  if (raw === 'mavi' || raw === 'blue') return 'mavi';
  return 'siyah';
}

export function applyTheme(theme, persist = false) {
  const next = normalizeTheme(theme);
  state.theme = next;
  const modeMap = { beyaz: 'light', mavi: 'dark', siyah: 'dark' };
  const mode = state.settings?.themeMode || modeMap[next] || 'dark';
  applyAppearance({
    themeMode: mode,
    accentColor: state.settings?.accentColor || DEFAULT_APPEARANCE.accentColor,
    surfaceStyle: state.settings?.surfaceStyle || DEFAULT_APPEARANCE.surfaceStyle,
    density: state.settings?.density || DEFAULT_APPEARANCE.density,
    reduceMotion: Boolean(state.settings?.reduceMotion),
  }, true);
  if (persist) {
    if (state.appState?.preferences) {
      state.appState.preferences.theme = next;
    }
    api.saveSettings({ preferences: { theme: next } }).catch(() => {});
  }
  emit('theme');
}

export function applyLanguage(pref, persist = false) {
  const resolved = resolveLang(pref);
  state.lang = resolved;
  document.documentElement.lang = resolved;
  if (persist) {
    if (state.appState?.preferences) {
      state.appState.preferences.language = pref;
    }
    api.saveSettings({ preferences: { language: pref } }).catch(() => {});
  }
  emit('lang');
}

export function navigate(view) {
  state.activeView = view;
  rememberTab('view', view);
  emit('navigate');
}

export const isReload = performance.getEntriesByType('navigation')[0]?.type === 'reload';

export function restoreTab(key, validTabs, fallback) {
  const tab = isReload ? history.state?.sweeperwinTabs?.[key] : null;
  return validTabs.includes(tab) ? tab : fallback;
}

export function rememberTab(key, tab) {
  try {
    const previous = history.state;
    history.replaceState({
      ...previous,
      sweeperwinTabs: { ...previous?.sweeperwinTabs, [key]: tab },
    }, '');
  } catch (_) {}
}

export function notifyDataMutated() {
  state.telemetry = null;
  emit('data-mutated');
}

export function isAutoLeftoverScanEnabled() {
  if (state.settings && typeof state.settings.autoScanLeftovers === 'boolean') {
    return state.settings.autoScanLeftovers;
  }
  return state.appState?.preferences?.autoScanLeftovers !== false;
}

export function debounce(fn, waitMs = 120) {
  let timer = null;
  return (...args) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn(...args);
    }, waitMs);
  };
}

let toastTimer = null;
export function showToast(message, kind = 'info') {
  state.toast = { message, kind };
  emit('toast');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    state.toast = null;
    emit('toast');
  }, 3600);
}
