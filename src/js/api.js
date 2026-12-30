// Pure JS API client routed through Tauri IPC (`FETCH_BRIDGE_JS` in `main.rs`)
import { generateOperationId } from './operationModel.js';

async function requestJson(url, init = {}) {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init.headers || {}),
    },
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(typeof payload?.error === 'string' ? payload.error : `HTTP ${res.status}`);
    err.status = res.status;
    if (typeof payload?.code === 'string') {
      err.code = payload.code;
    }
    throw err;
  }
  return payload;
}

export const isTauri = () =>
  Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);

export const api = {
  bootstrap: () => requestJson('/api/bootstrap'),

  // Scanner & Cleanup
  startScan: (params = {}) =>
    requestJson('/api/scan/start', { method: 'POST', body: JSON.stringify(params) }),

  previewClean: (categoryIds) =>
    requestJson('/api/clean/preview', { method: 'POST', body: JSON.stringify({ categoryIds }) }),

  clean: (params) =>
    requestJson('/api/clean', { method: 'POST', body: JSON.stringify(params) }),

  updateBackgroundConfig: (partial) =>
    requestJson('/api/background/config', { method: 'PUT', body: JSON.stringify(partial) }),

  // Telemetry
  getTelemetry: () => requestJson('/api/telemetry'),
  boostRam: () => requestJson('/api/telemetry/boost-ram', { method: 'POST' }),

  // Programs, UWP, Traced, Extensions
  getPrograms: (opts = {}) =>
    requestJson(opts.refresh ? '/api/programs?refresh=1' : '/api/programs'),
  getProgramSizes: (programs) =>
    requestJson('/api/programs/sizes', {
      method: 'POST',
      body: JSON.stringify({ programs }),
    }),
  uninstallProgram: (program, options = {}) =>
    requestJson('/api/programs/uninstall', {
      method: 'POST',
      body: JSON.stringify({
        program,
        closeRunning: Boolean(options.closeRunning),
        operationId: options.operationId || generateOperationId('uninst'),
      }),
    }),
  forceUninstallProgram: (program, options = {}) =>
    requestJson('/api/programs/force-uninstall', {
      method: 'POST',
      body: JSON.stringify({
        program,
        closeRunning: Boolean(options.closeRunning),
        operationId: options.operationId || generateOperationId('force'),
      }),
    }),
  cancelUninstall: (operationId) =>
    requestJson('/api/programs/uninstall/cancel', {
      method: 'POST',
      body: JSON.stringify({ operationId: String(operationId || '').trim() }),
    }),
  multiUninstallPrograms: (programs, options = {}) =>
    requestJson('/api/programs/multi-uninstall', {
      method: 'POST',
      body: JSON.stringify({
        programs,
        closeRunning: Boolean(options.closeRunning),
        operationId: options.operationId || generateOperationId('multi'),
      }),
    }),
  removeExtension: (payload) =>
    requestJson('/api/programs/extensions/remove', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  leftoverJob: (jobId, cancel = false) =>
    requestJson(cancel ? '/api/programs/leftovers/cancel' : '/api/programs/leftovers/status', {
      method: 'POST',
      body: JSON.stringify({ jobId }),
    }),
  leftoversPage: (scanId, cursor) =>
    requestJson('/api/programs/leftovers/page', {
      method: 'POST',
      body: JSON.stringify({ scanId, cursor }),
    }),
  scanProgramLeftovers: (payload) =>
    requestJson('/api/programs/leftovers/scan', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  cleanProgramLeftovers: (payload) =>
    requestJson('/api/programs/leftovers/clean', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getProgramIcons: (programs) =>
    requestJson('/api/programs/icons', {
      method: 'POST',
      body: JSON.stringify({ programs }),
    }),
  listPendingScans: () => requestJson('/api/programs/pending-scans'),
  addPendingScan: (entry) =>
    requestJson('/api/programs/pending-scans', {
      method: 'POST',
      body: JSON.stringify(entry),
    }),
  removePendingScan: (id) =>
    requestJson('/api/programs/pending-scans', {
      method: 'DELETE',
      body: JSON.stringify({ id }),
    }),

  // Hunter Mode
  hunterTargets: () => requestJson('/api/system-bridge/hunter/targets', { method: 'POST' }),
  hunterPickWindow: () => requestJson('/api/system-bridge/hunter/pick-window', { method: 'POST' }),
  hunterCancelPick: () =>
    requestJson('/api/system-bridge/hunter/cancel-pick', {
      method: 'POST',
      body: '{}',
    }),
  hunterStopProcess: (pid) =>
    requestJson('/api/system-bridge/hunter/stop-process', {
      method: 'POST',
      body: JSON.stringify({ pid }),
    }),
  openLocation: (path) =>
    requestJson('/api/system-bridge/open-location', {
      method: 'POST',
      body: JSON.stringify({ path }),
    }),
  openRegistry: (keyPath) =>
    requestJson('/api/system-bridge/open-registry', {
      method: 'POST',
      body: JSON.stringify({ keyPath }),
    }),
  pickSingleFolderNative: async () => {
    if (!isTauri()) return null;
    const paths = await window.__TAURI__.core.invoke('pick_folders');
    return Array.isArray(paths) && paths.length > 0 ? paths[0] : null;
  },
  getDrives: () => requestJson('/api/system-bridge/tools/drives', { method: 'POST' }),
  deletePath: (longPath) =>
    requestJson('/api/system-bridge/delete-path', {
      method: 'POST',
      body: JSON.stringify({ longPath }),
    }),

  // Shredder
  listShredFiles: () => requestJson('/api/shred/files'),
  seedShredFile: (fileName) =>
    requestJson('/api/shred/seed', { method: 'POST', body: JSON.stringify({ fileName }) }),
  pickShredFilesNative: async () => {
    if (!isTauri()) return { files: [] };
    const [paths, info] = await Promise.all([
      window.__TAURI__.core.invoke('pick_files'),
      window.__TAURI__.core.invoke('get_desktop_info'),
    ]);
    if (!paths || paths.length === 0) return null;
    return requestJson('/api/shred/pick-files', {
      method: 'POST',
      headers: { 'X-Sweeper-Desktop-Token': info.desktopToken },
      body: JSON.stringify({ paths }),
    });
  },
  pickShredFoldersNative: async () => {
    if (!isTauri()) return { files: [] };
    const [paths, info] = await Promise.all([
      window.__TAURI__.core.invoke('pick_folders'),
      window.__TAURI__.core.invoke('get_desktop_info'),
    ]);
    if (!paths || paths.length === 0) return null;
    return requestJson('/api/shred/pick-files', {
      method: 'POST',
      headers: { 'X-Sweeper-Desktop-Token': info.desktopToken },
      body: JSON.stringify({ paths }),
    });
  },
  removePickedShredFile: (relativePath) =>
    requestJson('/api/shred/remove-picked', {
      method: 'POST',
      body: JSON.stringify({ relativePath }),
    }),
  openShredFolder: () => requestJson('/api/shred/open-folder', { method: 'POST' }),
  executeShred: (relativePaths, algorithm = 'dod_3pass') =>
    requestJson('/api/shred/execute', {
      method: 'POST',
      body: JSON.stringify({ relativePaths, algorithm }),
    }),

  // System Tools
  getToolsOverview: (thresholdMb = 500, opts = {}) =>
    requestJson(`/api/tools/overview?thresholdMb=${encodeURIComponent(thresholdMb)}${opts.refresh ? '&refresh=1' : ''}`),
  runDiagnostics: () => requestJson('/api/tools/diagnostics', { method: 'POST' }),
  cancelToolScans: () => requestJson('/api/tools/scans/cancel', { method: 'POST' }),
  scanDuplicates: () => requestJson('/api/tools/duplicates/scan', { method: 'POST' }),
  cleanDuplicates: (paths = []) =>
    requestJson('/api/tools/duplicates/clean', {
      method: 'POST',
      body: JSON.stringify({ paths }),
    }),
  getAutorun: () => requestJson('/api/tools/autorun'),
  toggleAutorun: (id, name, enabled) =>
    requestJson('/api/tools/autorun/toggle', {
      method: 'POST',
      body: JSON.stringify({ id, name, enabled }),
    }),
  scanLargeFiles: (minSizeMb = 500, targetPath = null) =>
    requestJson('/api/tools/large-files', {
      method: 'POST',
      body: JSON.stringify({ minSizeMb, targetPath }),
    }),
  scanRegistryIssues: (jobId) =>
    requestJson('/api/tools/registry/scan', {
      method: 'POST',
      body: JSON.stringify(jobId ? { jobId } : {}),
    }),
  repairRegistry: (scanId, itemIds) =>
    requestJson('/api/tools/registry/repair', {
      method: 'POST',
      body: JSON.stringify({ scanId, itemIds }),
    }),
  cleanBrowserTraces: () => requestJson('/api/tools/browser-traces/clean', { method: 'POST' }),
  getContextMenu: () => requestJson('/api/tools/context-menu'),

  // Scheduler
  getSchedules: () => requestJson('/api/schedules'),
  createSchedule: (payload) =>
    requestJson('/api/schedules', { method: 'POST', body: JSON.stringify(payload) }),
  toggleSchedule: (id, enabled) =>
    requestJson(`/api/schedules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),
  deleteSchedule: (id) =>
    requestJson(`/api/schedules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  runScheduleNow: (id) =>
    requestJson(`/api/schedules/${encodeURIComponent(id)}/run`, { method: 'POST' }),

  // Reports & History
  getReportsSummary: (period = '7d', opts = {}) => {
    const params = new URLSearchParams({ period: String(period || '7d') });
    if (opts && opts.kind && opts.kind !== 'all') params.set('kind', String(opts.kind));
    if (opts && opts.limit != null) params.set('limit', String(opts.limit));
    if (opts && opts.offset != null) params.set('offset', String(opts.offset));
    return requestJson(`/api/reports/summary?${params.toString()}`);
  },
  clearReports: () => requestJson('/api/reports', { method: 'DELETE' }),

  // Backups & Recovery
  getBackups: () => requestJson('/api/backups'),
  createBackup: (name, kind = 'registry') =>
    requestJson('/api/backups/create', {
      method: 'POST',
      body: JSON.stringify({ name, kind }),
    }),
  restoreBackup: (id) =>
    requestJson('/api/backups/restore', {
      method: 'POST',
      body: JSON.stringify({ id }),
    }),
  restoreRegistryBackup: (backupId, jobId) =>
    requestJson('/api/backups/registry/restore', {
      method: 'POST',
      body: JSON.stringify({ backupId, jobId }),
    }),
  deleteBackup: (id) =>
    requestJson(`/api/backups/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  previewBackup: (id) =>
    requestJson(`/api/backups/${encodeURIComponent(id)}/preview`),
  pruneBackups: (keepCount = 5) =>
    requestJson('/api/backups/prune', {
      method: 'POST',
      body: JSON.stringify({ keepCount }),
    }),
  updateBackupConfig: (partial) =>
    requestJson('/api/backups/config', {
      method: 'PUT',
      body: JSON.stringify(partial),
    }),

  // Dedicated Local Settings (settings.json) & Maintenance
  getAppSettings: () => requestJson('/api/app-settings'),
  saveAppSettings: (partial) =>
    requestJson('/api/app-settings', {
      method: 'PUT',
      body: JSON.stringify(partial),
    }),
  resetAppSettings: () =>
    requestJson('/api/app-settings/reset', { method: 'POST' }),
  importAppSettings: (settings) =>
    requestJson('/api/app-settings/import', {
      method: 'POST',
      body: JSON.stringify({ settings }),
    }),
  getMaintenanceStats: () => requestJson('/api/maintenance/stats'),
  getLogTail: () => requestJson('/api/maintenance/log-tail'),
  clearIconCache: () =>
    requestJson('/api/maintenance/clear-icon-cache', { method: 'POST' }),
  clearLog: () =>
    requestJson('/api/maintenance/clear-log', { method: 'POST' }),
  openLogsDir: () =>
    requestJson('/api/maintenance/open-logs-dir', { method: 'POST' }),
  openBackupsDir: () =>
    requestJson('/api/maintenance/open-backups-dir', { method: 'POST' }),

  // Settings & Updater
  saveSettings: (payload) =>
    requestJson('/api/settings', { method: 'PUT', body: JSON.stringify(payload) }),
  checkUpdates: (params = {}) =>
    requestJson('/api/updater/check', { method: 'POST', body: JSON.stringify(params) }),
  installUpdate: () => requestJson('/api/updater/install', { method: 'POST' }),
  getUpdateStatus: () => requestJson('/api/updater/status'),
};
