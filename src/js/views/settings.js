import { api, isTauri } from '../api.js';
import { icons } from '../icons.js';
import { registerModal, unregisterModal } from '../shell.js';
import {
  applyLanguage,
  DEFAULT_APP_SETTINGS,
  emit,
  escapeHtml,
  formatBytes,
  formatShortDate,
  notifyDataMutated,
  rememberTab,
  restoreTab,
  showToast,
  state,
  subscribe,
} from '../state.js';
import { ACCENT_PRESETS, applyAppearance, normalizeHex, parseStrictHex } from '../theme.js';

let activeSettingsTab = restoreTab('settings', ['appearance', 'scanning', 'exclusions', 'maintenance'], 'appearance');
let checkingUpdate = false;
let installingUpdate = false;
let resettingSettings = false;
let pruningBackups = false;
let clearingIconCache = false;
let clearingLog = false;
let restoringBackupId = null;
let maintenanceStats = null;
let backupOverview = null;
let maintenanceLoadError = null;
let loadingMaintenance = false;
let persistSeq = 0;
let updatePollTimer = null;
let closeLogModalFn = null;
let draftExPath = '';
let draftExProg = '';

const ACTIVE_UPDATE_PHASES = new Set(['checking', 'downloading', 'verifying', 'installing']);

function stopUpdatePolling() {
  if (updatePollTimer) {
    clearInterval(updatePollTimer);
    updatePollTimer = null;
  }
}

function getActiveRoot(container) {
  if (container && container.isConnected) return container;
  return document.getElementById('view-root');
}

subscribe((event) => {
  if (event === 'data-mutated') {
    maintenanceStats = null;
    backupOverview = null;
    maintenanceLoadError = null;
  } else if (event === 'navigate' && state.activeView !== 'settings') {
    stopUpdatePolling();
    if (closeLogModalFn) {
      closeLogModalFn();
    }
  }
});

function getSettings() {
  return { ...DEFAULT_APP_SETTINGS, ...(state.settings || {}) };
}

async function persistSettings(patch, container, toastMsg = null) {
  const mySeq = ++persistSeq;
  const prev = getSettings();
  const prevAutoScanPref = state.appState?.preferences?.autoScanLeftovers;
  const optimistic = { ...prev, ...patch };
  state.settings = optimistic;
  applyAppearance(optimistic, true);
  if (patch.autoScanLeftovers !== undefined && state.appState?.preferences) {
    state.appState.preferences.autoScanLeftovers = Boolean(patch.autoScanLeftovers);
  }
  try {
    const res = await api.saveAppSettings(patch);
    if (mySeq === persistSeq && res?.settings) {
      state.settings = { ...DEFAULT_APP_SETTINGS, ...res.settings };
      applyAppearance(state.settings, true);
      if (state.appState?.preferences) {
        state.appState.preferences.autoScanLeftovers = Boolean(state.settings.autoScanLeftovers);
      }
    }
    if (toastMsg) showToast(toastMsg, 'success');
    return res;
  } catch (err) {
    if (mySeq === persistSeq) {
      state.settings = prev;
      applyAppearance(prev, true);
      if (state.appState?.preferences && prevAutoScanPref !== undefined) {
        state.appState.preferences.autoScanLeftovers = prevAutoScanPref;
      }
    }
    showToast(err?.message || 'Ayar kaydedilemedi.', 'error');
    return null;
  } finally {
    const activeRoot = getActiveRoot(container);
    if (mySeq === persistSeq && state.activeView === 'settings' && activeRoot) {
      renderSettings(activeRoot);
    }
  }
}

function toggleSwitchHtml(id, checked, label, sub = '') {
  return `
    <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md">
      <div class="flex flex-col min-w-0">
        <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(label)}</span>
        ${sub ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(sub)}</span>` : ''}
      </div>
      <button id="${id}" type="button" role="switch" aria-checked="${Boolean(checked)}" aria-label="${escapeHtml(label)}" class="w-12 h-7 rounded-full ${checked ? 'bg-light-primary dark:bg-dark-primary justify-end' : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'} p-1 transition-colors duration-state-change flex items-center shrink-0">
        <span class="w-5 h-5 rounded-full ${checked ? 'bg-light-on-primary dark:bg-dark-on-primary' : 'bg-light-on-surface-variant dark:bg-dark-on-surface-variant'}"></span>
      </button>
    </div>
  `;
}

function pillOption(attr, value, label, active) {
  const cls = active
    ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary transition-colors duration-state-change whitespace-nowrap'
    : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change whitespace-nowrap';
  return `<button type="button" ${attr}="${escapeHtml(value)}" class="${cls}">${escapeHtml(label)}</button>`;
}

const INSTALL_PHASE_LABELS = {
  idle: 'Hazır',
  checking: 'Sürüm kontrol ediliyor...',
  downloading: 'Güncelleme indiriliyor...',
  verifying: 'SHA-256 doğrulanıyor...',
  installing: 'Kurulum başlatılıyor...',
  ready: 'Kuruluma hazır',
  relaunching: 'Yeniden başlatılıyor...',
  error: 'Kurulum hatası',
};

function renderUpdateStatusHtml(updStatus) {
  if (!updStatus || updStatus.phase === 'idle') return '';
  const phase = updStatus.phase;
  const label = INSTALL_PHASE_LABELS[phase] || phase;
  const pct = Math.max(0, Math.min(100, Number(updStatus.progressPercent) || 0));
  const dl = Number(updStatus.bytesDownloaded) || 0;
  const total = Number(updStatus.totalBytes) || 0;

  const toneCls = phase === 'error'
    ? 'bg-light-error-container/70 dark:bg-dark-error-container/50 text-light-on-error-container dark:text-dark-on-error-container'
    : 'bg-light-surface-container/80 dark:bg-dark-surface-container-high/70 text-light-on-surface dark:text-dark-on-surface';

  const detailText = phase === 'error'
    ? (updStatus.error || updStatus.message || 'Güncelleme başarısız.')
    : (updStatus.message || '');

  return `
    <div class="p-md rounded-md ${toneCls} flex flex-col gap-xs">
      <div class="flex items-center justify-between gap-sm">
        <span class="font-label text-label-sm">${escapeHtml(label)}</span>
        ${phase === 'downloading' && total > 0
          ? `<span class="font-mono text-mono-sm tabular-nums">${pct}% (${formatBytes(dl)} / ${formatBytes(total)})</span>`
          : phase === 'downloading'
            ? `<span class="font-mono text-mono-sm tabular-nums">${formatBytes(dl)}</span>`
            : ''}
      </div>
      ${phase === 'downloading' || phase === 'verifying' || phase === 'installing'
        ? `<div class="w-full h-1.5 rounded-full bg-light-surface-container-highest dark:bg-dark-surface-container-highest overflow-hidden">
             <div class="h-full rounded-full bg-light-primary dark:bg-dark-primary transition-all duration-200" style="width:${phase === 'downloading' ? pct : 100}%"></div>
           </div>`
        : ''}
      ${detailText ? `<span class="font-body text-body-sm opacity-90 break-words">${escapeHtml(detailText)}</span>` : ''}
      ${phase === 'ready' && !updStatus.autoLaunched && updStatus.savedFileName
        ? `<span class="font-mono text-mono-sm opacity-90 truncate">Dosya: ${escapeHtml(updStatus.savedFileName)}</span>`
        : ''}
      ${phase === 'ready' && !updStatus.autoLaunched && updStatus.downloadUrl
        ? `<a href="${escapeHtml(updStatus.downloadUrl)}" target="_blank" rel="noopener noreferrer" class="font-label text-label-sm text-light-primary dark:text-dark-primary underline w-fit">Sürüm sayfasını aç</a>`
        : ''}
    </div>
  `;
}

function startUpdatePolling(container) {
  stopUpdatePolling();
  let pending = false;
  const timer = setInterval(async () => {
    if (pending || timer !== updatePollTimer) return;
    if (state.activeView !== 'settings') {
      stopUpdatePolling();
      return;
    }
    try {
      pending = true;
      const status = await api.getUpdateStatus();
      if (timer !== updatePollTimer) return;
      const changed = JSON.stringify(status) !== JSON.stringify(state.updateInstallStatus);
      state.updateInstallStatus = status;
      const activeRoot = getActiveRoot(container);
      if (changed && state.activeView === 'settings' && activeSettingsTab === 'maintenance' && activeRoot) {
        renderSettings(activeRoot);
      }
      if (!status || ['idle', 'ready', 'relaunching', 'error'].includes(status.phase)) {
        stopUpdatePolling();
      }
    } catch (_) {
      if (timer === updatePollTimer) stopUpdatePolling();
    } finally {
      pending = false;
    }
  }, 300);
  updatePollTimer = timer;
}

async function fetchLogTailSafe() {
  if (typeof api.getLogTail === 'function') {
    return api.getLogTail();
  }
  const res = await fetch('/api/maintenance/log-tail', {
    headers: { 'Content-Type': 'application/json' },
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload?.error === 'string' ? payload.error : `HTTP ${res.status}`);
  }
  return payload;
}

function openLogTailModal() {
  const root = document.getElementById('modal-root');
  if (!root) return;
  if (closeLogModalFn) {
    closeLogModalFn();
  }

  const MODAL_ID = 'settings-log-tail-modal';
  let closed = false;
  let loading = true;
  let errorMsg = '';
  let logText = '';
  let logPath = '';
  let lineCount = 0;
  let truncated = false;

  const close = () => {
    if (closed) return;
    closed = true;
    closeLogModalFn = null;
    unregisterModal(MODAL_ID, { restoreFocus: true });
    root.innerHTML = '';
  };

  closeLogModalFn = close;

  const renderModal = () => {
    if (closed) return;
    const hadFocus = root.contains(document.activeElement);
    const bodyHtml = loading
      ? `<div class="py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Kayıt dosyası okunuyor...</div>`
      : errorMsg
        ? `<div class="p-md rounded-md bg-light-error-container text-light-on-error-container dark:bg-dark-error-container dark:text-dark-on-error-container font-body text-body-md">${escapeHtml(errorMsg)}</div>`
        : !logText
          ? `<div class="py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Kayıt dosyası boş veya henüz oluşturulmadı.</div>`
          : `<pre class="p-md rounded-md bg-light-surface-container dark:bg-dark-surface-container-lowest text-light-on-surface dark:text-dark-on-surface font-mono text-mono-sm overflow-x-auto max-h-[55vh] overflow-y-auto whitespace-pre-wrap break-all">${escapeHtml(logText)}</pre>`;

    root.innerHTML = `
      <div id="log-tail-backdrop" class="fixed inset-0 z-50 flex items-center justify-center p-lg bg-black/55 backdrop-blur-sm">
        <div role="dialog" aria-modal="true" aria-labelledby="log-tail-title" class="sw-glass sw-enter w-full max-w-3xl max-h-[calc(100vh-48px)] overflow-y-auto rounded-lg p-xl flex flex-col gap-md">
          <div class="flex items-center justify-between gap-md">
            <div class="flex flex-col min-w-0">
              <h3 id="log-tail-title" class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Uygulama Kayıtları (sweeper.log)</h3>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">
                ${logPath ? escapeHtml(logPath) : 'Son satırlar'}${lineCount ? ` • ${lineCount} satır` : ''}${truncated ? ' (kırpıldı)' : ''}
              </span>
            </div>
            <button id="log-tail-close-x" type="button" aria-label="Kapat" class="p-xs rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">
              ${icons.close('w-4 h-4')}
            </button>
          </div>
          ${bodyHtml}
          <div class="flex items-center justify-end gap-sm pt-xs">
            <button id="log-tail-refresh-btn" type="button" ${loading ? 'disabled' : ''} class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg ${loading ? 'opacity-60' : ''}">Yenile</button>
            <button id="log-tail-close-btn" type="button" autofocus class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg">Kapat</button>
          </div>
        </div>
      </div>
    `;

    document.getElementById('log-tail-backdrop')?.addEventListener('click', (e) => {
      if (e.target?.id === 'log-tail-backdrop') close();
    });
    document.getElementById('log-tail-close-x')?.addEventListener('click', close);
    document.getElementById('log-tail-close-btn')?.addEventListener('click', close);
    document.getElementById('log-tail-refresh-btn')?.addEventListener('click', () => {
      void loadTail();
    });
    if (hadFocus) {
      document.getElementById('log-tail-close-btn')?.focus();
    }
  };

  const loadTail = async () => {
    loading = true;
    errorMsg = '';
    renderModal();
    try {
      const res = await fetchLogTailSafe();
      if (closed) return;
      const lines = Array.isArray(res?.lines) ? res.lines : null;
      logText = typeof res?.content === 'string'
        ? res.content
        : typeof res?.text === 'string'
          ? res.text
          : lines
            ? lines.join('\n')
            : typeof res?.tail === 'string'
              ? res.tail
              : '';
      logPath = res?.logPath || res?.path || '';
      lineCount = lines ? lines.length : (logText ? logText.split('\n').length : 0);
      truncated = Boolean(res?.truncated);
    } catch (err) {
      if (closed) return;
      errorMsg = err?.message || 'Kayıt dosyası okunamadı.';
    } finally {
      if (!closed) {
        loading = false;
        renderModal();
      }
    }
  };

  registerModal({
    id: MODAL_ID,
    getContainerEl: () => root.querySelector('[role="dialog"]'),
    onClose: close,
  });

  void loadTail();
}

export function renderSettings(container) {
  const s = getSettings();
  const version = state.system?.appVersion || '0.1.0';
  const repo = state.system?.officialRepo || 'rradaa/SweeperWin';
  const settingsPath = state.system?.settingsPath || '%APPDATA%\\SweeperWin\\settings.json';
  const autoCheck = Boolean(state.appState?.updater?.autoCheckOnStartup);
  const bgEnabled = Boolean(state.appState?.backgroundScan?.enabled);
  const bgAutoClean = Boolean(state.appState?.backgroundScan?.autoCleanSafeCategories);
  const bgInterval = Number(state.appState?.backgroundScan?.intervalMinutes || 30);
  const upd = state.updateResult;
  const updInstall = state.updateInstallStatus;

  const tabBtn = (id, label) => {
    const active = activeSettingsTab === id;
    const cls = active
      ? 'px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg whitespace-nowrap transition-colors duration-state-change'
      : 'px-lg py-xs rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface font-label text-label-lg whitespace-nowrap transition-colors duration-state-change';
    return `<button type="button" data-set-tab="${id}" class="${cls}">${label}</button>`;
  };

  let tabContentHtml = '';

  if (activeSettingsTab === 'appearance') {
    const modeCard = (id, title, swatchCls) => {
      const active = s.themeMode === id;
      const cls = active ? 'sw-tile-active' : 'sw-tile';
      return `
        <button type="button" data-theme-mode="${id}" class="${cls} p-lg rounded-md flex items-center justify-between gap-sm text-left transition-all duration-state-change">
          <div class="flex items-center gap-md min-w-0">
            <span class="w-8 h-8 rounded-full shrink-0 ${swatchCls}"></span>
            <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${title}</span>
          </div>
          ${active ? `<span class="w-5 h-5 rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary flex items-center justify-center shrink-0">${icons.check('w-3 h-3')}</span>` : ''}
        </button>
      `;
    };

    const accentSwatch = (p) => {
      const active = normalizeHex(s.accentColor) === p.hex;
      return `
        <button type="button" data-accent-preset="${p.hex}" title="${p.label}" class="px-md py-sm rounded-full flex items-center gap-sm ${active ? 'sw-tile-active' : 'sw-tile'} transition-all duration-state-change">
          <span class="w-4 h-4 rounded-full shrink-0" style="background-color:${p.hex};"></span>
          <span class="font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">${p.label}</span>
        </button>
      `;
    };

    tabContentHtml = `
      <section class="sw-glass rounded-lg p-xl flex flex-col gap-lg">
        <div class="flex items-center justify-between flex-wrap gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Tema Modu</h2>
          <div class="sw-pill-bar flex items-center gap-xs p-xs rounded-full">
            ${pillOption('data-set-lang', 'tr', 'Türkçe', true)}
            <button type="button" disabled title="Çoklu dil desteği yakında eklenecek" class="px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant/75 dark:text-dark-on-surface-variant/60 opacity-70 cursor-not-allowed whitespace-nowrap">İngilizce (Yakında)</button>
          </div>
        </div>
        <div class="grid grid-cols-2 xl:grid-cols-4 gap-md">
          ${modeCard('dark', 'Koyu', 'bg-[#111318] border border-white/20')}
          ${modeCard('light', 'Açık', 'bg-[#F5F7FA] border border-slate-400')}
          ${modeCard('amoled', 'Saf Siyah', 'bg-[#000000] border border-white/30')}
          ${modeCard('system', 'Sistemle Eşitle', 'bg-gradient-to-br from-[#F5F7FA] to-[#090A0D] border border-slate-400')}
        </div>
      </section>

      <section class="sw-glass rounded-lg p-xl flex flex-col gap-lg">
        <div class="flex items-center justify-between flex-wrap gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Vurgu Rengi</h2>
          <div class="flex items-center gap-sm">
            <input id="set-accent-picker" type="color" value="${escapeHtml(normalizeHex(s.accentColor))}" aria-label="Özel renk seç" class="w-9 h-9 rounded-sm bg-transparent cursor-pointer border-0 p-0" />
            <input id="set-accent-hex" type="text" maxlength="7" value="${escapeHtml(normalizeHex(s.accentColor))}" placeholder="#38BDF8" aria-label="Hex vurgu rengi" class="sw-pill-bar w-[104px] px-md py-xs rounded-full font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface focus:outline-none" />
          </div>
        </div>
        <div class="flex items-center gap-sm flex-wrap">
          ${ACCENT_PRESETS.map(accentSwatch).join('')}
        </div>
      </section>

      <section class="w-full grid grid-cols-1 xl:grid-cols-2 gap-lg items-stretch">
        <div class="sw-glass rounded-lg p-xl flex flex-col gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Yüzey ve Yoğunluk</h2>
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md flex-wrap">
            <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Yüzey Stili</span>
            <div class="sw-pill-bar flex items-center gap-xs p-xs rounded-full">
              ${pillOption('data-surface-style', 'flat', 'Düz', s.surfaceStyle === 'flat')}
              ${pillOption('data-surface-style', 'translucent', 'Yumuşak Cam', s.surfaceStyle !== 'flat')}
            </div>
          </div>
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md flex-wrap">
            <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Liste Yoğunluğu</span>
            <div class="sw-pill-bar flex items-center gap-xs p-xs rounded-full">
              ${pillOption('data-density', 'comfortable', 'Rahat', s.density !== 'compact')}
              ${pillOption('data-density', 'compact', 'Kompakt', s.density === 'compact')}
            </div>
          </div>
        </div>

        <div class="sw-glass rounded-lg p-xl flex flex-col justify-between gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Hareket &amp; Önizleme</h2>
          ${toggleSwitchHtml('set-reduce-motion', s.reduceMotion, 'Animasyonları Azalt', 'Geçiş ve giriş efektlerini kapatarak maksimum hız hissi sağlar.')}
          <div class="flex items-center gap-sm flex-wrap">
            <span class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm">Birincil Buton</span>
            <span class="px-lg py-xs rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm">Yumuşak Etiket</span>
          </div>
        </div>
      </section>
    `;
  } else if (activeSettingsTab === 'scanning') {
    const isPerm = s.defaultDeleteMode === 'permanent';
    tabContentHtml = `
      <section class="w-full grid grid-cols-1 xl:grid-cols-2 gap-lg items-stretch">
        <div class="sw-glass rounded-lg p-xl flex flex-col gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Kalıntı Taraması</h2>
          ${toggleSwitchHtml('set-auto-leftover', s.autoScanLeftovers, 'Kaldırma sonrası otomatik aç', 'Başarılı kaldırma sonrası kalıntı tarama ekranı doğrudan açılır.')}
          ${toggleSwitchHtml('set-auto-select-safe', s.autoSelectSafeLeftovers, 'Önerilen kalıntıları otomatik işaretle', 'Yalnızca risk bayrağı olmayan yüksek/orta güvenli öğeler seçilir.')}
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md flex-wrap">
            <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Varsayılan Derinlik</span>
            <div class="sw-pill-bar flex items-center gap-xs p-xs rounded-full">
              ${pillOption('data-scan-level', 'safe', 'Güvenli', s.defaultScanLevel === 'safe')}
              ${pillOption('data-scan-level', 'moderate', 'Dengeli', s.defaultScanLevel === 'moderate')}
              ${pillOption('data-scan-level', 'advanced', 'Derin', s.defaultScanLevel === 'advanced')}
            </div>
          </div>
        </div>

        <div class="sw-glass rounded-lg p-xl flex flex-col gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Kaldırma Güvenliği</h2>
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex flex-col gap-sm">
            <div class="flex items-center justify-between gap-md flex-wrap">
              <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Kalıntı dosyaları</span>
              <div class="sw-pill-bar flex items-center gap-xs p-xs rounded-full">
                ${pillOption('data-del-mode', 'recycle_bin', 'Dosyaları koru', !isPerm)}
                ${pillOption('data-del-mode', 'permanent', 'Kalıcı silmeyi incele', isPerm)}
              </div>
            </div>
            ${isPerm ? `<span class="font-body text-body-sm text-warning">Kalıcı silinen dosyalar Geri Dönüşüm Kutusu'na gönderilmez ve geri alınamaz.</span>` : ''}
          </div>
          ${toggleSwitchHtml('set-check-running', s.checkRunningProcesses, 'Çalışan süreçleri kontrol et ve sor', 'Kaldırma öncesi uygulama dosyaları açıksa kullanıcı onayı ister.')}
          ${toggleSwitchHtml('set-pre-rp', s.preUninstallRestorePoint, 'Kaldırma öncesi Geri Yükleme Noktası', 'Opsiyonel Windows Sistem Geri Yükleme Noktası oluşturur.')}
        </div>
      </section>

      <section class="sw-glass rounded-lg p-xl flex flex-col gap-md">
        <div class="flex items-center justify-between gap-lg flex-wrap">
          <div class="flex items-center gap-md">
            <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Arka Plan Motoru</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Tarama aralığı</span>
          </div>
          <div class="flex items-center gap-md">
            <select id="set-bg-interval" aria-label="Arka plan tarama aralığı" class="sw-pill-bar px-md py-xs rounded-full font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface focus:outline-none">
              <option value="15" ${bgInterval === 15 ? 'selected' : ''}>15 dk</option>
              <option value="30" ${bgInterval === 30 ? 'selected' : ''}>30 dk</option>
              <option value="60" ${bgInterval === 60 ? 'selected' : ''}>60 dk</option>
              <option value="180" ${bgInterval === 180 ? 'selected' : ''}>3 saat</option>
            </select>
            <button id="set-bg-toggle" type="button" role="switch" aria-checked="${bgEnabled}" aria-label="Arka plan motorunu aç veya kapat" class="w-12 h-7 rounded-full ${bgEnabled ? 'bg-light-primary dark:bg-dark-primary justify-end' : 'bg-light-surface-container-highest dark:bg-dark-surface-container-highest justify-start'} p-1 transition-colors duration-state-change flex items-center shrink-0">
              <span class="w-5 h-5 rounded-full ${bgEnabled ? 'bg-light-on-primary dark:bg-dark-on-primary' : 'bg-light-on-surface-variant dark:bg-dark-on-surface-variant'}"></span>
            </button>
          </div>
        </div>
        ${toggleSwitchHtml('set-bg-autoclean', bgAutoClean, 'Güvenli kategorileri otomatik temizle', 'Arka plan taraması eşiği aştığında güvenli önbellekleri temizler')}
      </section>
    `;
  } else if (activeSettingsTab === 'exclusions') {
    const excludedPaths = s.excludedPaths || [];
    const excludedPrograms = s.excludedPrograms || [];

    const pathRows = excludedPaths.length === 0
      ? `<div class="py-md text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Hariç tutulan klasör yok.</div>`
      : excludedPaths.map((p, idx) => `
          <div class="sw-row-opt flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/60 dark:bg-dark-surface-container-high/50">
            <span class="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(p)}</span>
            <button type="button" data-del-ex-path="${idx}" class="px-sm py-xs rounded-full font-label text-label-sm text-destructive hover:opacity-85 shrink-0">Kaldır</button>
          </div>
        `).join('');

    const progRows = excludedPrograms.length === 0
      ? `<div class="py-md text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Hariç tutulan program yok.</div>`
      : excludedPrograms.map((name, idx) => `
          <div class="sw-row-opt flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/60 dark:bg-dark-surface-container-high/50">
            <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(name)}</span>
            <button type="button" data-del-ex-prog="${idx}" class="px-sm py-xs rounded-full font-label text-label-sm text-destructive hover:opacity-85 shrink-0">Kaldır</button>
          </div>
        `).join('');

    tabContentHtml = `
      <section class="w-full grid grid-cols-1 xl:grid-cols-2 gap-lg items-stretch">
        <div class="sw-glass rounded-lg p-xl flex flex-col gap-md">
          <div class="flex items-center justify-between gap-sm">
            <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Hariç Tutulan Klasörler</h2>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${excludedPaths.length} / 200</span>
          </div>
          <div class="flex items-center gap-sm">
            <input id="ex-path-input" type="text" value="${escapeHtml(draftExPath)}" placeholder="C:\\ÖzelKlasör" aria-label="Hariç tutulacak klasör yolu" class="flex-1 min-w-0 sw-pill-bar px-md py-sm rounded-full font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface focus:outline-none" />
            ${isTauri() ? `<button id="ex-path-pick" type="button" class="px-md py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface shrink-0">Seç</button>` : ''}
            <button id="ex-path-add" type="button" class="px-md py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm shrink-0">Ekle</button>
          </div>
          ${excludedPaths.length >= 200 ? `<span class="font-body text-body-sm text-warning">Maksimum 200 klasör istisnası sınırına ulaşıldı.</span>` : ''}
          <div class="max-h-[260px] overflow-y-auto flex flex-col gap-xs pr-xs">${pathRows}</div>
        </div>

        <div class="sw-glass rounded-lg p-xl flex flex-col gap-md">
          <div class="flex items-center justify-between gap-sm">
            <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Hariç Tutulan Programlar</h2>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${excludedPrograms.length} / 200</span>
          </div>
          <div class="flex items-center gap-sm">
            <input id="ex-prog-input" type="text" value="${escapeHtml(draftExProg)}" placeholder="Program adı (ör. Docker)" aria-label="Hariç tutulacak program adı" class="flex-1 min-w-0 sw-pill-bar px-md py-sm rounded-full font-body text-body-md text-light-on-surface dark:text-dark-on-surface focus:outline-none" />
            <button id="ex-prog-add" type="button" class="px-md py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm shrink-0">Ekle</button>
          </div>
          ${excludedPrograms.length >= 200 ? `<span class="font-body text-body-sm text-warning">Maksimum 200 program istisnası sınırına ulaşıldı.</span>` : ''}
          <div class="max-h-[260px] overflow-y-auto flex flex-col gap-xs pr-xs">${progRows}</div>
        </div>
      </section>
      <div class="px-md font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Eklenen klasörler ve programlar kalıntı, yinelenen dosya ve büyük dosya taramalarından otomatik hariç tutulur.</div>
    `;
  } else {
    let updateBadge = `<span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">v${escapeHtml(version)} • ${escapeHtml(repo)}</span>`;
    if (upd?.status === 'update_available') {
      updateBadge = `<span class="px-sm py-xs rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm">Yeni sürüm: ${escapeHtml(upd.latestVersion || '')}</span>`;
    } else if (upd?.status === 'up_to_date') {
      updateBadge = `<span class="px-sm py-xs rounded-full bg-success-container text-on-success-container font-label text-label-sm">Güncel (v${escapeHtml(version)})</span>`;
    } else if (upd?.status === 'offline') {
      updateBadge = `<span class="px-sm py-xs rounded-full bg-warning-container text-on-warning-container font-label text-label-sm">Çevrimdışı</span>`;
    } else if (upd?.status === 'error') {
      updateBadge = `<span class="px-sm py-xs rounded-full bg-light-error-container text-light-on-error-container dark:bg-dark-error-container dark:text-dark-on-error-container font-label text-label-sm">Kontrol Hatası</span>`;
    }

    const iconSize = maintenanceStats ? formatBytes(maintenanceStats.iconCacheBytes) : '—';
    const iconFiles = maintenanceStats ? maintenanceStats.iconCacheFiles : 0;
    const logSize = maintenanceStats ? formatBytes(maintenanceStats.totalLogBytes ?? maintenanceStats.logBytes) : '—';
    const snapshots = backupOverview?.snapshots || [];
    const backupRows = snapshots.length === 0
      ? `<div class="py-md text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Henüz .reg yedeği yok.</div>`
      : snapshots.slice(0, 12).map((b) => {
          const isRestoringThis = restoringBackupId === b.id;
          const missingFile = b.fileExists === false && b.kind !== 'system';
          const canRestore = b.restorable !== false && !missingFile;
          return `
            <div class="sw-row-opt flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/60 dark:bg-dark-surface-container-high/50">
              <div class="flex flex-col min-w-0">
                <div class="flex items-center gap-xs flex-wrap">
                  <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(b.name)}</span>
                  ${missingFile ? `<span class="px-xs py-0.5 rounded-full bg-light-error-container text-light-on-error-container dark:bg-dark-error-container dark:text-dark-on-error-container font-label text-label-sm">Dosya Eksik</span>` : ''}
                  ${b.restorable === false ? `<span class="px-xs py-0.5 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant font-label text-label-sm">Sistem (rstrui.exe)</span>` : ''}
                </div>
                <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${formatShortDate(b.createdAt)} • ${formatBytes(b.sizeBytes)}</span>
              </div>
              <button type="button" data-restore-bkp="${escapeHtml(b.id)}" ${!canRestore || restoringBackupId !== null ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest font-label text-label-sm text-light-on-surface dark:text-dark-on-surface hover:opacity-85 shrink-0 ${!canRestore || restoringBackupId !== null ? 'opacity-50' : ''}">${isRestoringThis ? 'Yükleniyor...' : 'Geri Yükle'}</button>
            </div>
          `;
        }).join('');

    tabContentHtml = `
      ${maintenanceLoadError ? `
        <section class="sw-glass rounded-lg p-lg flex items-center justify-between gap-md flex-wrap border border-destructive/30">
          <div class="flex flex-col min-w-0">
            <span class="font-title text-title-md text-destructive">Bakım verileri yüklenemedi</span>
            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant break-words">${escapeHtml(maintenanceLoadError)}</span>
          </div>
          <button id="btn-maintenance-retry" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm shrink-0">Tekrar Dene</button>
        </section>
      ` : ''}
      <section class="w-full grid grid-cols-1 xl:grid-cols-2 gap-lg items-stretch">
        <div class="sw-glass rounded-lg p-xl flex flex-col gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Genel Davranış</h2>
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md flex-wrap">
            <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Açılış Sekmesi</span>
            <div class="sw-pill-bar flex items-center gap-xs p-xs rounded-full">
              ${pillOption('data-startup-tab', 'dashboard', 'Ana Panel', s.startupTab === 'dashboard')}
              ${pillOption('data-startup-tab', 'programs', 'Programlar', s.startupTab === 'programs')}
              ${pillOption('data-startup-tab', 'tools', 'Araçlar', s.startupTab === 'tools')}
            </div>
          </div>
          ${toggleSwitchHtml('set-remember-bounds', s.rememberWindowBounds, 'Son pencere boyutunu ve konumunu hatırla')}
          <div class="flex items-center justify-between gap-sm flex-wrap pt-xs">
            ${updateBadge}
            <div class="flex items-center gap-xs flex-wrap">
              <button id="set-upd-auto" type="button" class="px-sm py-xs rounded-full font-label text-label-sm ${autoCheck ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary' : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'}">Oto Kontrol: ${autoCheck ? 'Açık' : 'Kapalı'}</button>
              <button id="btn-check-upd" type="button" ${checkingUpdate ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm ${checkingUpdate ? 'opacity-60' : ''}">${checkingUpdate ? '...' : 'Denetle'}</button>
              ${upd?.status === 'update_available' ? `<button id="btn-install-upd" type="button" ${installingUpdate ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm ${installingUpdate ? 'opacity-60' : ''}">${installingUpdate ? 'Kuruluyor...' : 'Kur'}</button>` : ''}
            </div>
          </div>
          ${(upd?.status === 'offline' || upd?.status === 'error') && upd?.errorMessage
            ? `<span class="font-body text-body-sm text-destructive break-words">${escapeHtml(upd.errorMessage)}</span>`
            : ''}
          ${renderUpdateStatusHtml(updInstall)}
        </div>

        <div class="sw-glass rounded-lg p-xl flex flex-col justify-between gap-md">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Önbellek &amp; Kayıtlar</h2>
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md">
            <div class="flex flex-col min-w-0">
              <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">İkon Önbelleği</span>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${iconSize} • ${iconFiles} dosya</span>
            </div>
            <button id="btn-clear-icon-cache" type="button" ${clearingIconCache ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-85 shrink-0 ${clearingIconCache ? 'opacity-60' : ''}">${clearingIconCache ? '...' : 'Temizle'}</button>
          </div>
          <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-md flex-wrap">
            <div class="flex flex-col min-w-0">
              <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">sweeper.log</span>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${logSize}</span>
            </div>
            <div class="flex items-center gap-xs flex-wrap">
              <button id="btn-view-log-tail" type="button" class="px-md py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-85">Görüntüle</button>
              <button id="btn-open-log-dir" type="button" class="px-md py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-85">Klasör</button>
              <button id="btn-clear-log" type="button" ${clearingLog ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-85 ${clearingLog ? 'opacity-60' : ''}">${clearingLog ? '...' : 'Temizle'}</button>
            </div>
          </div>
          <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(settingsPath)}</span>
        </div>
      </section>

      <section class="sw-glass rounded-lg p-xl flex flex-col gap-md">
        <div class="flex items-center justify-between gap-md flex-wrap">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Kayıt Defteri Yedekleri (.reg)</h2>
          <div class="flex items-center gap-xs flex-wrap">
            <button id="btn-open-bkp-dir" type="button" class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm">Klasörü Aç</button>
            <button id="btn-prune-bkp" type="button" ${pruningBackups ? 'disabled' : ''} class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm ${pruningBackups ? 'opacity-60' : ''}">${pruningBackups ? 'Temizleniyor...' : 'Eskileri Temizle (Son 5)'}</button>
          </div>
        </div>
        <div class="max-h-[220px] min-h-[80px] overflow-y-auto flex flex-col gap-xs pr-xs">${backupRows}</div>
      </section>

      <section class="sw-glass rounded-lg p-xl flex items-center justify-between gap-md flex-wrap">
        <div class="flex items-center gap-xs flex-wrap">
          <button id="btn-export-settings" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg">Ayarları Dışa Aktar (.json)</button>
          <button id="btn-import-settings" type="button" class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg">İçe Aktar</button>
          <input id="input-import-settings" type="file" accept=".json,application/json" class="hidden" />
        </div>
        <button id="btn-reset-settings" type="button" ${resettingSettings ? 'disabled' : ''} class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-destructive font-label text-label-lg hover:opacity-85 ${resettingSettings ? 'opacity-60' : ''}">${resettingSettings ? 'Sıfırlanıyor...' : 'Varsayılan Ayarlara Sıfırla'}</button>
      </section>
    `;
  }

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      <div class="flex items-center justify-between gap-md flex-wrap">
        <div class="sw-pill-bar inline-flex items-center p-xs rounded-full gap-xs overflow-x-auto max-w-full">
          ${tabBtn('appearance', 'Görünüm & Tema')}
          ${tabBtn('scanning', 'Tarama & Kaldırma')}
          ${tabBtn('exclusions', 'İstisnalar')}
          ${tabBtn('maintenance', 'Yedek & Genel')}
        </div>
      </div>
      ${tabContentHtml}
    </div>
  `;

  // Tab navigation
  container.querySelectorAll('[data-set-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeSettingsTab = btn.getAttribute('data-set-tab') || 'appearance';
      rememberTab('settings', activeSettingsTab);
      if (activeSettingsTab === 'maintenance') {
        void loadMaintenanceData(container);
      }
      renderSettings(container);
    });
  });

  // Appearance bindings
  container.querySelectorAll('[data-theme-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const mode = btn.getAttribute('data-theme-mode');
      void persistSettings({ themeMode: mode }, container);
    });
  });

  container.querySelectorAll('[data-set-lang]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.getAttribute('data-set-lang');
      if (next !== 'tr') return;
      applyLanguage('tr', true);
    });
  });

  container.querySelectorAll('[data-accent-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const hex = btn.getAttribute('data-accent-preset');
      void persistSettings({ accentColor: hex }, container);
    });
  });

  const accentPicker = document.getElementById('set-accent-picker');
  accentPicker?.addEventListener('input', (e) => {
    const hex = normalizeHex(e.target.value);
    applyAppearance({ ...getSettings(), accentColor: hex }, true);
    const hexEl = document.getElementById('set-accent-hex');
    if (hexEl) hexEl.value = hex;
  });
  accentPicker?.addEventListener('change', (e) => {
    void persistSettings({ accentColor: normalizeHex(e.target.value) }, container);
  });

  document.getElementById('set-accent-hex')?.addEventListener('change', (e) => {
    const hex = parseStrictHex(e.target.value);
    if (!hex) {
      e.target.value = normalizeHex(getSettings().accentColor);
      showToast('Geçerli bir HEX renk kodu girin (ör. #38BDF8).', 'error');
      return;
    }
    e.target.value = hex;
    void persistSettings({ accentColor: hex }, container);
  });

  container.querySelectorAll('[data-surface-style]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void persistSettings({ surfaceStyle: btn.getAttribute('data-surface-style') }, container);
    });
  });

  container.querySelectorAll('[data-density]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void persistSettings({ density: btn.getAttribute('data-density') }, container);
    });
  });

  document.getElementById('set-reduce-motion')?.addEventListener('click', () => {
    void persistSettings({ reduceMotion: !s.reduceMotion }, container);
  });

  // Scanning & uninstall bindings
  document.getElementById('set-auto-leftover')?.addEventListener('click', () => {
    void persistSettings(
      { autoScanLeftovers: !s.autoScanLeftovers },
      container,
      !s.autoScanLeftovers ? 'Otomatik kalıntı taraması açıldı.' : 'Otomatik kalıntı taraması kapatıldı.',
    );
  });
  document.getElementById('set-auto-select-safe')?.addEventListener('click', () => {
    void persistSettings({ autoSelectSafeLeftovers: !s.autoSelectSafeLeftovers }, container);
  });
  container.querySelectorAll('[data-scan-level]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void persistSettings({ defaultScanLevel: btn.getAttribute('data-scan-level') }, container);
    });
  });
  container.querySelectorAll('[data-del-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void persistSettings({ defaultDeleteMode: btn.getAttribute('data-del-mode') }, container);
    });
  });
  document.getElementById('set-check-running')?.addEventListener('click', () => {
    void persistSettings({ checkRunningProcesses: !s.checkRunningProcesses }, container);
  });
  document.getElementById('set-pre-rp')?.addEventListener('click', () => {
    void persistSettings({ preUninstallRestorePoint: !s.preUninstallRestorePoint }, container);
  });

  document.getElementById('set-bg-toggle')?.addEventListener('click', async () => {
    try {
      const updated = await api.updateBackgroundConfig({ enabled: !bgEnabled });
      if (state.appState) state.appState.backgroundScan = updated;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    } catch (err) {
      showToast(err?.message || 'Güncellenemedi.', 'error');
    }
  });
  document.getElementById('set-bg-autoclean')?.addEventListener('click', async () => {
    try {
      const next = !bgAutoClean;
      const updated = await api.updateBackgroundConfig({
        enabled: next ? true : bgEnabled,
        autoCleanSafeCategories: next,
      });
      if (state.appState) state.appState.backgroundScan = updated;
      showToast(next ? 'Arka plan otomatik temizliği açıldı.' : 'Arka plan otomatik temizliği kapatıldı.');
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    } catch (err) {
      showToast(err?.message || 'Güncellenemedi.', 'error');
    }
  });
  document.getElementById('set-bg-interval')?.addEventListener('change', async (e) => {
    const selectEl = e.target;
    const prevInterval = state.appState?.backgroundScan?.intervalMinutes ?? bgInterval;
    const mins = Number(selectEl.value) || 30;
    try {
      const updated = await api.updateBackgroundConfig({ intervalMinutes: mins });
      if (state.appState) state.appState.backgroundScan = updated;
      showToast(`Tarama aralığı ${mins} dk olarak ayarlandı.`, 'success');
    } catch (err) {
      selectEl.value = String(prevInterval);
      showToast(err?.message || 'Güncellenemedi.', 'error');
    } finally {
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });

  // Exclusions bindings
  const renderedExPaths = s.excludedPaths || [];
  const renderedExProgs = s.excludedPrograms || [];

  document.getElementById('ex-path-input')?.addEventListener('input', (e) => {
    draftExPath = e.target.value;
  });
  document.getElementById('ex-prog-input')?.addEventListener('input', (e) => {
    draftExProg = e.target.value;
  });

  const addExPath = async (raw, fromInput = false) => {
    const submitted = String(raw || '');
    const clean = submitted.trim();
    if (!clean) return;
    const normalizedCheck = clean.replace(/\//g, '\\').replace(/\\+$/, '');
    if (normalizedCheck.length <= 2) {
      showToast('Geçerli bir klasör yolu girin (en az 3 karakter).', 'info');
      return;
    }
    const prevPaths = getSettings().excludedPaths || [];
    const list = Array.from(new Set([...prevPaths, clean]));
    const res = await persistSettings({ excludedPaths: list }, container, null);
    if (res?.settings) {
      if (fromInput && draftExPath === submitted) draftExPath = '';
      const savedPaths = res.settings.excludedPaths || [];
      if (savedPaths.length > prevPaths.length) {
        showToast('Klasör istisnaya eklendi.', 'success');
      } else if (prevPaths.some((p) => p.toLowerCase() === normalizedCheck.toLowerCase())) {
        showToast('Bu klasör zaten istisna listesinde.', 'info');
      } else {
        showToast('İstisna sınırı (200) aşıldı veya klasör yolu geçersiz olduğu için eklenemedi.', 'info');
      }
      const activeRoot = getActiveRoot(container);
      if (fromInput && state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  };

  const addExProgram = async (raw, fromInput = false) => {
    const submitted = String(raw || '');
    const val = submitted.trim();
    if (!val) return;
    const prevProgs = getSettings().excludedPrograms || [];
    const list = Array.from(new Set([...prevProgs, val]));
    const res = await persistSettings({ excludedPrograms: list }, container, null);
    if (res?.settings) {
      if (fromInput && draftExProg === submitted) draftExProg = '';
      const savedProgs = res.settings.excludedPrograms || [];
      if (savedProgs.length > prevProgs.length) {
        showToast('Program istisnaya eklendi.', 'success');
      } else if (prevProgs.some((p) => p.toLowerCase() === val.toLowerCase())) {
        showToast('Bu program zaten istisna listesinde.', 'info');
      } else {
        showToast('İstisna sınırı (200) aşıldı veya girdi geçersiz olduğu için eklenemedi.', 'info');
      }
      const activeRoot = getActiveRoot(container);
      if (fromInput && state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  };

  document.getElementById('ex-path-add')?.addEventListener('click', () => {
    void addExPath(document.getElementById('ex-path-input')?.value, true);
  });
  document.getElementById('ex-path-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void addExPath(e.currentTarget?.value, true);
    }
  });
  document.getElementById('ex-path-pick')?.addEventListener('click', async () => {
    const picked = await api.pickSingleFolderNative().catch(() => null);
    if (picked) void addExPath(picked, false);
  });
  container.querySelectorAll('[data-del-ex-path]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-del-ex-path'));
      const targetVal = renderedExPaths[idx];
      if (btn.disabled || targetVal === undefined) return;
      btn.disabled = true;
      const next = (getSettings().excludedPaths || []).filter((item) => item !== targetVal);
      void persistSettings({ excludedPaths: next }, container);
    });
  });

  document.getElementById('ex-prog-add')?.addEventListener('click', () => {
    void addExProgram(document.getElementById('ex-prog-input')?.value, true);
  });
  document.getElementById('ex-prog-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void addExProgram(e.currentTarget?.value, true);
    }
  });
  container.querySelectorAll('[data-del-ex-prog]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.getAttribute('data-del-ex-prog'));
      const targetVal = renderedExProgs[idx];
      if (btn.disabled || targetVal === undefined) return;
      btn.disabled = true;
      const next = (getSettings().excludedPrograms || []).filter((item) => item !== targetVal);
      void persistSettings({ excludedPrograms: next }, container);
    });
  });

  // Maintenance & General bindings
  container.querySelectorAll('[data-startup-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void persistSettings({ startupTab: btn.getAttribute('data-startup-tab') }, container);
    });
  });
  document.getElementById('set-remember-bounds')?.addEventListener('click', () => {
    void persistSettings({ rememberWindowBounds: !s.rememberWindowBounds }, container);
  });

  document.getElementById('set-upd-auto')?.addEventListener('click', async () => {
    try {
      const res = await api.saveSettings({ updater: { autoCheckOnStartup: !autoCheck } });
      state.appState = res.state;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    } catch (err) {
      showToast(err?.message || 'Güncellenemedi.', 'error');
    }
  });
  document.getElementById('btn-check-upd')?.addEventListener('click', async () => {
    if (checkingUpdate) return;
    checkingUpdate = true;
    renderSettings(container);
    try {
      const res = await api.checkUpdates();
      state.updateResult = res;
      if (res.status === 'update_available') {
        state.updateDismissed = false;
        showToast(`Yeni sürüm mevcut: ${res.latestVersion}`, 'success');
      } else if (res.status === 'up_to_date') {
        showToast('SweeperWin güncel.', 'success');
      } else if (res.status === 'offline' || res.status === 'error') {
        showToast(res.errorMessage || 'Güncelleme kontrolü yapılamadı.', 'error');
      } else {
        showToast('Güncelleme kontrolü yapılamadı.', 'info');
      }
      emit('update');
    } catch (err) {
      showToast(err?.message || 'Kontrol başarısız.', 'error');
    } finally {
      checkingUpdate = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });
  document.getElementById('btn-install-upd')?.addEventListener('click', async () => {
    if (installingUpdate) return;
    installingUpdate = true;
    state.updateInstallStatus = {
      ...(state.updateInstallStatus || {}),
      phase: 'checking',
      progressPercent: 0,
      bytesDownloaded: 0,
      totalBytes: 0,
      message: 'Güncelleme indiriliyor ve doğrulanıyor...',
      error: null,
    };
    renderSettings(container);
    startUpdatePolling(container);
    try {
      const res = await api.installUpdate();
      state.updateInstallStatus = res;
      if (res?.phase === 'error') {
        showToast(res.error || res.message || 'Kurulum başarısız.', 'error');
      } else if (res?.phase === 'relaunching' || res?.phase === 'installing') {
        showToast(res.message || 'Güncelleme kurulumu başlatıldı.', 'success');
      } else if (res?.phase === 'ready') {
        showToast(res.message || 'Güncelleme indirildi ve doğrulandı.', 'info');
      } else {
        showToast(res?.message || 'Kurulacak güncelleme paketi bulunamadı.', 'info');
      }
    } catch (err) {
      showToast(err?.message || 'Kurulum başarısız.', 'error');
    } finally {
      stopUpdatePolling();
      installingUpdate = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });

  document.getElementById('btn-clear-icon-cache')?.addEventListener('click', async () => {
    if (clearingIconCache) return;
    clearingIconCache = true;
    renderSettings(container);
    try {
      maintenanceStats = await api.clearIconCache();
      emit('icon-cache-cleared');
      showToast('İkon önbelleği temizlendi.', 'success');
    } catch (err) {
      showToast(err?.message || 'Önbellek temizlenemedi.', 'error');
    } finally {
      clearingIconCache = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });
  document.getElementById('btn-view-log-tail')?.addEventListener('click', () => {
    openLogTailModal();
  });
  document.getElementById('btn-clear-log')?.addEventListener('click', async () => {
    if (clearingLog) return;
    clearingLog = true;
    renderSettings(container);
    try {
      maintenanceStats = await api.clearLog();
      showToast('sweeper.log temizlendi.', 'success');
    } catch (err) {
      showToast(err?.message || 'Log temizlenemedi.', 'error');
    } finally {
      clearingLog = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });
  document.getElementById('btn-open-log-dir')?.addEventListener('click', () => {
    api.openLogsDir().catch((err) => showToast(err?.message || 'Kayıt klasörü açılamadı.', 'error'));
  });
  document.getElementById('btn-open-bkp-dir')?.addEventListener('click', () => {
    api.openBackupsDir().catch((err) => showToast(err?.message || 'Yedek klasörü açılamadı.', 'error'));
  });
  document.getElementById('btn-prune-bkp')?.addEventListener('click', async () => {
    if (pruningBackups) return;
    pruningBackups = true;
    renderSettings(container);
    try {
      const pruned = await api.pruneBackups(5);
      notifyDataMutated();
      backupOverview = pruned;
      showToast('Eski yedekler temizlendi (son 5 korundu).', 'success');
    } catch (err) {
      showToast(err?.message || 'Temizlik başarısız.', 'error');
    } finally {
      pruningBackups = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });
  container.querySelectorAll('[data-restore-bkp]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-restore-bkp');
      if (!id || restoringBackupId !== null) return;
      const snapshot = (backupOverview?.snapshots || []).find((b) => b.id === id) || null;
      const isPlan = snapshot?.kind === 'registry_plan';
      if (!window.confirm(isPlan
        ? 'Seçili plandaki kayıt defteri öğeleri geri yüklenecek. Devam etmek istiyor musunuz?'
        : 'Seçili .reg kayıt defteri yedeği sisteme geri yüklenecek. Devam etmek istiyor musunuz?')) return;
      restoringBackupId = id;
      renderSettings(container);
      try {
        if (isPlan) {
          const jobId = `rst-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
          const res = await api.restoreRegistryBackup(snapshot.backupId || id, jobId);
          const results = Array.isArray(res?.registryResults) ? res.registryResults : [];
          const restoredCount = results.filter((r) => r.status === 'restored' || r.status === 'already_restored').length;
          const failedItems = results.filter((r) => r.status !== 'restored' && r.status !== 'already_restored');
          const failedCount = failedItems.length;
          if (results.length > 0 && restoredCount === 0 && failedCount > 0) {
            const firstReason = failedItems.find((r) => r.error || r.message)?.error
              || failedItems.find((r) => r.error || r.message)?.message
              || '';
            showToast(
              firstReason
                ? `Kayıt defteri geri yüklenemedi (${failedCount} başarısız): ${firstReason}`
                : `Kayıt defteri geri yüklenemedi (${failedCount} öğe başarısız).`,
              'error',
            );
          } else if (failedCount > 0) {
            showToast(`Kayıt defteri kısmen geri yüklendi (${restoredCount} başarılı, ${failedCount} başarısız).`, 'info');
          } else if (results.length === 0) {
            showToast('Geri yüklenecek kayıt defteri öğesi bulunamadı.', 'info');
          } else {
            showToast(`Kayıt defteri planı geri yükleme tamamlandı (${restoredCount} öğe).`, 'success');
          }
        } else {
          await api.restoreBackup(id);
          showToast('Kayıt defteri yedeği geri yüklendi.', 'success');
        }
      } catch (err) {
        showToast(err?.message || 'Geri yükleme başarısız.', 'error');
      } finally {
        restoringBackupId = null;
        const activeRoot = getActiveRoot(container);
        if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
      }
    });
  });

  document.getElementById('btn-export-settings')?.addEventListener('click', () => {
    const bg = state.appState?.backgroundScan;
    const exportPayload = {
      ...getSettings(),
      backgroundScan: {
        enabled: Boolean(bg?.enabled),
        intervalMinutes: Number(bg?.intervalMinutes || 30),
        autoCleanSafeCategories: Boolean(bg?.autoCleanSafeCategories),
      },
      updater: {
        autoCheckOnStartup: Boolean(state.appState?.updater?.autoCheckOnStartup),
      },
    };
    const blob = new Blob([JSON.stringify(exportPayload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sweeperwin-settings.json';
    a.click();
    URL.revokeObjectURL(url);
    showToast('Ayarlar dışa aktarıldı.', 'success');
  });

  document.getElementById('btn-import-settings')?.addEventListener('click', () => {
    document.getElementById('input-import-settings')?.click();
  });
  document.getElementById('input-import-settings')?.addEventListener('change', async (e) => {
    const file = e.target?.files?.[0];
    if (!file) return;
    try {
      const txt = await file.text();
      const parsed = JSON.parse(txt);
      const res = await api.importAppSettings(parsed);
      if (res?.settings) {
        state.settings = { ...DEFAULT_APP_SETTINGS, ...res.settings };
        applyAppearance(state.settings, true);
        if (state.appState?.preferences) {
          state.appState.preferences.autoScanLeftovers = Boolean(state.settings.autoScanLeftovers);
        }
      }
      if (parsed && typeof parsed.backgroundScan === 'object' && parsed.backgroundScan !== null) {
        const bgPatch = {};
        if (typeof parsed.backgroundScan.enabled === 'boolean') bgPatch.enabled = parsed.backgroundScan.enabled;
        if (typeof parsed.backgroundScan.autoCleanSafeCategories === 'boolean') {
          bgPatch.autoCleanSafeCategories = parsed.backgroundScan.autoCleanSafeCategories;
        }
        const mins = Number(parsed.backgroundScan.intervalMinutes);
        if (Number.isFinite(mins) && mins > 0) bgPatch.intervalMinutes = mins;
        if (Object.keys(bgPatch).length > 0) {
          const updatedBg = await api.updateBackgroundConfig(bgPatch);
          if (state.appState) state.appState.backgroundScan = updatedBg;
        }
      }
      if (parsed && typeof parsed.updater === 'object' && typeof parsed.updater?.autoCheckOnStartup === 'boolean') {
        const updRes = await api.saveSettings({ updater: { autoCheckOnStartup: parsed.updater.autoCheckOnStartup } });
        if (updRes?.state) state.appState = updRes.state;
      }
      showToast('Ayarlar içe aktarıldı.', 'success');
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    } catch (err) {
      showToast(err?.message || 'Geçersiz JSON dosyası.', 'error');
    } finally {
      e.target.value = '';
    }
  });

  document.getElementById('btn-reset-settings')?.addEventListener('click', async () => {
    if (resettingSettings) return;
    if (!window.confirm('Tüm ayarlar varsayılan değerlere sıfırlansın mı?')) return;
    resettingSettings = true;
    renderSettings(container);
    try {
      const res = await api.resetAppSettings();
      state.settings = { ...DEFAULT_APP_SETTINGS, ...(res?.settings || {}) };
      if (res?.state) {
        state.appState = res.state;
      } else if (state.appState) {
        if (state.appState.preferences) {
          state.appState.preferences.autoScanLeftovers = Boolean(state.settings.autoScanLeftovers);
        }
        if (state.appState.updater) {
          state.appState.updater.autoCheckOnStartup = false;
        }
        if (state.appState.backgroundScan) {
          state.appState.backgroundScan.enabled = true;
          state.appState.backgroundScan.intervalMinutes = 30;
          state.appState.backgroundScan.autoCleanSafeCategories = false;
        }
      }
      applyAppearance(state.settings, true);
      showToast('Ayarlar varsayılana sıfırlandı.', 'success');
    } catch (err) {
      showToast(err?.message || 'Sıfırlama başarısız.', 'error');
    } finally {
      resettingSettings = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'settings' && activeRoot) renderSettings(activeRoot);
    }
  });

  document.getElementById('btn-maintenance-retry')?.addEventListener('click', () => {
    maintenanceLoadError = null;
    renderSettings(container);
  });

  if (activeSettingsTab === 'maintenance' && (!maintenanceStats || !backupOverview) && !loadingMaintenance && !maintenanceLoadError) {
    void loadMaintenanceData(container);
  }

  if (
    state.activeView === 'settings'
    && activeSettingsTab === 'maintenance'
    && !updatePollTimer
    && (installingUpdate || ACTIVE_UPDATE_PHASES.has(state.updateInstallStatus?.phase))
  ) {
    startUpdatePolling(container);
  }
}

async function loadMaintenanceData(container) {
  if (loadingMaintenance) return;
  loadingMaintenance = true;
  let statsErr = null;
  let bkpErr = null;
  try {
    const [stats, bkp] = await Promise.all([
      api.getMaintenanceStats().catch((err) => { statsErr = err; return null; }),
      api.getBackups().catch((err) => { bkpErr = err; return null; }),
    ]);
    if (stats) maintenanceStats = stats;
    if (bkp) backupOverview = bkp;
    if (statsErr || bkpErr) {
      maintenanceLoadError = statsErr?.message || bkpErr?.message || 'Bakım verileri alınamadı.';
      showToast(maintenanceLoadError, 'error');
    } else {
      maintenanceLoadError = null;
    }
  } finally {
    loadingMaintenance = false;
    const activeRoot = getActiveRoot(container);
    if (state.activeView === 'settings' && activeSettingsTab === 'maintenance' && activeRoot) {
      renderSettings(activeRoot);
    }
  }
}
