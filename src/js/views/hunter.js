import { api } from '../api.js';
import { icons } from '../icons.js';
import * as shell from '../shell.js';
import { emit, escapeHtml, isAutoLeftoverScanEnabled, notifyDataMutated, showToast, state } from '../state.js';
import { openLeftoversModal } from './leftoversModal.js';

function normDir(p) {
  return String(p || '').replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
}

const RESTRICTED_HOST_EXES = new Set([
  'chrome.exe',
  'msedge.exe',
  'firefox.exe',
  'brave.exe',
  'opera.exe',
  'vivaldi.exe',
  'waterfox.exe',
  'arc.exe',
  'msedge_proxy.exe',
  'chrome_proxy.exe',
  'brave_proxy.exe',
  'opera_proxy.exe',
  'cmd.exe',
  'powershell.exe',
  'pwsh.exe',
  'wscript.exe',
  'cscript.exe',
  'msiexec.exe',
  'rundll32.exe',
  'steam.exe',
  'epicgameslauncher.exe',
  'ubisoftconnect.exe',
  'upc.exe',
  'uplay.exe',
  'eadesktop.exe',
  'origin.exe',
  'battle.net.exe',
  'battle.net launcher.exe',
  'riotclientservices.exe',
  'riotclientux.exe',
  'galaxyclient.exe',
]);

function isSharedLauncherOrHostTarget(target) {
  if (!target) return false;
  const exe = normDir(target.executablePath);
  const dir = normDir(target.installLocation);
  const exeName = exe ? exe.split('\\').pop() : '';
  if (exeName && RESTRICTED_HOST_EXES.has(exeName)) return true;
  const check = (p) => {
    if (!p) return false;
    return (
      p.endsWith('\\steam') ||
      p.endsWith('\\valve\\steam') ||
      p.endsWith('\\steamapps') ||
      p.endsWith('\\steamapps\\common') ||
      p.endsWith('\\riot client') ||
      p.endsWith('\\epic games\\launcher') ||
      p.endsWith('\\epicgameslauncher') ||
      p.endsWith('\\ubisoft game launcher') ||
      p.endsWith('\\ubisoft connect') ||
      p.endsWith('\\ea desktop') ||
      p.endsWith('\\eadesktop') ||
      p.endsWith('\\origin') ||
      p.endsWith('\\battle.net') ||
      p.endsWith('\\blizzard entertainment') ||
      p.endsWith('\\gog galaxy') ||
      p.endsWith('\\gog.com')
    );
  };
  return check(dir);
}

function findMatchingProgram(target, programs) {
  if (!target || target.risk === 'locked' || isSharedLauncherOrHostTarget(target)) return null;
  if (!Array.isArray(programs) || programs.length === 0) return null;
  const targetExe = normDir(target.executablePath);
  const targetDir = normDir(target.installLocation);
  const targetName = String(target.displayName || target.title || '').trim().toLowerCase();

  for (const prog of programs) {
    const progLoc = normDir(prog.installLocation);
    if (progLoc && progLoc.length > 5) {
      if (targetExe && targetExe.startsWith(progLoc + '\\')) return prog;
      if (targetDir && (targetDir === progLoc || targetDir.startsWith(progLoc + '\\'))) return prog;
    }
  }
  if (targetName.length >= 3) {
    for (const prog of programs) {
      const pn = String(prog.name || '').trim().toLowerCase();
      if (pn && pn === targetName) {
        return prog;
      }
    }
  }
  return null;
}

function getFocusableElements(container) {
  if (!container) return [];
  return Array.from(
    container.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
    ),
  ).filter((el) => el.offsetParent !== null || el === document.activeElement);
}

function getTargetRowKey(item, idx) {
  return String(item?.id || item?.shortcutPath || item?.executablePath || `row_${idx}`);
}

export function openHunterOverlay() {
  const root = document.getElementById('hunter-root');
  if (!root) return;

  const previousActiveEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  let targetsList = [];
  let installedPrograms = [];
  let isPicking = false;
  let isClosed = false;
  let loadSeq = 0;
  let isLoadingTargets = false;
  const busyTargetIds = new Set();
  let registeredInStack = false;

  const closeOverlay = (restoreFocus = true) => {
    if (isClosed) return;
    isClosed = true;
    if (isPicking) {
      isPicking = false;
      api.hunterCancelPick().catch(() => {});
    }
    if (registeredInStack && typeof shell.unregisterModal === 'function') {
      try {
        shell.unregisterModal('hunter-modal', { restoreFocus });
      } catch (_) {}
      registeredInStack = false;
    }
    document.removeEventListener('keydown', onKeyDown);
    root.innerHTML = '';
    if (restoreFocus && previousActiveEl && previousActiveEl.isConnected) {
      try {
        previousActiveEl.focus();
      } catch (_) {}
    }
  };

  const onKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeOverlay(true);
      return;
    }
    if (e.key === 'Tab') {
      const dialog = document.getElementById('hunter-dialog');
      if (!dialog) return;
      const focusables = getFocusableElements(dialog);
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  };

  const syncRefreshButton = () => {
    const refreshBtn = document.getElementById('hunter-refresh-btn');
    if (refreshBtn) {
      refreshBtn.disabled = isLoadingTargets;
      refreshBtn.classList.toggle('opacity-60', isLoadingTargets);
      refreshBtn.textContent = isLoadingTargets ? 'Yenileniyor...' : 'Yenile';
    }
  };

  const renderTargets = () => {
    if (isClosed) return;
    const listEl = document.getElementById('hunter-targets');
    if (!listEl) return;
    if (targetsList.length === 0) {
      listEl.innerHTML = `<div class="py-lg text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Görüntülenebilir pencere veya kısayol bulunamadı.</div>`;
      return;
    }
    listEl.innerHTML = targetsList.slice(0, 40).map((t, idx) => {
      const locked = t.risk === 'locked' || isSharedLauncherOrHostTarget(t);
      const isShortcut = t.kind === 'shortcut';
      const canStop = Boolean(t.isRunning && t.pid > 0 && !locked);
      const hasPath = Boolean(t.executablePath || t.installLocation || t.shortcutPath);
      const matched = findMatchingProgram(t, installedPrograms);
      const canUninstall = !locked && (Boolean(matched) || Boolean(t.installLocation));
      const canDelete = !locked && Boolean(t.shortcutPath || t.executablePath);
      const rowKey = getTargetRowKey(t, idx);
      const isRowBusy = busyTargetIds.has(rowKey);
      const subtitle = isShortcut
        ? `${t.executablePath || t.shortcutPath || ''}`
        : `${t.processName || ''}${t.pid ? ` • PID ${t.pid}` : ''}${t.publisher ? ` • ${t.publisher}` : ''}`;

      return `
        <div class="flex flex-col gap-xs px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60">
          <div class="flex items-center justify-between gap-md">
            <div class="flex flex-col min-w-0">
              <div class="flex items-center gap-xs">
                <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface truncate">${escapeHtml(t.title || t.displayName || t.processName || 'İşlem')}</span>
                ${isShortcut ? '<span class="px-xs py-0.5 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm shrink-0">Kısayol</span>' : ''}
                ${locked ? '<span class="px-xs py-0.5 rounded-full bg-warning-container text-on-warning-container font-label text-label-sm shrink-0">Sistem</span>' : ''}
              </div>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(subtitle)}</span>
            </div>
            <div class="flex items-center gap-xs shrink-0 flex-wrap justify-end">
              ${hasPath ? `<button type="button" data-hunter-loc="${idx}" title="Hedef konumu aç" class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-85">Konum</button>` : ''}
              ${canUninstall && matched ? `<button type="button" data-hunter-uninstall="${idx}" ${isRowBusy ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm hover:opacity-90 ${isRowBusy ? 'opacity-60' : ''}">${isRowBusy ? '...' : 'Kaldır'}</button>` : ''}
              ${canUninstall ? `<button type="button" data-hunter-force="${idx}" ${isRowBusy ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-warning-container text-on-warning-container font-label text-label-sm hover:opacity-90 ${isRowBusy ? 'opacity-60' : ''}">${isRowBusy ? '...' : 'Zorla'}</button>` : ''}
              ${canDelete ? `<button type="button" data-hunter-delete="${idx}" ${isRowBusy ? 'disabled' : ''} title="Geri Dönüşüm Kutusuna taşı" class="px-sm py-xs rounded-full bg-light-surface-container-high dark:bg-dark-surface-container-highest text-destructive font-label text-label-sm hover:opacity-85 ${isRowBusy ? 'opacity-60' : ''}">${isRowBusy ? '...' : 'Sil'}</button>` : ''}
              ${canStop ? `<button type="button" data-hunter-stop="${idx}" ${isRowBusy ? 'disabled' : ''} class="px-sm py-xs rounded-full bg-destructive text-on-destructive font-label text-label-sm hover:opacity-90 ${isRowBusy ? 'opacity-60' : ''}">${isRowBusy ? '...' : 'Durdur'}</button>` : ''}
            </div>
          </div>
        </div>
      `;
    }).join('');

    listEl.querySelectorAll('[data-hunter-loc]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const item = targetsList[Number(btn.getAttribute('data-hunter-loc'))];
        const path = item?.executablePath || item?.installLocation || item?.shortcutPath;
        if (!path) return;
        try {
          await api.openLocation(path);
        } catch (err) {
          showToast(err.message || 'Konum açılamadı.', 'error');
        }
      });
    });

    listEl.querySelectorAll('[data-hunter-uninstall]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-hunter-uninstall'));
        const item = targetsList[idx];
        if (!item || item.risk === 'locked' || isSharedLauncherOrHostTarget(item)) return;
        const rowKey = getTargetRowKey(item, idx);
        if (busyTargetIds.has(rowKey)) return;
        const matched = findMatchingProgram(item, installedPrograms);
        if (!matched) return;
        busyTargetIds.add(rowKey);
        renderTargets();
        try {
          const outcome = await api.uninstallProgram(matched);
          if (isClosed) return;
          if (outcome?.restorePointCreated === false) {
            showToast(outcome.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.', 'info');
          }
          if (outcome && outcome.success === false) {
            showToast(
              outcome.message || 'Kaldırılamadı.',
              outcome.errorKind === 'cancelled' ? 'info' : 'error',
            );
          } else if (outcome?.requiresReboot) {
            notifyDataMutated();
            try {
              const pendingRes = await api.listPendingScans();
              state.pendingScans = Array.isArray(pendingRes?.items) ? pendingRes.items : state.pendingScans;
              state.pendingBannerDismissed = false;
              emit('pending');
            } catch (_) {}
            showToast(outcome?.message || `${matched.name} yeniden başlatmada tamamlanacak.`, 'success');
            closeOverlay(false);
          } else {
            notifyDataMutated();
            showToast(outcome?.message || `${matched.name} kaldırıldı.`, 'success');
            closeOverlay(false);
            if (isAutoLeftoverScanEnabled()) openLeftoversModal(matched);
          }
        } catch (err) {
          if (!isClosed) showToast(err.message || 'Kaldırma başarısız.', 'error');
        } finally {
          busyTargetIds.delete(rowKey);
          if (!isClosed) renderTargets();
        }
      });
    });

    listEl.querySelectorAll('[data-hunter-force]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-hunter-force'));
        const item = targetsList[idx];
        if (!item || item.risk === 'locked' || isSharedLauncherOrHostTarget(item)) return;
        const rowKey = getTargetRowKey(item, idx);
        if (busyTargetIds.has(rowKey)) return;
        const matched = findMatchingProgram(item, installedPrograms);
        if (!matched && item.isUwpApp && (!item.packageFullName || String(item.id || '').startsWith('pick_'))) {
          showToast('Bu Store uygulaması eşleştirilemediği için doğrudan zorla kaldırılamaz.', 'error');
          return;
        }
        const prog = matched || {
          id: item.packageFullName || item.id || `hunter_${Date.now()}`,
          name: item.displayName || item.title || item.processName || 'Uygulama',
          version: '—',
          publisher: item.publisher || '—',
          arch: '64-bit',
          sizeBytes: item.estimatedSizeBytes || 0,
          installDate: '—',
          installLocation: item.installLocation || '',
          uninstallString: '',
          quietUninstallString: '',
          isBroken: false,
          kind: item.isUwpApp ? 'uwp' : 'desktop',
        };
        busyTargetIds.add(rowKey);
        renderTargets();
        try {
          const outcome = await api.forceUninstallProgram(prog);
          if (isClosed) return;
          if (outcome?.restorePointCreated === false) {
            showToast(outcome.restorePointMessage || 'Sistem geri yükleme noktası oluşturulamadı.', 'info');
          }
          if (outcome && outcome.success === false) {
            showToast(outcome.message || 'Zorla kaldırma başarısız.', 'error');
          } else if (outcome?.requiresReboot) {
            notifyDataMutated();
            try {
              const pendingRes = await api.listPendingScans();
              state.pendingScans = Array.isArray(pendingRes?.items) ? pendingRes.items : state.pendingScans;
              state.pendingBannerDismissed = false;
              emit('pending');
            } catch (_) {}
            showToast(outcome?.message || `${prog.name} yeniden başlatmada tamamlanacak.`, 'success');
            closeOverlay(false);
          } else {
            notifyDataMutated();
            showToast(outcome?.message || `${prog.name} kaldırıldı.`, 'success');
            closeOverlay(false);
            if (isAutoLeftoverScanEnabled()) openLeftoversModal(prog);
          }
        } catch (err) {
          if (!isClosed) showToast(err.message || 'Zorla kaldırma başarısız.', 'error');
        } finally {
          busyTargetIds.delete(rowKey);
          if (!isClosed) renderTargets();
        }
      });
    });

    listEl.querySelectorAll('[data-hunter-delete]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-hunter-delete'));
        const item = targetsList[idx];
        if (!item || item.risk === 'locked' || isSharedLauncherOrHostTarget(item)) return;
        const path = item?.shortcutPath || item?.executablePath;
        if (!path) return;
        const rowKey = getTargetRowKey(item, idx);
        if (busyTargetIds.has(rowKey)) return;
        busyTargetIds.add(rowKey);
        renderTargets();
        try {
          await api.deletePath(path);
          if (isClosed) return;
          targetsList = targetsList.filter((_, i) => i !== idx);
          notifyDataMutated();
          showToast('Geri Dönüşüm Kutusuna taşındı.', 'success');
        } catch (err) {
          if (!isClosed) showToast(err.message || 'Silme başarısız.', 'error');
        } finally {
          busyTargetIds.delete(rowKey);
          if (!isClosed) renderTargets();
        }
      });
    });

    listEl.querySelectorAll('[data-hunter-stop]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-hunter-stop'));
        const item = targetsList[idx];
        if (!item?.pid) return;
        const rowKey = getTargetRowKey(item, idx);
        if (busyTargetIds.has(rowKey)) return;
        busyTargetIds.add(rowKey);
        renderTargets();
        try {
          await api.hunterStopProcess(item.pid);
          if (isClosed) return;
          targetsList = targetsList.filter((_, i) => i !== idx);
          showToast(`${item.processName || item.title} durduruldu.`, 'success');
        } catch (err) {
          if (!isClosed) showToast(err.message || 'İşlem durdurulamadı.', 'error');
        } finally {
          busyTargetIds.delete(rowKey);
          if (!isClosed) renderTargets();
        }
      });
    });
  };

  root.innerHTML = `
    <div id="hunter-backdrop" class="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-md p-xl">
      <div id="hunter-dialog" role="dialog" aria-modal="true" aria-label="Avcı Modu" class="sw-glass sw-enter w-full max-w-[700px] max-h-[calc(100vh-48px)] overflow-y-auto rounded-lg p-xl flex flex-col gap-lg">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-md">
            <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
              ${icons.crosshair('w-5 h-5')}
            </div>
            <div class="flex flex-col">
              <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Avcı Modu</span>
              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Açık pencere, masaüstü ikonu veya kısayol (.lnk) seçin</span>
            </div>
          </div>
          <button id="hunter-close" type="button" aria-label="Kapat" class="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">
            ${icons.close('w-5 h-5')}
          </button>
        </div>

        <div id="hunter-targets" class="flex flex-col gap-sm max-h-[340px] overflow-y-auto">
          <div class="py-lg text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Açık pencereler yükleniyor...</div>
        </div>

        <div class="flex items-center justify-between gap-sm">
          <button id="hunter-refresh-btn" type="button" class="px-md py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:opacity-90">Yenile</button>
          <button id="hunter-pick-btn" type="button" class="px-lg py-sm rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg hover:opacity-90">Ekrandan Hedef Seç</button>
        </div>
      </div>
    </div>
  `;

  const dialog = document.getElementById('hunter-dialog');
  if (typeof shell.registerModal === 'function') {
    try {
      shell.registerModal({
        id: 'hunter-modal',
        containerEl: dialog,
        getContainerEl: () => document.getElementById('hunter-dialog'),
        onClose: () => closeOverlay(true),
      });
      registeredInStack = true;
    } catch (_) {
      registeredInStack = false;
    }
  }
  if (!registeredInStack) {
    document.addEventListener('keydown', onKeyDown);
  }

  document.getElementById('hunter-close')?.addEventListener('click', () => closeOverlay(true));
  document.getElementById('hunter-backdrop')?.addEventListener('click', (e) => {
    if (e.target.id === 'hunter-backdrop') closeOverlay(true);
  });

  if (dialog) {
    const focusables = getFocusableElements(dialog);
    if (focusables.length > 0) focusables[0].focus();
  }

  const loadTargets = () => {
    if (isLoadingTargets || isClosed) return;
    const mySeq = ++loadSeq;
    isLoadingTargets = true;
    syncRefreshButton();

    Promise.all([
      api.hunterTargets(),
      api.getPrograms().catch(() => null),
    ]).then(([res, progSnap]) => {
      if (isClosed || mySeq !== loadSeq) return;
      targetsList = Array.isArray(res) ? res : (res?.targets || []);
      if (progSnap) {
        installedPrograms = [
          ...(progSnap.desktop || []),
          ...(progSnap.uwp || []),
        ];
      }
      renderTargets();
    }).catch(() => {
      if (isClosed || mySeq !== loadSeq) return;
      const listEl = document.getElementById('hunter-targets');
      if (listEl) listEl.innerHTML = `<div class="py-lg text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Pencere listesi alınamadı.</div>`;
    }).finally(() => {
      if (mySeq === loadSeq) {
        isLoadingTargets = false;
        if (!isClosed) syncRefreshButton();
      }
    });
  };

  document.getElementById('hunter-refresh-btn')?.addEventListener('click', loadTargets);

  document.getElementById('hunter-pick-btn')?.addEventListener('click', async (ev) => {
    if (isPicking || isClosed) return;
    isPicking = true;
    const pickBtn = ev.currentTarget;
    if (pickBtn) pickBtn.disabled = true;
    try {
      const res = await api.hunterPickWindow();
      if (isClosed) return;
      if (res?.target) {
        targetsList = [res.target, ...targetsList.filter((t) => t.id !== res.target.id)];
        renderTargets();
        showToast(`Seçildi: ${res.target.title || res.target.processName}`, 'success');
      } else if (res?.desktopShellDetected) {
        showToast('Boş masaüstü alanı seçildi. Bir pencere veya kısayol üzerine tıklayın.');
      } else {
        showToast('Seçim iptal edildi.');
      }
    } catch (err) {
      if (!isClosed) showToast(err.message || 'Hedef seçilemedi.', 'error');
    } finally {
      isPicking = false;
      if (pickBtn && !isClosed) pickBtn.disabled = false;
    }
  });

  loadTargets();
}
