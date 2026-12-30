import { api } from '../api.js';
import { icons } from '../icons.js';
import { registerModal, unregisterModal } from '../shell.js';
import {
  escapeHtml,
  formatBytes,
  formatShortDate,
  notifyDataMutated,
  showToast,
  state,
  subscribe,
} from '../state.js';

let overview = null;
let loading = false;
let creating = false;
let updatingConfig = false;
let restoringBackupId = null;
const deletingBackupIds = new Set();
let loadError = null;
let lastFetchedAt = 0;
let fetchSeq = 0;
let closePreviewModalFn = null;

function getActiveRoot(container) {
  if (container && container.isConnected) return container;
  return document.getElementById('view-root');
}

subscribe((event) => {
  if (event === 'data-mutated') {
    overview = null;
    lastFetchedAt = 0;
    loadError = null;
    loading = false;
    fetchSeq += 1;
    if (state.activeView === 'backup') {
      const root = document.getElementById('view-root');
      if (root) renderBackup(root);
    }
  } else if (event === 'navigate' && state.activeView !== 'backup') {
    if (closePreviewModalFn) closePreviewModalFn();
  }
});

async function previewBackupSafe(id) {
  if (typeof api.previewBackup === 'function') {
    return api.previewBackup(id);
  }
  const res = await fetch(`/api/backups/${encodeURIComponent(id)}/preview`, {
    headers: { 'Content-Type': 'application/json' },
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload?.error === 'string' ? payload.error : `HTTP ${res.status}`);
  }
  return payload;
}

async function deleteBackupSafe(id) {
  if (typeof api.deleteBackup === 'function') {
    return api.deleteBackup(id);
  }
  const res = await fetch(`/api/backups/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload?.error === 'string' ? payload.error : `HTTP ${res.status}`);
  }
  return payload;
}

function openRestorePreviewModal(snapshot, container) {
  const root = document.getElementById('modal-root');
  if (!root || !snapshot) return;
  if (closePreviewModalFn) closePreviewModalFn();

  const MODAL_ID = 'backup-restore-preview-modal';
  const isPlan = snapshot.kind === 'registry_plan';
  let closed = false;
  let loadingKeys = !isPlan;
  let keys = [];
  let truncated = false;
  let totalKeys = 0;
  let previewErr = '';
  let confirming = false;

  const close = () => {
    if (closed) return;
    closed = true;
    closePreviewModalFn = null;
    unregisterModal(MODAL_ID, { restoreFocus: true });
    root.innerHTML = '';
  };

  closePreviewModalFn = close;

  const renderModal = () => {
    if (closed) return;
    const hadFocus = root.contains(document.activeElement);
    const keysHtml = loadingKeys
      ? `<div class="py-lg text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Etkilenecek kayıt defteri anahtarları inceleniyor...</div>`
      : previewErr
        ? `<div class="p-md rounded-md bg-warning-container text-on-warning-container font-body text-body-sm">Anahtar önizlemesi alınamadı (${escapeHtml(previewErr)}). Devam ederseniz seçili .reg dosyası yine de geri yüklenecektir.</div>`
        : keys.length === 0
          ? `<div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Dosyada listelenecek kayıt defteri anahtarı başlığı bulunamadı.</div>`
          : `<div class="max-h-[42vh] overflow-y-auto p-md rounded-md bg-light-surface-container dark:bg-dark-surface-container-lowest flex flex-col gap-xs">
               ${keys.map((k) => `<span class="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface break-all">${escapeHtml(k)}</span>`).join('')}
             </div>`;

    root.innerHTML = `
      <div id="bkp-preview-backdrop" class="fixed inset-0 z-50 flex items-center justify-center p-lg bg-black/55 backdrop-blur-sm">
        <div role="dialog" aria-modal="true" aria-labelledby="bkp-preview-title" class="sw-glass sw-enter w-full max-w-[672px] max-h-[calc(100vh-48px)] overflow-y-auto rounded-lg p-xl flex flex-col gap-md">
          <div class="flex items-center justify-between gap-md">
            <div class="flex flex-col min-w-0">
              <h3 id="bkp-preview-title" class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Kayıt Defteri Geri Yükleme Onayı</h3>
              <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate">${escapeHtml(snapshot.name)} • ${formatShortDate(snapshot.createdAt)} • ${formatBytes(snapshot.sizeBytes)}</span>
            </div>
            <button id="bkp-preview-close-x" type="button" ${confirming ? 'disabled' : ''} aria-label="Kapat" class="p-xs rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface">
              ${icons.close('w-4 h-4')}
            </button>
          </div>

          <p class="font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">
            ${isPlan
              ? 'Seçili plandaki kayıt defteri öğeleri geri yüklenecek.'
              : keys.length > 0 && truncated
                ? (totalKeys > keys.length
                  ? `Bu yedek toplam <strong>${totalKeys}</strong> kayıt defteri anahtarını sisteme geri yükleyecek (önizlemede ilk <strong>${keys.length}</strong> anahtar gösteriliyor):`
                  : `Bu yedek <strong>${keys.length}+</strong> kayıt defteri anahtarını sisteme geri yükleyecek (önizleme ilk <strong>${keys.length}</strong> anahtarla sınırlıdır):`)
                : keys.length > 0
                  ? `Bu yedek aşağıdaki <strong>${keys.length}</strong> kayıt defteri anahtarını sisteme geri yükleyecek:`
                  : 'Seçili .reg kayıt defteri yedeği sisteme geri yüklenecek.'}
          </p>

          ${isPlan ? '' : keysHtml}
          ${!isPlan && keys.length > 0 && truncated ? `<div class="p-md rounded-md bg-warning-container text-on-warning-container font-body text-body-sm">Önizleme ilk ${keys.length} anahtarla sınırlıdır. Geri yükleme işlemi yedekteki tüm ${totalKeys > keys.length ? `${totalKeys} anahtarı` : 'anahtarları'} kapsar.</div>` : ''}

          <div class="flex items-center justify-end gap-sm pt-xs">
            <button id="bkp-preview-cancel" type="button" autofocus ${confirming ? 'disabled' : ''} class="px-lg py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg ${confirming ? 'opacity-50' : ''}">İptal</button>
            <button id="bkp-confirm-restore-btn" type="button" ${confirming ? 'disabled' : ''} class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-lg ${confirming ? 'opacity-60' : ''}">${confirming ? 'Geri Yükleniyor...' : 'Onayla ve Geri Yükle'}</button>
          </div>
        </div>
      </div>
    `;

    document.getElementById('bkp-preview-backdrop')?.addEventListener('click', (e) => {
      if (e.target?.id === 'bkp-preview-backdrop' && !confirming) close();
    });
    document.getElementById('bkp-preview-close-x')?.addEventListener('click', () => {
      if (!confirming) close();
    });
    document.getElementById('bkp-preview-cancel')?.addEventListener('click', () => {
      if (!confirming) close();
    });
    document.getElementById('bkp-confirm-restore-btn')?.addEventListener('click', async () => {
      if (confirming || restoringBackupId !== null) return;
      confirming = true;
      restoringBackupId = snapshot.id;
      renderModal();
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'backup' && activeRoot) renderBackup(activeRoot);
      try {
        if (isPlan) {
          const jobId = `rst-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
          const res = await api.restoreRegistryBackup(snapshot.backupId || snapshot.id, jobId);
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
            confirming = false;
            renderModal();
            return;
          }
          if (failedCount > 0) {
            showToast(`Kayıt defteri kısmen geri yüklendi (${restoredCount} başarılı, ${failedCount} başarısız).`, 'info');
          } else if (results.length === 0) {
            showToast('Geri yüklenecek kayıt defteri öğesi bulunamadı.', 'info');
          } else {
            showToast(`Kayıt defteri planı geri yükleme tamamlandı (${restoredCount} öğe).`, 'success');
          }
        } else {
          await api.restoreBackup(snapshot.id);
          showToast('Yedek başarıyla geri yüklendi.', 'success');
        }
        close();
      } catch (err) {
        showToast(err?.message || 'Geri yükleme başarısız.', 'error');
        confirming = false;
        renderModal();
      } finally {
        restoringBackupId = null;
        const afterRoot = getActiveRoot(container);
        if (state.activeView === 'backup' && afterRoot) renderBackup(afterRoot);
      }
    });
    if (hadFocus) {
      document.getElementById('bkp-preview-cancel')?.focus();
    }
  };

  renderModal();
  registerModal({
    id: MODAL_ID,
    getContainerEl: () => root.querySelector('[role="dialog"]'),
    canClose: () => !confirming,
    onClose: close,
  });
  if (isPlan) return;
  previewBackupSafe(snapshot.id)
    .then((res) => {
      if (closed) return;
      keys = Array.isArray(res?.keys)
        ? res.keys
        : Array.isArray(res?.previewKeys)
          ? res.previewKeys
          : Array.isArray(res)
            ? res
            : [];
      truncated = Boolean(res?.truncated);
      totalKeys = Number.isFinite(Number(res?.totalKeys)) && Number(res.totalKeys) > 0
        ? Number(res.totalKeys)
        : keys.length;
    })
    .catch((err) => {
      if (closed) return;
      previewErr = err?.message || 'Önizleme desteklenmiyor';
    })
    .finally(() => {
      if (!closed) {
        loadingKeys = false;
        renderModal();
      }
    });
}

export function renderBackup(container) {
  const snapshots = overview?.snapshots || [];
  const backupDir = overview?.backupDir || '%APPDATA%\\SweeperWin\\Backups\\';
  const usedBytes = overview?.usedBytes ?? 0;
  const quotaBytes = overview?.quotaBytes ?? 5 * 1024 * 1024 * 1024;
  const quotaPct = Math.min(100, Math.round((usedBytes / Math.max(quotaBytes, 1)) * 100));
  const lastBackup = overview?.lastBackupAt ? formatShortDate(overview.lastBackupAt) : 'Henüz yok';
  const hasConfig = Boolean(overview && overview.config);
  const preClean = hasConfig ? Boolean(overview.config.preCleanRegistryBackup) : null;
  const autoRp = hasConfig ? Boolean(overview.config.autoRestorePoint) : null;
  const configDisabled = updatingConfig || !hasConfig;
  const toggleLabel = (val) => (val === null ? (loading ? '...' : 'Bilinmiyor') : (val ? 'Açık' : 'Kapalı'));

  const toggleCls = (on) =>
    on === true
      ? 'px-sm py-xs rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm'
      : 'px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant font-label text-label-sm';

  const rowsHtml =
    snapshots.length === 0
      ? `<tr><td colspan="4" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">${loading ? 'Yedekler yükleniyor...' : (loadError && !overview ? 'Yedekleme verileri yüklenemedi.' : 'Henüz oluşturulmuş bir yedek yok.')}</td></tr>`
      : snapshots.map((s) => {
          const isSystem = s.kind === 'system' || s.restorable === false;
          const missingFile = s.fileExists === false && !isSystem;
          const canRestore = !isSystem && !missingFile;
          const isRestoring = restoringBackupId === s.id;
          const isDeleting = deletingBackupIds.has(s.id);
          const rowBusy = isRestoring || isDeleting;

          return `
            <tr class="hover:bg-light-surface-container/50 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change">
              <td class="px-lg py-md">
                <div class="flex flex-col gap-0.5">
                  <div class="flex items-center gap-xs flex-wrap">
                    <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(s.name)}</span>
                    ${missingFile ? `<span class="px-xs py-0.5 rounded-full bg-light-error-container text-light-on-error-container dark:bg-dark-error-container dark:text-dark-on-error-container font-label text-label-sm">Dosya Eksik</span>` : ''}
                    ${isSystem ? `<span class="px-xs py-0.5 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant font-label text-label-sm">Sistem Geri Yükleme</span>` : ''}
                  </div>
                  ${isSystem ? `<span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Windows Sistem Geri Yükleme (rstrui.exe) üzerinden yönetilir.</span>` : ''}
                  ${s.restorePointCreated === false && s.restorePointMessage ? `<span class="font-body text-body-sm text-warning">${escapeHtml(s.restorePointMessage)}</span>` : ''}
                </div>
              </td>
              <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant whitespace-nowrap">${formatShortDate(s.createdAt)}</span></td>
              <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant whitespace-nowrap">${formatBytes(s.sizeBytes)}</span></td>
              <td class="px-lg py-md text-right">
                <div class="inline-flex items-center justify-end gap-xs">
                  <button type="button" data-bkp-restore="${escapeHtml(s.id)}" ${!canRestore || rowBusy || restoringBackupId !== null ? 'disabled' : ''} title="${missingFile ? 'Yedek .reg dosyası diskte bulunamadı' : isSystem ? 'rstrui.exe üzerinden geri yüklenebilir' : 'Anahtarları önizle ve geri yükle'}" class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change ${!canRestore || rowBusy || restoringBackupId !== null ? 'opacity-50' : ''}">${isRestoring ? 'Yükleniyor...' : 'Geri Yükle'}</button>
                  <button type="button" data-bkp-del="${escapeHtml(s.id)}" ${rowBusy ? 'disabled' : ''} aria-label="Yedeği sil" class="px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-destructive font-label text-label-sm hover:opacity-85 transition-opacity duration-state-change ${rowBusy ? 'opacity-50' : ''}">${isDeleting ? '...' : 'Sil'}</button>
                </div>
              </td>
            </tr>
          `;
        }).join('');

  const errorBannerHtml = loadError
    ? `
      <section class="sw-glass rounded-lg p-lg flex items-center justify-between gap-md flex-wrap border border-destructive/30">
        <div class="flex flex-col min-w-0">
          <span class="font-title text-title-md text-destructive">Yedekleme listesi yüklenemedi</span>
          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant break-words">${escapeHtml(loadError)}</span>
        </div>
        <button id="btn-backup-retry" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm shrink-0">Tekrar Dene</button>
      </section>
    `
    : '';

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      ${errorBannerHtml}

      <!-- Top 2-Column Vault Stage -->
      <section class="w-full grid grid-cols-12 gap-lg items-stretch">
        <div class="col-span-12 xl:col-span-5 sw-glass relative overflow-hidden p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="sw-halo absolute inset-0 pointer-events-none"></div>
          <div class="relative z-10 flex items-center gap-md">
            <div class="w-11 h-11 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
              ${icons.backup('w-5 h-5')}
            </div>
            <div class="flex flex-col min-w-0">
              <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Son Geri Yükleme Noktası</span>
              <span class="font-headline text-headline-md tabular-nums text-light-on-surface dark:text-dark-on-surface truncate">${lastBackup}</span>
            </div>
          </div>

          <div class="relative z-10 flex items-center gap-xs">
            <span title="${escapeHtml(backupDir)}" class="flex-1 min-w-0 font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 truncate">${escapeHtml(backupDir)}</span>
            <button id="btn-open-backups-dir" type="button" class="px-md py-sm rounded-md bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:opacity-85 shrink-0">Klasörü Aç</button>
          </div>

          <button id="btn-create-backup" type="button" ${creating ? 'disabled' : ''} class="relative z-10 w-full inline-flex items-center justify-center gap-sm px-xl py-md rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary hover:opacity-90 transition-opacity duration-state-change ${creating ? 'opacity-60' : ''}">
            ${icons.plus('w-4 h-4')}
            <span class="font-label text-label-lg">${creating ? 'Oluşturuluyor...' : 'Yeni Yedek Oluştur'}</span>
          </button>
        </div>

        <div class="col-span-12 xl:col-span-7 sw-glass p-xl rounded-lg flex flex-col justify-between gap-md">
          <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Otomatik Koruma</span>

          <div class="flex flex-col gap-sm">
            <div class="flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60">
              <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Temizlik öncesi kayıt defteri yedeği</span>
              <button type="button" id="toggle-pre-reg" ${configDisabled ? 'disabled' : ''} class="${toggleCls(preClean)} ${configDisabled ? 'opacity-50' : ''} shrink-0">${toggleLabel(preClean)}</button>
            </div>
            <div class="flex items-center justify-between gap-md px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60">
              <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface">Sistem geri yükleme noktası oluştur</span>
              <button type="button" id="toggle-auto-rp" ${configDisabled ? 'disabled' : ''} class="${toggleCls(autoRp)} ${configDisabled ? 'opacity-50' : ''} shrink-0">${toggleLabel(autoRp)}</button>
            </div>
          </div>

          <div class="flex flex-col gap-xs">
            <div class="flex items-center justify-between">
              <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Yedekleme Alanı</span>
              <span class="font-mono text-mono-sm tabular-nums text-light-on-surface dark:text-dark-on-surface">${formatBytes(usedBytes)} / ${formatBytes(quotaBytes)}</span>
            </div>
            <div class="w-full h-2 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high overflow-hidden">
              <div class="h-full rounded-full bg-light-primary dark:bg-dark-primary transition-all duration-300" style="width:${quotaPct}%"></div>
            </div>
          </div>
        </div>
      </section>

      <!-- Restore Points Table -->
      <section class="w-full flex flex-col gap-md">
        <div class="flex items-center justify-between px-xs">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Geri Yükleme Noktaları</h2>
          <span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">${snapshots.length} yedek</span>
        </div>

        <div class="sw-glass w-full rounded-lg overflow-hidden">
          <div class="overflow-x-auto max-h-[calc(100vh-430px)] min-h-[140px] overflow-y-auto">
            <table class="w-full text-left border-collapse">
              <thead class="sticky top-0 bg-light-surface/95 dark:bg-dark-surface-container-low/95 backdrop-blur-md z-10">
                <tr class="border-b border-light-outline-variant/60 dark:border-dark-outline-variant/80">
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Yedek Adı</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Tarih</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Boyut</th>
                  <th scope="col" class="px-lg py-md text-right font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">İşlem</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-light-outline-variant/40 dark:divide-dark-outline-variant/60">
                ${rowsHtml}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  `;

  document.getElementById('btn-backup-retry')?.addEventListener('click', () => {
    loadError = null;
    overview = null;
    lastFetchedAt = 0;
    const activeRoot = getActiveRoot(container);
    if (activeRoot) renderBackup(activeRoot);
  });

  document.getElementById('btn-open-backups-dir')?.addEventListener('click', () => {
    api.openBackupsDir().catch((err) => {
      showToast(err?.message || 'Yedek klasörü açılamadı.', 'error');
    });
  });

  document.getElementById('btn-create-backup')?.addEventListener('click', async () => {
    if (creating) return;
    creating = true;
    renderBackup(container);
    try {
      const res = await api.createBackup('Manuel Sistem Yedeği', 'registry');
      notifyDataMutated();
      overview = res.overview;
      lastFetchedAt = Date.now();
      loadError = null;
      if (res?.snapshot?.restorePointCreated === false && res?.snapshot?.restorePointMessage) {
        showToast(`Yedek oluşturuldu. Uyarı: ${res.snapshot.restorePointMessage}`, 'info');
      } else {
        showToast('Yedek oluşturuldu.', 'success');
      }
    } catch (err) {
      showToast(err?.message || 'Yedek oluşturulamadı.', 'error');
    } finally {
      creating = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'backup' && activeRoot) renderBackup(activeRoot);
    }
  });

  document.getElementById('toggle-pre-reg')?.addEventListener('click', async () => {
    if (updatingConfig || !hasConfig) return;
    updatingConfig = true;
    renderBackup(container);
    try {
      const cfg = await api.updateBackupConfig({ preCleanRegistryBackup: !preClean });
      const prevOv = overview;
      notifyDataMutated();
      if (prevOv) {
        overview = { ...prevOv, config: cfg };
        lastFetchedAt = Date.now();
      }
    } catch (err) {
      showToast(err?.message || 'Ayar kaydedilemedi.', 'error');
    } finally {
      updatingConfig = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'backup' && activeRoot) renderBackup(activeRoot);
    }
  });

  document.getElementById('toggle-auto-rp')?.addEventListener('click', async () => {
    if (updatingConfig || !hasConfig) return;
    updatingConfig = true;
    renderBackup(container);
    try {
      const cfg = await api.updateBackupConfig({ autoRestorePoint: !autoRp });
      const prevOv = overview;
      notifyDataMutated();
      if (prevOv) {
        overview = { ...prevOv, config: cfg };
        lastFetchedAt = Date.now();
      }
    } catch (err) {
      showToast(err?.message || 'Ayar kaydedilemedi.', 'error');
    } finally {
      updatingConfig = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'backup' && activeRoot) renderBackup(activeRoot);
    }
  });

  container.querySelectorAll('[data-bkp-restore]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-bkp-restore');
      if (!id || restoringBackupId !== null || deletingBackupIds.has(id)) return;
      const snap = snapshots.find((item) => item.id === id);
      if (!snap || snap.restorable === false || (snap.fileExists === false && snap.kind !== 'system')) return;
      openRestorePreviewModal(snap, container);
    });
  });

  container.querySelectorAll('[data-bkp-del]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-bkp-del');
      if (!id || deletingBackupIds.has(id) || restoringBackupId === id) return;
      const snap = snapshots.find((item) => item.id === id);
      if (!window.confirm(`"${snap?.name || id}" yedeği kalıcı olarak silinsin mi?`)) return;
      deletingBackupIds.add(id);
      renderBackup(container);
      try {
        const res = await deleteBackupSafe(id);
        notifyDataMutated();
        if (res?.overview) {
          overview = res.overview;
          lastFetchedAt = Date.now();
        } else {
          overview = await api.getBackups().catch(() => null);
          if (overview) lastFetchedAt = Date.now();
        }
        showToast('Yedek silindi.', 'success');
      } catch (err) {
        showToast(err?.message || 'Yedek silinemedi.', 'error');
      } finally {
        deletingBackupIds.delete(id);
        const activeRoot = getActiveRoot(container);
        if (state.activeView === 'backup' && activeRoot) renderBackup(activeRoot);
      }
    });
  });

  if (!loading && !loadError && (!overview || Date.now() - lastFetchedAt > 10_000)) {
    loading = true;
    const mySeq = ++fetchSeq;
    api.getBackups()
      .then((res) => {
        if (mySeq !== fetchSeq) return;
        overview = res;
        lastFetchedAt = Date.now();
        loadError = null;
      })
      .catch((err) => {
        if (mySeq === fetchSeq) {
          const msg = err?.message || 'Yedek listesi yüklenemedi.';
          loadError = msg;
          showToast(msg, 'error');
        }
      })
      .finally(() => {
        if (mySeq === fetchSeq) {
          loading = false;
          const activeRoot = getActiveRoot(container);
          if (state.activeView === 'backup' && activeRoot) renderBackup(activeRoot);
        }
      });
  }
}
