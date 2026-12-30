import { api, isTauri } from '../api.js';
import { icons } from '../icons.js';
import { escapeHtml, formatBytes, notifyDataMutated, showToast, state } from '../state.js';

const ALGO_META = {
  zero_1pass: {
    title: 'Hızlı Sıfırlama',
    subtitle: '1 geçişli (0x00)',
    passes: ['Sıfırlar (0x00)'],
  },
  random_1pass: {
    title: 'CSPRNG Rastgele',
    subtitle: '1 geçişli rastgele',
    passes: ['CSPRNG Rastgele Veri'],
  },
  dod_3pass: {
    title: 'DoD 5220.22-M',
    subtitle: '3 geçişli üzerine yazma',
    passes: ['Sıfırlar (0x00)', 'Tamamlayıcı (0xFF)', 'CSPRNG + Bayt Yazım Kontrolü'],
  },
  dod_7pass: {
    title: 'DoD 5220.22-M ECE',
    subtitle: '7 geçişli askeri seviye',
    passes: [
      'Sabit Desen (0x00)',
      'Tamamlayıcı (0xFF)',
      'CSPRNG Rastgele',
      'Alternatif Desen (0x96)',
      'Sıfırlar (0x00)',
      'Tamamlayıcı (0xFF)',
      'CSPRNG + Bayt Yazım Kontrolü',
    ],
  },
};

let isShredding = false;
let isPicking = false;
let selectedAlgo = 'dod_3pass';
const removingRelPaths = new Set();
let lastFailureByPath = new Map();

function getShredFailureKey(entry) {
  return entry?.displayPath || entry?.fileName || '';
}

function getActiveRoot(container) {
  if (container && container.isConnected) return container;
  return document.getElementById('view-root');
}

export function renderShredder(container) {
  const queue = state.shredQueue || [];
  const totalBytes = queue.reduce((acc, item) => acc + (Number(item.sizeBytes) || 0), 0);
  const algo = ALGO_META[selectedAlgo] || ALGO_META.dod_3pass;
  const isRemovingAny = removingRelPaths.size > 0;
  const controlsLocked = isShredding || isPicking || isRemovingAny;
  const shredDisabled = queue.length === 0 || isShredding || isPicking || isRemovingAny;

  const algoPill = (id, label) => {
    const active = selectedAlgo === id;
    return `<button type="button" data-shred-algo="${id}" ${isShredding ? 'disabled' : ''} class="px-sm py-xs rounded-full font-label text-label-sm ${active ? 'bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary' : 'text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface'} ${isShredding ? 'opacity-60' : ''} transition-colors duration-state-change whitespace-nowrap">${label}</button>`;
  };

  const passGridCls =
    algo.passes.length === 1
      ? 'grid-cols-1'
      : algo.passes.length <= 3
        ? 'grid-cols-1 sm:grid-cols-3'
        : 'grid-cols-1 sm:grid-cols-2';

  const rowsHtml =
    queue.length === 0
      ? `<tr><td colspan="4" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Parçalama kuyruğu boş</td></tr>`
      : queue.map((item) => {
          const failureMsg = lastFailureByPath.get(getShredFailureKey(item)) || null;
          const isRemovingThis = removingRelPaths.has(item.relativePath);
          const rmDisabled = isShredding || isRemovingThis;
          const statusBadge = failureMsg
            ? `<span title="${escapeHtml(failureMsg)}" class="inline-block max-w-[260px] truncate px-sm py-xs rounded-full bg-light-error-container text-light-on-error-container dark:bg-dark-error-container dark:text-dark-on-error-container font-label text-label-sm">Başarısız: ${escapeHtml(failureMsg)}</span>`
            : `<span class="px-sm py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">Hazır</span>`;

          return `
            <tr class="hover:bg-light-surface-container/50 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change">
              <td class="px-lg py-md">
                <div class="flex items-center gap-sm">
                  ${item.isDir ? `<span class="px-xs py-0.5 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm shrink-0">Klasör${item.itemCount ? ` • ${item.itemCount}` : ''}</span>` : ''}
                  <span class="font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface break-all">${escapeHtml(item.displayPath || item.fileName)}</span>
                </div>
              </td>
              <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant whitespace-nowrap">${formatBytes(item.sizeBytes)}</span></td>
              <td class="px-lg py-md">${statusBadge}</td>
              <td class="px-lg py-md text-right">
                <button type="button" data-shred-rm="${escapeHtml(item.relativePath)}" ${rmDisabled ? 'disabled' : ''} aria-label="Kuyruktan çıkar" class="p-xs rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-destructive ${rmDisabled ? 'opacity-40' : ''}">
                  ${icons.close('w-4 h-4 inline')}
                </button>
              </td>
            </tr>
          `;
        }).join('');

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      <!-- Top 2-Column Vault Stage -->
      <section class="w-full grid grid-cols-12 gap-lg items-stretch">
        <!-- Left: File / Folder Picker Portal -->
        <div id="shred-drop-zone" class="col-span-12 xl:col-span-5 sw-glass relative overflow-hidden p-xl rounded-lg flex flex-col items-center justify-center text-center gap-md">
          <div class="sw-halo absolute inset-0 pointer-events-none"></div>
          <div class="relative z-10 w-24 h-24 rounded-full bg-light-primary/8 dark:bg-dark-primary/10 flex items-center justify-center">
            <div class="w-16 h-16 rounded-full bg-light-primary/15 dark:bg-dark-primary/18 flex items-center justify-center text-light-primary dark:text-dark-primary">
              ${icons.fileUpload('w-7 h-7')}
            </div>
          </div>
          <span class="relative z-10 font-title text-title-md text-light-on-surface dark:text-dark-on-surface">Parçalanacak dosya veya klasörleri seçin</span>
          <p class="relative z-10 w-full max-w-[42ch] text-center font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Uygulama yönetici olarak çalıştığı için Windows Gezgini’nden sürükleyip bırakamazsınız. Dosya Seç veya Klasör Seç düğmesini kullanın.</p>
          <div class="relative z-10 flex items-center gap-sm flex-wrap justify-center">
            <button id="btn-pick-shred" type="button" ${controlsLocked ? 'disabled' : ''} class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change ${controlsLocked ? 'opacity-50' : ''}">Dosya Seç</button>
            <button id="btn-pick-shred-folder" type="button" ${controlsLocked ? 'disabled' : ''} class="px-lg py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change ${controlsLocked ? 'opacity-50' : ''}">Klasör Seç</button>
            <button id="btn-open-shred-dir" type="button" ${isShredding ? 'disabled' : ''} title="Kuyruk klasörünü aç" aria-label="Kuyruk klasörünü aç" class="p-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change ${isShredding ? 'opacity-50' : ''}">${icons.folder('w-4 h-4')}</button>
          </div>
        </div>

        <!-- Right: Wipe Protocol -->
        <div class="col-span-12 xl:col-span-7 sw-glass p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="flex items-center justify-between gap-md flex-wrap">
            <div class="flex items-center gap-md">
              <div class="w-10 h-10 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
                ${icons.shredder('w-5 h-5')}
              </div>
              <div class="flex flex-col">
                <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(algo.title)}</span>
                <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(algo.subtitle)}</span>
              </div>
            </div>
            <div class="flex items-center gap-xs bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 p-xs rounded-full overflow-x-auto max-w-full">
              ${algoPill('zero_1pass', '1x')}
              ${algoPill('random_1pass', 'CSPRNG')}
              ${algoPill('dod_3pass', 'DoD 3x')}
              ${algoPill('dod_7pass', 'DoD 7x')}
            </div>
          </div>

          <div class="flex flex-col gap-sm">
            <div class="grid ${passGridCls} gap-sm">
              ${algo.passes.map((label, idx) => `
                <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center gap-sm">
                  <span class="w-6 h-6 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-mono text-mono-sm flex items-center justify-center shrink-0">${idx + 1}</span>
                  <span class="font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">${escapeHtml(label)}</span>
                </div>
              `).join('')}
            </div>
            <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Not: SSD/NVMe disklerde aşınma dengeleme (wear-leveling) ve TRIM nedeniyle çoklu üzerine yazma tüm fiziksel bellek hücrelerinin silinmesini garanti etmez.</p>
          </div>

          <button id="btn-shred-now" type="button" ${shredDisabled ? 'disabled' : ''} class="w-full inline-flex items-center justify-center gap-sm px-xl py-md rounded-full bg-destructive text-on-destructive hover:opacity-90 transition-opacity duration-state-change ${shredDisabled ? 'opacity-50' : ''}">
            ${icons.trashFull('w-4 h-4')}
            <span class="font-label text-label-lg">${isShredding ? 'Parçalanıyor...' : (isRemovingAny ? 'Kuyruk güncelleniyor...' : `Kalıcı Olarak Parçala (${queue.length})`)}</span>
          </button>
        </div>
      </section>

      <!-- Bottom: Full-Width Queue -->
      <section class="w-full flex flex-col gap-md">
        <div class="flex items-center justify-between px-xs">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Parçalama Kuyruğu</h2>
          <span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">${queue.length} öğe • ${formatBytes(totalBytes)}</span>
        </div>

        <div class="sw-glass w-full rounded-lg overflow-hidden">
          <div class="overflow-x-auto max-h-[calc(100vh-420px)] min-h-[140px] overflow-y-auto">
            <table class="w-full text-left border-collapse">
              <thead class="sticky top-0 bg-light-surface/95 dark:bg-dark-surface-container-low/95 backdrop-blur-md z-10">
                <tr class="border-b border-light-outline-variant/60 dark:border-dark-outline-variant/80">
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Dosya Yolu</th>
                  <th scope="col" class="min-w-[96px] px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Boyut</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Durum</th>
                  <th scope="col" class="px-lg py-md text-right font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Çıkar</th>
                </tr>
              </thead>
              <tbody data-shred-queue class="divide-y divide-light-outline-variant/40 dark:divide-dark-outline-variant/60">
                ${rowsHtml}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  `;

  const reportPickOutcome = (res) => {
    if (!res) return;
    const added = typeof res.addedCount === 'number' ? res.addedCount : null;
    const selected = typeof res.selectedCount === 'number' ? res.selectedCount : null;
    if (added === 0) {
      showToast('Seçilen öğeler korumalı, sembolik bağ veya zaten kuyrukta olduğu için eklenemedi.', 'info');
    } else if (added !== null && selected !== null && added < selected) {
      const skipped = selected - added;
      showToast(`${added} öğe eklendi, ${skipped} öğe koruma/yinelenme nedeniyle atlandı.`, 'info');
    }
  };

  document.getElementById('btn-pick-shred')?.addEventListener('click', async () => {
    if (isShredding || isPicking) return;
    isPicking = true;
    renderShredder(container);
    try {
      if (isTauri()) {
        const res = await api.pickShredFilesNative();
        if (res?.files) state.shredQueue = res.files;
        reportPickOutcome(res);
      } else {
        const res = await api.seedShredFile();
        state.shredQueue = res.files;
      }
    } catch (err) {
      showToast(err?.message || 'Dosya seçilemedi.', 'error');
    } finally {
      isPicking = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'shredder' && activeRoot) renderShredder(activeRoot);
    }
  });

  document.getElementById('btn-pick-shred-folder')?.addEventListener('click', async () => {
    if (isShredding || isPicking) return;
    isPicking = true;
    renderShredder(container);
    try {
      if (isTauri()) {
        const res = await api.pickShredFoldersNative();
        if (res?.files) state.shredQueue = res.files;
        reportPickOutcome(res);
      } else {
        showToast('Klasör seçimi masaüstü uygulamasında kullanılabilir.');
      }
    } catch (err) {
      showToast(err?.message || 'Klasör seçilemedi.', 'error');
    } finally {
      isPicking = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'shredder' && activeRoot) renderShredder(activeRoot);
    }
  });

  document.getElementById('btn-open-shred-dir')?.addEventListener('click', () => {
    if (isShredding) return;
    api.openShredFolder().catch((err) => {
      showToast(err?.message || 'Kuyruk klasörü açılamadı.', 'error');
    });
  });

  container.querySelector('[data-shred-queue]')?.addEventListener('click', async (event) => {
    const btn = event.target.closest('[data-shred-rm]');
    if (!btn || btn.disabled) return;
    const rel = btn.getAttribute('data-shred-rm');
    if (!rel || isShredding || removingRelPaths.has(rel)) return;
    const targetItem = queue.find((it) => it.relativePath === rel);
    removingRelPaths.add(rel);
    renderShredder(container);
    try {
      const res = await api.removePickedShredFile(rel);
      const nextFiles = res?.files || [];
      state.shredQueue = nextFiles;
      if (targetItem) {
        lastFailureByPath.delete(getShredFailureKey(targetItem));
      }
      const stillExists = nextFiles.some((it) => it.relativePath === rel);
      if (stillExists && targetItem?.source === 'shred_queue') {
        showToast('Bu dosya ShredQueue klasöründe diskte bulunduğu için kuyruktan çıkarılamaz; klasörü açıp taşıyabilirsiniz.', 'info');
      }
    } catch (err) {
      showToast(err?.message || 'Dosya çıkarılamadı.', 'error');
    } finally {
      removingRelPaths.delete(rel);
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'shredder' && activeRoot) renderShredder(activeRoot);
    }
  });

  container.querySelectorAll('[data-shred-algo]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (isShredding) return;
      selectedAlgo = btn.getAttribute('data-shred-algo') || 'dod_3pass';
      renderShredder(container);
    });
  });

  document.getElementById('btn-shred-now')?.addEventListener('click', async () => {
    const currentQueue = state.shredQueue || [];
    if (currentQueue.length === 0 || isShredding || isPicking || removingRelPaths.size > 0) return;
    const currentBytes = currentQueue.reduce((acc, item) => acc + (Number(item.sizeBytes) || 0), 0);
    const confirmed = window.confirm(
      `${currentQueue.length} öğe (${formatBytes(currentBytes)}) ${algo.title} yöntemiyle KALICI olarak parçalanacak.\n\nBu işlem geri alınamaz. Devam etmek istiyor musunuz?`,
    );
    if (!confirmed) return;
    isShredding = true;
    lastFailureByPath = new Map();
    renderShredder(container);
    try {
      const rels = currentQueue.map((f) => f.relativePath);
      const res = await api.executeShred(rels, selectedAlgo);
      state.shredQueue = res.remainingFiles || [];
      if (state.appState) {
        if (Array.isArray(res.reports)) state.appState.reports = res.reports;
        if (res.backgroundScan !== null && res.backgroundScan !== undefined) {
          state.appState.backgroundScan = res.backgroundScan;
        }
      }
      if (res.scanResult !== null && res.scanResult !== undefined) {
        state.scanResult = res.scanResult;
        state.dashboardScanInvalidated = false;
        if (state.dashboardResult?.offerRescan) {
          state.dashboardResult = null;
        }
      }
      notifyDataMutated();

      const results = Array.isArray(res?.job?.results) ? res.job.results : [];
      const failed = results.filter((r) => !r.success);
      for (const f of failed) {
        const reason = f.error || 'Dosya kilitli veya erişim reddedildi.';
        const key = getShredFailureKey(f);
        if (key) lastFailureByPath.set(key, reason);
      }

      const destroyedCount = Number(res.job?.totalFilesShredded) || 0;
      const destroyedBytes = Number(res.job?.totalBytesDestroyed) || 0;
      if (failed.length > 0 && destroyedCount === 0) {
        showToast(`${failed.length} öğe parçalanamadı: ${failed[0]?.error || 'Dosya kilitli veya erişim reddedildi.'}`, 'error');
      } else if (failed.length > 0) {
        showToast(`${destroyedCount} öğe parçalandı, ${failed.length} öğe başarısız oldu (${failed[0]?.error || 'Hata'}).`, 'info');
      } else {
        showToast(`${destroyedCount} öğe (${formatBytes(destroyedBytes)}) kalıcı olarak parçalandı.`, 'success');
      }
    } catch (err) {
      showToast(err?.message || 'Parçalama başarısız.', 'error');
    } finally {
      isShredding = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'shredder' && activeRoot) renderShredder(activeRoot);
    }
  });
}
