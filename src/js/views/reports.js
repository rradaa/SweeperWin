import { api } from '../api.js';
import {
  escapeHtml,
  formatBytes,
  formatShortDate,
  notifyDataMutated,
  showToast,
  state,
  subscribe,
} from '../state.js';

let period = '7d';
let logFilter = 'all';
let summary = null;
let loading = false;
let exporting = false;
let clearingReports = false;
let loadError = null;
let lastFetchedAt = 0;
let fetchSeq = 0;

function getActiveRoot(container) {
  if (container && container.isConnected) return container;
  return document.getElementById('view-root');
}

subscribe((event) => {
  if (event === 'data-mutated') {
    lastFetchedAt = 0;
    summary = null;
    loadError = null;
    loading = false;
    fetchSeq += 1;
    if (state.activeView === 'reports') {
      const root = document.getElementById('view-root');
      if (root) renderReports(root);
    }
  }
});

async function clearReportsSafe() {
  if (typeof api.clearReports === 'function') {
    return api.clearReports();
  }
  const res = await fetch('/api/reports', {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
  });
  const payload = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof payload?.error === 'string' ? payload.error : `HTTP ${res.status}`);
  }
  return payload;
}

function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function csvCell(val) {
  const s = String(val ?? '');
  return `"${s.replace(/"/g, '""')}"`;
}

async function fetchAllLogsForExport(activePeriod, activeFilter, cachedLogs, cachedTotal) {
  if (cachedTotal <= cachedLogs.length) {
    return cachedLogs;
  }
  const pageSize = 1000;
  const collected = [];
  const seenIds = new Set();
  let offset = 0;
  let totalExpected = cachedTotal;

  while (true) {
    const page = await api.getReportsSummary(activePeriod, {
      kind: activeFilter,
      limit: pageSize,
      offset,
    });
    const pageLogs = Array.isArray(page?.logs) ? page.logs : [];
    if (Number.isFinite(Number(page?.totalLogsCount))) {
      totalExpected = Number(page.totalLogsCount);
    }
    if (pageLogs.length === 0) break;

    for (const item of pageLogs) {
      const id = item?.id;
      if (id != null && id !== '') {
        if (seenIds.has(id)) continue;
        seenIds.add(id);
      }
      collected.push(item);
    }
    offset += pageLogs.length;
    if (collected.length >= totalExpected || pageLogs.length < pageSize) break;
  }

  return collected;
}

export function renderReports(container) {
  const saved = summary?.totalBytesSaved ?? 0;
  const ops = summary?.completedOperations ?? 0;
  const avgSec = summary?.avgDurationSeconds ?? 0;
  const trend = summary?.trend || [
    { dayLabel: 'Pzt', bytes: 0, percent: 12 },
    { dayLabel: 'Sal', bytes: 0, percent: 12 },
    { dayLabel: 'Çar', bytes: 0, percent: 12 },
    { dayLabel: 'Per', bytes: 0, percent: 12 },
    { dayLabel: 'Cum', bytes: 0, percent: 12 },
    { dayLabel: 'Cmt', bytes: 0, percent: 12 },
    { dayLabel: 'Paz', bytes: 0, percent: 12 },
  ];

  const allLogs = summary?.logs || [];
  const totalLogsCount = Number(summary?.totalLogsCount ?? allLogs.length);
  const filteredLogs = logFilter === 'all' ? allLogs : allLogs.filter((l) => l.kind === logFilter);
  const shownLogs = filteredLogs.slice(0, 200);
  const isTruncated = !loading && (totalLogsCount > allLogs.length || filteredLogs.length > shownLogs.length);

  const periodBtn = (val, label) => {
    const active = period === val;
    const cls = active
      ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary transition-colors duration-state-change whitespace-nowrap'
      : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change whitespace-nowrap';
    return `<button type="button" data-rep-period="${val}" class="${cls}">${label}</button>`;
  };

  const filterBtn = (val, label) => {
    const active = logFilter === val;
    const cls = active
      ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary whitespace-nowrap'
      : 'px-md py-xs rounded-full font-label text-label-sm bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface whitespace-nowrap';
    return `<button type="button" data-rep-filter="${val}" class="${cls}">${label}</button>`;
  };

  const barsHtml = trend.map((pt) => {
    const hPx = Math.max(12, Math.round(((Number(pt.percent) || 12) / 100) * 96));
    const barOpacity = pt.bytes > 0 ? 'bg-light-primary dark:bg-dark-primary' : 'bg-light-primary/25 dark:bg-dark-primary/25';
    return `
      <div class="flex flex-col items-center gap-xs h-full justify-end min-w-0">
        <span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant truncate max-w-full">${formatBytes(pt.bytes)}</span>
        <div class="w-full rounded-sm ${barOpacity}" style="height:${hPx}px"></div>
        <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant truncate max-w-full text-center" title="${escapeHtml(pt.dayLabel)}">${escapeHtml(pt.dayLabel)}</span>
      </div>
    `;
  }).join('');

  const emptyRowsMessage = loading
    ? 'Raporlar yükleniyor...'
    : (loadError && !summary
      ? 'Rapor verileri yüklenemedi.'
      : (logFilter !== 'all' && (allLogs.length > 0 || totalLogsCount > 0)
        ? 'Seçili filtre için eşleşen kayıt bulunamadı.'
        : 'Henüz kayıtlı temizlik veya kaldırma işlemi yok.'));

  const rowsHtml =
    loading
      ? `<tr><td colspan="4" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Raporlar yükleniyor...</td></tr>`
      : shownLogs.length === 0
        ? `<tr><td colspan="4" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">${emptyRowsMessage}</td></tr>`
        : shownLogs.map((log) => `
            <tr class="hover:bg-light-surface-container/50 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change">
              <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant whitespace-nowrap">${formatShortDate(log.timestamp)}</span></td>
              <td class="px-lg py-md"><span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(log.title)}</span></td>
              <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-primary dark:text-dark-primary whitespace-nowrap">${formatBytes(log.bytes)}</span></td>
              <td class="px-lg py-md text-right"><span class="px-sm py-xs rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary font-label text-label-sm whitespace-nowrap">${escapeHtml(log.status)}</span></td>
            </tr>
          `).join('');

  const errorBannerHtml = loadError
    ? `
      <section class="sw-glass rounded-lg p-lg flex items-center justify-between gap-md flex-wrap border border-destructive/30">
        <div class="flex flex-col min-w-0">
          <span class="font-title text-title-md text-destructive">Rapor verileri yüklenemedi</span>
          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant break-words">${escapeHtml(loadError)}</span>
        </div>
        <button id="btn-reports-retry" type="button" class="px-lg py-xs rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary font-label text-label-sm shrink-0">Tekrar Dene</button>
      </section>
    `
    : '';

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      ${errorBannerHtml}

      <!-- Top 3-Col KPI Strip -->
      <section class="w-full grid grid-cols-1 sm:grid-cols-3 gap-lg">
        <div class="sw-glass p-xl rounded-lg flex flex-col gap-xs">
          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Toplam Kazanılan Alan</span>
          <span class="font-headline text-headline-lg tabular-nums text-light-primary dark:text-dark-primary">${formatBytes(saved)}</span>
        </div>
        <div class="sw-glass p-xl rounded-lg flex flex-col gap-xs">
          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Tamamlanan İşlem</span>
          <span class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${ops}</span>
        </div>
        <div class="sw-glass p-xl rounded-lg flex flex-col gap-xs">
          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Ortalama İşlem Süresi</span>
          <span class="font-headline text-headline-lg tabular-nums text-light-on-surface dark:text-dark-on-surface">${avgSec.toFixed(1)} sn</span>
        </div>
      </section>

      <!-- Space Recovery Trend Chart -->
      <section class="sw-glass p-xl rounded-lg flex flex-col gap-lg">
        <div class="flex items-center justify-between gap-md flex-wrap">
          <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Temizlik Trendi</span>
          <div class="flex items-center gap-xs bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 p-xs rounded-full">
            ${periodBtn('7d', '7 Gün')}
            ${periodBtn('30d', '30 Gün')}
            ${periodBtn('all', 'Tümü')}
          </div>
        </div>

        <div class="grid gap-md items-end h-36 pt-md" style="grid-template-columns: repeat(${Math.max(1, trend.length)}, minmax(0, 1fr));">
          ${barsHtml}
        </div>
      </section>

      <!-- Activity Log Table -->
      <section class="w-full flex flex-col gap-md">
        <div class="flex items-center justify-between px-xs flex-wrap gap-sm">
          <div class="flex items-center gap-sm flex-wrap">
            <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">İşlem Geçmişi</h2>
            ${isTruncated ? `<span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">(${shownLogs.length} / ${totalLogsCount} kayıt gösteriliyor)</span>` : ''}
          </div>
          <div class="flex items-center gap-xs flex-wrap">
            ${filterBtn('all', 'Tümü')}
            ${filterBtn('temizlik', 'Temizlik')}
            ${filterBtn('parcalama', 'Parçalama')}
            ${filterBtn('kaldirma', 'Kaldırma')}
            <button id="btn-export-reports-csv" type="button" ${exporting || loading || filteredLogs.length === 0 ? 'disabled' : ''} class="px-md py-xs rounded-full font-label text-label-sm bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:opacity-85 ${exporting || loading || filteredLogs.length === 0 ? 'opacity-50' : ''}">CSV</button>
            <button id="btn-export-reports-json" type="button" ${exporting || loading || filteredLogs.length === 0 ? 'disabled' : ''} class="px-md py-xs rounded-full font-label text-label-sm bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface hover:opacity-85 ${exporting || loading || filteredLogs.length === 0 ? 'opacity-50' : ''}">JSON</button>
            <button id="btn-clear-reports" type="button" ${clearingReports || (allLogs.length === 0 && ops === 0) ? 'disabled' : ''} class="px-md py-xs rounded-full font-label text-label-sm bg-light-surface-container dark:bg-dark-surface-container-high text-destructive hover:opacity-85 ${clearingReports || (allLogs.length === 0 && ops === 0) ? 'opacity-50' : ''}">${clearingReports ? 'Temizleniyor...' : 'Geçmişi Temizle'}</button>
          </div>
        </div>

        <div class="sw-glass w-full rounded-lg overflow-hidden">
          <div class="overflow-x-auto max-h-[calc(100vh-470px)] min-h-[140px] overflow-y-auto">
            <table class="w-full text-left border-collapse">
              <thead class="sticky top-0 bg-light-surface/95 dark:bg-dark-surface-container-low/95 backdrop-blur-md z-10">
                <tr class="border-b border-light-outline-variant/60 dark:border-dark-outline-variant/80">
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Tarih</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">İşlem</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Kazanılan</th>
                  <th scope="col" class="px-lg py-md text-right font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Durum</th>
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

  document.getElementById('btn-reports-retry')?.addEventListener('click', () => {
    loadError = null;
    summary = null;
    lastFetchedAt = 0;
    const activeRoot = getActiveRoot(container);
    if (activeRoot) renderReports(activeRoot);
  });

  container.querySelectorAll('[data-rep-period]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const nextPeriod = btn.getAttribute('data-rep-period') || '7d';
      const mySeq = ++fetchSeq;
      if (period !== nextPeriod) summary = null;
      period = nextPeriod;
      loading = true;
      loadError = null;
      const loadingRoot = getActiveRoot(container);
      if (state.activeView === 'reports' && loadingRoot) renderReports(loadingRoot);
      try {
        const res = await api.getReportsSummary(nextPeriod, { kind: logFilter });
        if (mySeq !== fetchSeq) return;
        summary = res;
        lastFetchedAt = Date.now();
        loadError = null;
      } catch (err) {
        if (mySeq === fetchSeq) {
          const msg = err?.message || 'Rapor verileri yüklenemedi.';
          loadError = msg;
          showToast(msg, 'error');
        }
      } finally {
        if (mySeq === fetchSeq) {
          loading = false;
          const activeRoot = getActiveRoot(container);
          if (state.activeView === 'reports' && activeRoot) renderReports(activeRoot);
        }
      }
    });
  });

  container.querySelectorAll('[data-rep-filter]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const nextFilter = btn.getAttribute('data-rep-filter') || 'all';
      if (nextFilter === logFilter && summary && !loadError) return;
      const mySeq = ++fetchSeq;
      logFilter = nextFilter;
      loading = true;
      loadError = null;
      const loadingRoot = getActiveRoot(container);
      if (state.activeView === 'reports' && loadingRoot) renderReports(loadingRoot);
      try {
        const res = await api.getReportsSummary(period, { kind: nextFilter });
        if (mySeq !== fetchSeq) return;
        summary = res;
        lastFetchedAt = Date.now();
        loadError = null;
      } catch (err) {
        if (mySeq === fetchSeq) {
          const msg = err?.message || 'Rapor verileri yüklenemedi.';
          loadError = msg;
          showToast(msg, 'error');
        }
      } finally {
        if (mySeq === fetchSeq) {
          loading = false;
          const activeRoot = getActiveRoot(container);
          if (state.activeView === 'reports' && activeRoot) renderReports(activeRoot);
        }
      }
    });
  });

  document.getElementById('btn-export-reports-json')?.addEventListener('click', async () => {
    if (exporting || loading || filteredLogs.length === 0) return;
    exporting = true;
    const activePeriod = period;
    const activeFilter = logFilter;
    const startRoot = getActiveRoot(container);
    if (state.activeView === 'reports' && startRoot) renderReports(startRoot);
    try {
      const exportLogs = await fetchAllLogsForExport(activePeriod, activeFilter, filteredLogs, totalLogsCount);
      const payload = {
        exportedAt: new Date().toISOString(),
        period: activePeriod,
        filter: activeFilter,
        totalBytesSaved: saved,
        completedOperations: ops,
        avgDurationSeconds: avgSec,
        totalLogsCount: exportLogs.length,
        logs: exportLogs,
      };
      downloadTextFile(`sweeperwin-rapor-${activePeriod}.json`, JSON.stringify(payload, null, 2), 'application/json;charset=utf-8');
      showToast('Rapor JSON olarak dışa aktarıldı.', 'success');
    } catch (err) {
      showToast(err?.message || 'Rapor dışa aktarılamadı.', 'error');
    } finally {
      exporting = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'reports' && activeRoot) renderReports(activeRoot);
    }
  });

  document.getElementById('btn-export-reports-csv')?.addEventListener('click', async () => {
    if (exporting || loading || filteredLogs.length === 0) return;
    exporting = true;
    const activePeriod = period;
    const activeFilter = logFilter;
    const startRoot = getActiveRoot(container);
    if (state.activeView === 'reports' && startRoot) renderReports(startRoot);
    try {
      const exportLogs = await fetchAllLogsForExport(activePeriod, activeFilter, filteredLogs, totalLogsCount);
      const header = ['Tarih', 'İşlem', 'Kategori', 'Kazanılan (Bayt)', 'Kazanılan', 'Durum'].map(csvCell).join(',');
      const lines = exportLogs.map((l) => [
        formatShortDate(l.timestamp),
        l.title,
        l.kind,
        l.bytes,
        formatBytes(l.bytes),
        l.status,
      ].map(csvCell).join(','));
      downloadTextFile(`sweeperwin-rapor-${activePeriod}.csv`, `\uFEFF${[header, ...lines].join('\r\n')}`, 'text/csv;charset=utf-8');
      showToast('Rapor CSV olarak dışa aktarıldı.', 'success');
    } catch (err) {
      showToast(err?.message || 'Rapor dışa aktarılamadı.', 'error');
    } finally {
      exporting = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'reports' && activeRoot) renderReports(activeRoot);
    }
  });

  document.getElementById('btn-clear-reports')?.addEventListener('click', async () => {
    if (clearingReports) return;
    if (!window.confirm('Tüm temizlik, parçalama ve kaldırma geçmişi kalıcı olarak silinsin mi?')) return;
    clearingReports = true;
    renderReports(container);
    try {
      await clearReportsSafe();
      if (state.appState) state.appState.reports = [];
      summary = {
        period,
        totalBytesSaved: 0,
        completedOperations: 0,
        avgDurationSeconds: 0,
        trend: summary?.trend?.map((pt) => ({ ...pt, bytes: 0, percent: 12 })) || [],
        logs: [],
        totalLogsCount: 0,
      };
      lastFetchedAt = Date.now();
      loadError = null;
      notifyDataMutated();
      showToast('İşlem geçmişi temizlendi.', 'success');
    } catch (err) {
      showToast(err?.message || 'İşlem geçmişi temizlenemedi.', 'error');
    } finally {
      clearingReports = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'reports' && activeRoot) renderReports(activeRoot);
    }
  });

  if (!loading && !loadError && (!summary || Date.now() - lastFetchedAt > 10_000)) {
    loading = true;
    const mySeq = ++fetchSeq;
    api.getReportsSummary(period, { kind: logFilter })
      .then((res) => {
        if (mySeq !== fetchSeq) return;
        summary = res;
        lastFetchedAt = Date.now();
        loadError = null;
      })
      .catch((err) => {
        if (mySeq === fetchSeq) {
          const msg = err?.message || 'Rapor verileri yüklenemedi.';
          loadError = msg;
          showToast(msg, 'error');
        }
      })
      .finally(() => {
        if (mySeq === fetchSeq) {
          loading = false;
          const activeRoot = getActiveRoot(container);
          if (state.activeView === 'reports' && activeRoot) renderReports(activeRoot);
        }
      });
  }
}
