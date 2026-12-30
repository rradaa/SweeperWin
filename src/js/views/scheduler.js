import { api } from '../api.js';
import { icons } from '../icons.js';
import {
  escapeHtml,
  formatShortDate,
  notifyDataMutated,
  showToast,
  state,
  subscribe,
} from '../state.js';

let selectedCadence = 'daily';
let draftName = '';
let draftTime = '03:00';
let draftDayOfWeek = 1; // 0 = Pazar, 1 = Pazartesi .. 6 = Cumartesi
let draftDayOfMonth = 1; // 1..31
let draftScope = 'Önbellek & Geçici';

let addingRule = false;
const runningScheduleIds = new Set();
const togglingScheduleIds = new Set();
const deletingScheduleIds = new Set();

const CADENCE_LABELS = {
  daily: 'Günlük',
  weekly: 'Haftalık',
  monthly: 'Aylık',
  on_idle: 'Boştayken',
};

const WEEKDAY_LABELS = [
  'Pazar',
  'Pazartesi',
  'Salı',
  'Çarşamba',
  'Perşembe',
  'Cuma',
  'Cumartesi',
];

const SCOPE_MAP = {
  'Önbellek & Geçici': ['windows_temp', 'user_temp'],
  'Tarayıcı İzleri': ['browser_cache'],
  'Tam Sistem': ['windows_temp', 'user_temp', 'browser_cache', 'windows_update', 'crash_dumps'],
};

function getActiveRoot(container) {
  if (container && container.isConnected) return container;
  return document.getElementById('view-root');
}

subscribe((event) => {
  if (event === 'data-mutated' && state.activeView === 'scheduler') {
    const root = document.getElementById('view-root');
    if (root) renderScheduler(root);
  }
});

function formatScheduleTiming(s) {
  const cadenceLabel = CADENCE_LABELS[s.cadence] || s.cadence;
  if (s.cadence === 'on_idle') {
    return `${cadenceLabel} • 5+ dk boşta`;
  }
  if (s.cadence === 'weekly') {
    const dayIdx = Number.isInteger(s.dayOfWeek) ? s.dayOfWeek : 0;
    const dayName = WEEKDAY_LABELS[dayIdx] || WEEKDAY_LABELS[0];
    return `${cadenceLabel} • ${dayName} • ${s.timeOfDay || '03:00'}`;
  }
  if (s.cadence === 'monthly') {
    const dom = Math.max(1, Math.min(31, Number(s.dayOfMonth) || 1));
    return `${cadenceLabel} • Ayın ${dom}. günü • ${s.timeOfDay || '03:00'}`;
  }
  return `${cadenceLabel} • ${s.timeOfDay || '03:00'}`;
}

function getNextActiveSchedule(schedules) {
  const enabled = (schedules || []).filter((s) => s.enabled);
  if (enabled.length === 0) return null;
  enabled.sort((a, b) => {
    const ta = Date.parse(a.nextRunAt || '');
    const tb = Date.parse(b.nextRunAt || '');
    const na = Number.isFinite(ta) ? ta : Number.MAX_SAFE_INTEGER;
    const nb = Number.isFinite(tb) ? tb : Number.MAX_SAFE_INTEGER;
    return na - nb;
  });
  return enabled[0];
}

function isDuplicateSchedule(schedules, candidate) {
  const keyCats = (cats) => [...(cats || [])].sort().join(',');
  const candCats = keyCats(candidate.categories);
  return (schedules || []).some((s) => {
    if (s.cadence !== candidate.cadence) return false;
    if (keyCats(s.categories) !== candCats) return false;
    if (candidate.cadence === 'on_idle') return true;
    if ((s.timeOfDay || '03:00') !== candidate.timeOfDay) return false;
    if (candidate.cadence === 'weekly') return Number(s.dayOfWeek) === Number(candidate.dayOfWeek);
    if (candidate.cadence === 'monthly') return Number(s.dayOfMonth) === Number(candidate.dayOfMonth);
    return true;
  });
}

export function renderScheduler(container) {
  const schedules = state.appState?.schedules || [];
  const nextActive = getNextActiveSchedule(schedules);
  const isTopRunning = Boolean(nextActive && runningScheduleIds.has(nextActive.id));
  const isTopDeleting = Boolean(nextActive && deletingScheduleIds.has(nextActive.id));
  const topRunDisabled = !nextActive || isTopRunning || isTopDeleting;

  const pillCls = (val) =>
    selectedCadence === val
      ? 'px-md py-xs rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary transition-colors duration-state-change whitespace-nowrap'
      : 'px-md py-xs rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors duration-state-change whitespace-nowrap';

  const dayOfWeekOptions = [1, 2, 3, 4, 5, 6, 0]
    .map((d) => `<option value="${d}" ${Number(draftDayOfWeek) === d ? 'selected' : ''}>${WEEKDAY_LABELS[d]}</option>`)
    .join('');

  const dayOfMonthOptions = Array.from({ length: 31 }, (_, i) => i + 1)
    .map((d) => `<option value="${d}" ${Number(draftDayOfMonth) === d ? 'selected' : ''}>${d}. gün</option>`)
    .join('');

  const rowsHtml =
    schedules.length === 0
      ? `<tr><td colspan="5" class="px-lg py-xl text-center font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Zamanlanmış görev yok.</td></tr>`
      : schedules.map((s) => {
          const isRunningRow = runningScheduleIds.has(s.id);
          const isTogglingRow = togglingScheduleIds.has(s.id);
          const isDeletingRow = deletingScheduleIds.has(s.id);
          const rowBusy = isRunningRow || isDeletingRow;

          return `
            <tr class="hover:bg-light-surface-container/50 dark:hover:bg-dark-surface-container-high/40 transition-colors duration-state-change">
              <td class="px-lg py-md">
                <div class="flex flex-col">
                  <span class="font-title text-title-md text-light-on-surface dark:text-dark-on-surface">${escapeHtml(s.name)}</span>
                  ${s.enabled && s.nextRunAt ? `<span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Sonraki: ${formatShortDate(s.nextRunAt)}</span>` : ''}
                </div>
              </td>
              <td class="px-lg py-md"><span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant whitespace-nowrap">${escapeHtml(formatScheduleTiming(s))}</span></td>
              <td class="px-lg py-md"><span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant whitespace-nowrap">${s.lastRunAt ? formatShortDate(s.lastRunAt) : 'Henüz çalışmadı'}</span></td>
              <td class="px-lg py-md">
                <button type="button" data-sched-toggle="${escapeHtml(s.id)}" data-enabled="${!s.enabled}" ${isTogglingRow || isDeletingRow ? 'disabled' : ''} class="px-sm py-xs rounded-full font-label text-label-sm ${s.enabled ? 'bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary' : 'bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-variant dark:text-dark-on-surface-variant'} ${isTogglingRow || isDeletingRow ? 'opacity-60' : ''}">${s.enabled ? 'Aktif' : 'Duraklatıldı'}</button>
              </td>
              <td class="px-lg py-md text-right">
                <div class="inline-flex items-center justify-end gap-xs">
                  <button type="button" data-sched-run="${escapeHtml(s.id)}" ${rowBusy ? 'disabled' : ''} aria-label="Görevi şimdi çalıştır" class="inline-flex items-center gap-xs px-md py-xs rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm hover:bg-light-primary hover:text-light-on-primary dark:hover:bg-dark-primary dark:hover:text-dark-on-primary transition-colors duration-state-change ${rowBusy ? 'opacity-50' : ''}">
                    ${icons.play('w-3 h-3')}
                    <span>${isRunningRow ? 'Çalışıyor...' : 'Çalıştır'}</span>
                  </button>
                  <button type="button" data-sched-del="${escapeHtml(s.id)}" ${rowBusy ? 'disabled' : ''} aria-label="Görevi sil" class="p-xs rounded-full text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-destructive ${rowBusy ? 'opacity-50' : ''}">${icons.close('w-4 h-4 inline')}</button>
                </div>
              </td>
            </tr>
          `;
        }).join('');

  container.innerHTML = `
    <div class="sw-enter flex flex-col gap-lg w-full">
      <!-- Top 2-Column Stage -->
      <section class="w-full grid grid-cols-12 gap-lg items-stretch">
        <div class="col-span-12 xl:col-span-5 sw-glass relative overflow-hidden p-xl rounded-lg flex flex-col justify-between gap-lg">
          <div class="sw-halo absolute inset-0 pointer-events-none"></div>
          <div class="relative z-10 flex items-center gap-md">
            <div class="w-11 h-11 rounded-full bg-light-primary/15 text-light-primary dark:bg-dark-primary/15 dark:text-dark-primary flex items-center justify-center shrink-0">
              ${icons.scheduler('w-5 h-5')}
            </div>
            <div class="flex flex-col min-w-0">
              <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Sonraki Otomatik Görev</span>
              <span class="font-headline text-headline-md tabular-nums text-light-on-surface dark:text-dark-on-surface truncate">${nextActive ? escapeHtml(formatScheduleTiming(nextActive)) : 'Yok'}</span>
            </div>
          </div>

          <div class="relative z-10 flex items-center justify-between gap-sm px-md py-sm rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60">
            <span class="font-body text-body-md text-light-on-surface dark:text-dark-on-surface truncate">${nextActive ? escapeHtml(nextActive.name) : 'Aktif görev yok'}</span>
            <span class="font-mono text-mono-sm text-light-primary dark:text-dark-primary shrink-0">${nextActive ? 'Aktif' : 'Pasif'}</span>
          </div>
          <p class="relative z-10 font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Zamanlanmış görevler SweeperWin açıkken veya sistem tepsisinde çalışır. "Boştayken" kuralı 5+ dk kullanıcı etkileşimi olmadığında tetiklenir.</p>

          <button id="btn-run-now" type="button" ${topRunDisabled ? 'disabled' : ''} class="relative z-10 w-full inline-flex items-center justify-center gap-sm px-xl py-md rounded-full bg-light-primary text-light-on-primary dark:bg-dark-primary dark:text-dark-on-primary hover:opacity-90 transition-opacity duration-state-change ${topRunDisabled ? 'opacity-50' : ''}">
            ${icons.play('w-4 h-4')}
            <span id="btn-run-now-label" class="font-label text-label-lg">${isTopRunning ? 'Çalıştırılıyor...' : (isTopDeleting ? 'Siliniyor...' : 'Şimdi Çalıştır')}</span>
          </button>
        </div>

        <div class="col-span-12 xl:col-span-7 sw-glass p-xl rounded-lg flex flex-col justify-between gap-md">
          <div class="flex items-center justify-between gap-md flex-wrap">
            <span class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Hızlı Kural Oluştur</span>
            <div class="flex items-center gap-xs bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 p-xs rounded-full overflow-x-auto max-w-full">
              <button type="button" data-cad="daily" class="${pillCls('daily')}">Günlük</button>
              <button type="button" data-cad="weekly" class="${pillCls('weekly')}">Haftalık</button>
              <button type="button" data-cad="monthly" class="${pillCls('monthly')}">Aylık</button>
              <button type="button" data-cad="on_idle" class="${pillCls('on_idle')}">Boştayken</button>
            </div>
          </div>

          <div class="grid grid-cols-1 sm:grid-cols-2 gap-md">
            <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-sm">
              <span class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">Görev Adı</span>
              <input id="rule-name" type="text" maxlength="80" value="${escapeHtml(draftName)}" placeholder="${escapeHtml(draftScope)}" aria-label="Görev adı" class="flex-1 min-w-0 text-right bg-transparent font-body text-body-md text-light-on-surface dark:text-dark-on-surface focus:outline-none" />
            </div>
            <div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-sm">
              <span class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">Kapsam</span>
              <select id="rule-scope" aria-label="Temizlik kapsamı" class="bg-transparent rounded-sm font-label text-label-lg text-light-on-surface dark:text-dark-on-surface focus:outline-none min-w-0">
                <option value="Önbellek &amp; Geçici" ${draftScope === 'Önbellek & Geçici' ? 'selected' : ''}>Önbellek &amp; Geçici</option>
                <option value="Tarayıcı İzleri" ${draftScope === 'Tarayıcı İzleri' ? 'selected' : ''}>Tarayıcı İzleri</option>
                <option value="Tam Sistem" ${draftScope === 'Tam Sistem' ? 'selected' : ''}>Tam Sistem</option>
              </select>
            </div>
            ${selectedCadence === 'on_idle'
              ? `<div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-sm">
                   <span class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant">Tetikleme</span>
                   <span class="font-mono text-mono-sm text-light-primary dark:text-dark-primary">5+ dk boşta</span>
                 </div>`
              : `<div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-sm">
                   <label for="rule-time" class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">Saat</label>
                   <input id="rule-time" type="time" value="${escapeHtml(draftTime)}" required class="bg-transparent rounded-sm font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface focus:outline-none" />
                 </div>`}
            ${selectedCadence === 'weekly'
              ? `<div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-sm">
                   <label for="rule-dow" class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">Haftanın Günü</label>
                   <select id="rule-dow" class="bg-transparent rounded-sm font-label text-label-lg text-light-on-surface dark:text-dark-on-surface focus:outline-none">${dayOfWeekOptions}</select>
                 </div>`
              : selectedCadence === 'monthly'
                ? `<div class="p-md rounded-md bg-light-surface-container/70 dark:bg-dark-surface-container-high/60 flex items-center justify-between gap-sm">
                     <label for="rule-dom" class="font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant shrink-0">Ayın Günü</label>
                     <select id="rule-dom" class="bg-transparent rounded-sm font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface focus:outline-none">${dayOfMonthOptions}</select>
                   </div>`
                : ''}
          </div>

          <button id="btn-add-rule" type="button" ${addingRule ? 'disabled' : ''} class="w-full py-sm rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg hover:bg-light-surface-container-high dark:hover:bg-dark-surface-container-highest transition-colors duration-state-change ${addingRule ? 'opacity-60' : ''}">${addingRule ? 'Ekleniyor...' : 'Kuralı Zamanlayıcıya Ekle'}</button>
        </div>
      </section>

      <!-- Scheduled Tasks Table -->
      <section class="w-full flex flex-col gap-md">
        <div class="flex items-center justify-between px-xs">
          <h2 class="font-headline text-headline-md text-light-on-surface dark:text-dark-on-surface">Zamanlanmış Görevler</h2>
          <span class="font-mono text-mono-sm tabular-nums text-light-on-surface-variant dark:text-dark-on-surface-variant">${schedules.length} görev</span>
        </div>

        <div class="sw-glass w-full rounded-lg overflow-hidden">
          <div class="overflow-x-auto max-h-[calc(100vh-430px)] min-h-[140px] overflow-y-auto">
            <table class="w-full text-left border-collapse">
              <thead class="sticky top-0 bg-light-surface/95 dark:bg-dark-surface-container-low/95 backdrop-blur-md z-10">
                <tr class="border-b border-light-outline-variant/60 dark:border-dark-outline-variant/80">
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Görev Adı</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Sıklık</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Son Çalışma</th>
                  <th scope="col" class="px-lg py-md font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Durum</th>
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

  document.getElementById('rule-name')?.addEventListener('input', (e) => {
    draftName = e.target.value;
  });
  document.getElementById('rule-scope')?.addEventListener('change', (e) => {
    draftScope = e.target.value;
    const nameInput = document.getElementById('rule-name');
    if (nameInput) nameInput.placeholder = draftScope;
  });
  const timeInput = document.getElementById('rule-time');
  const syncDraftTime = (e) => {
    draftTime = e.target.value;
  };
  timeInput?.addEventListener('input', syncDraftTime);
  timeInput?.addEventListener('change', syncDraftTime);
  document.getElementById('rule-dow')?.addEventListener('change', (e) => {
    draftDayOfWeek = Number(e.target.value) || 0;
  });
  document.getElementById('rule-dom')?.addEventListener('change', (e) => {
    draftDayOfMonth = Math.max(1, Math.min(31, Number(e.target.value) || 1));
  });

  container.querySelectorAll('[data-cad]').forEach((btn) => {
    btn.addEventListener('click', () => {
      selectedCadence = btn.getAttribute('data-cad') || 'daily';
      renderScheduler(container);
    });
  });

  document.getElementById('btn-add-rule')?.addEventListener('click', async () => {
    if (addingRule) return;
    const scopeName = document.getElementById('rule-scope')?.value || draftScope || 'Önbellek & Geçici';
    const timeEl = document.getElementById('rule-time');
    const rawTime = selectedCadence === 'on_idle'
      ? '03:00'
      : String(timeEl ? timeEl.value : draftTime).trim();
    if (selectedCadence !== 'on_idle' && !/^([01]\d|2[0-3]):[0-5]\d$/.test(rawTime)) {
      showToast('Geçerli bir saat (SS:DD) seçin.', 'error');
      return;
    }
    const taskName = (document.getElementById('rule-name')?.value ?? draftName).trim() || scopeName;
    const dayOfWeek = selectedCadence === 'weekly'
      ? Number(document.getElementById('rule-dow')?.value ?? draftDayOfWeek) || 0
      : 0;
    const dayOfMonth = selectedCadence === 'monthly'
      ? Math.max(1, Math.min(31, Number(document.getElementById('rule-dom')?.value ?? draftDayOfMonth) || 1))
      : 1;
    const categories = SCOPE_MAP[scopeName] || ['windows_temp', 'user_temp'];

    const payload = {
      name: taskName,
      cadence: selectedCadence,
      timeOfDay: rawTime,
      dayOfWeek,
      dayOfMonth,
      categories,
      minFileAgeDays: 0,
      useSecureShred: false,
      shredAlgorithm: 'dod_3pass',
    };

    if (isDuplicateSchedule(schedules, payload)) {
      showToast('Aynı sıklık, zaman ve kapsama sahip bir görev zaten mevcut.', 'info');
      return;
    }

    const submittedDraftName = document.getElementById('rule-name')?.value ?? draftName;
    addingRule = true;
    renderScheduler(container);
    try {
      const res = await api.createSchedule(payload);
      if (state.appState) state.appState.schedules = res.schedules;
      const currentDraft = document.getElementById('rule-name')?.value ?? draftName;
      if (currentDraft === submittedDraftName) {
        draftName = '';
      } else {
        draftName = currentDraft;
      }
      showToast('Zamanlanmış görev eklendi.', 'success');
    } catch (err) {
      showToast(err?.message || 'Görev eklenemedi.', 'error');
    } finally {
      addingRule = false;
      const activeRoot = getActiveRoot(container);
      if (state.activeView === 'scheduler' && activeRoot) {
        const focusedName = document.activeElement?.id === 'rule-name' ? document.activeElement : null;
        const selStart = focusedName?.selectionStart ?? null;
        const selEnd = focusedName?.selectionEnd ?? null;
        renderScheduler(activeRoot);
        if (focusedName) {
          const nextNameInput = document.getElementById('rule-name');
          if (nextNameInput) {
            nextNameInput.focus();
            if (selStart !== null && selEnd !== null) {
              try {
                nextNameInput.setSelectionRange(selStart, selEnd);
              } catch (_) {}
            }
          }
        }
      }
    }
  });

  const executeScheduleById = async (sched) => {
    if (!sched || runningScheduleIds.has(sched.id) || deletingScheduleIds.has(sched.id)) return;
    runningScheduleIds.add(sched.id);
    const activeRoot = getActiveRoot(container);
    if (state.activeView === 'scheduler' && activeRoot) renderScheduler(activeRoot);
    try {
      const res = await api.runScheduleNow(sched.id);
      if (state.appState) {
        state.appState.schedules = res.schedules;
        state.appState.reports = res.reports;
      }
      if (res.scanResult !== null && res.scanResult !== undefined) {
        state.scanResult = res.scanResult;
        state.dashboardScanInvalidated = false;
        if (state.dashboardResult?.offerRescan) {
          state.dashboardResult = null;
        }
      }
      notifyDataMutated();
      showToast(`"${sched.name}" çalıştırıldı.`, 'success');
    } catch (err) {
      showToast(err?.message || 'Görev çalıştırılamadı.', 'error');
    } finally {
      runningScheduleIds.delete(sched.id);
      const afterRoot = getActiveRoot(container);
      if (state.activeView === 'scheduler' && afterRoot) renderScheduler(afterRoot);
    }
  };

  document.getElementById('btn-run-now')?.addEventListener('click', () => {
    if (!nextActive) return;
    void executeScheduleById(nextActive);
  });

  container.querySelectorAll('[data-sched-run]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.getAttribute('data-sched-run');
      const sched = schedules.find((item) => item.id === id);
      if (sched) void executeScheduleById(sched);
    });
  });

  container.querySelectorAll('[data-sched-toggle]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-sched-toggle');
      const enabled = btn.getAttribute('data-enabled') === 'true';
      if (!id || togglingScheduleIds.has(id) || deletingScheduleIds.has(id)) return;
      togglingScheduleIds.add(id);
      renderScheduler(container);
      try {
        const res = await api.toggleSchedule(id, enabled);
        if (state.appState) state.appState.schedules = res.schedules;
      } catch (err) {
        showToast(err?.message || 'Durum güncellenemedi.', 'error');
      } finally {
        togglingScheduleIds.delete(id);
        const activeRoot = getActiveRoot(container);
        if (state.activeView === 'scheduler' && activeRoot) renderScheduler(activeRoot);
      }
    });
  });

  container.querySelectorAll('[data-sched-del]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-sched-del');
      if (!id || deletingScheduleIds.has(id) || runningScheduleIds.has(id)) return;
      deletingScheduleIds.add(id);
      renderScheduler(container);
      try {
        const res = await api.deleteSchedule(id);
        if (state.appState) state.appState.schedules = res.schedules;
        showToast('Görev silindi.');
      } catch (err) {
        showToast(err?.message || 'Görev silinemedi.', 'error');
      } finally {
        deletingScheduleIds.delete(id);
        const activeRoot = getActiveRoot(container);
        if (state.activeView === 'scheduler' && activeRoot) renderScheduler(activeRoot);
      }
    });
  });
}
