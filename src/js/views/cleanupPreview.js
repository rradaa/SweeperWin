import { escapeHtml, formatBytes } from '../state.js';

const CATEGORY = {
  windows_temp: 'Windows geçici dosyaları',
  user_temp: 'Kullanıcı geçici dosyaları',
  browser_cache: 'Tarayıcı HTTP önbelleği',
  windows_update: 'Windows Update',
  crash_dumps: 'Çökme dökümleri',
  prefetch_logs: 'Prefetch',
};

const ROUTINE_EXTENSIONS = {
  windows_temp: ['tmp'],
  user_temp: ['tmp'],
  prefetch_logs: ['pf'],
  crash_dumps: ['dmp', 'mdmp', 'hdmp'],
};

function isRoutineCleanup(file) {
  if (file.categoryId === 'browser_cache') return true;
  const extension = file.fileName?.match(/\.([a-z0-9]+)$/i)?.[1].toLowerCase();
  return ROUTINE_EXTENSIONS[file.categoryId]?.includes(extension) ?? false;
}

export function reviewCleanup(files) {
  const routine = [];
  const review = [];
  let routineBytes = 0;
  files.forEach((file, index) => {
    if (isRoutineCleanup(file)) {
      routine.push(index);
      routineBytes += file.sizeBytes;
    } else {
      review.push(index);
    }
  });

  return new Promise((resolve) => {
    const dialog = document.createElement('dialog');
    dialog.className = 'cleanup-review bg-light-surface dark:bg-dark-surface text-light-on-surface dark:text-dark-on-surface';
    dialog.setAttribute('aria-labelledby', 'cleanup-title');
    dialog.setAttribute('aria-describedby', 'cleanup-warning');
    dialog.innerHTML = `
      <h2 id="cleanup-title" class="font-headline text-headline-sm">Temizliği onayla</h2>
      <p id="cleanup-warning">Seçili dosyalar Geri Dönüşüm Kutusu’na taşınmadan kalıcı olarak silinir.</p>
      <label class="review-select" ${routine.length ? '' : 'hidden'}>
        <input type="checkbox" data-routine />
        Rutin temizliği dahil et (${routine.length} dosya · ${formatBytes(routineBytes)})
      </label>
      <section class="review-list" ${review.length ? '' : 'hidden'}>
        <h3 class="font-label text-label-lg">İncelenecek dosyalar (${review.length})</h3>
        <div data-list></div>
        <button type="button" data-more>Daha fazla göster</button>
      </section>
      <div class="review-bar">
        <strong aria-live="polite"></strong>
        <button type="button" data-cancel autofocus>Vazgeç</button>
        <button type="button" data-delete disabled>Kalıcı olarak sil</button>
      </div>`;

    const includeRoutine = dialog.querySelector('[data-routine]');
    const list = dialog.querySelector('[data-list]');
    const more = dialog.querySelector('[data-more]');
    const deleteButton = dialog.querySelector('[data-delete]');
    const summary = dialog.querySelector('strong');
    const selected = new Set();
    let selectedBytes = 0;
    let shown = 0;
    let approved = [];

    function updateSelection() {
      const count = selected.size + (includeRoutine.checked ? routine.length : 0);
      const bytes = selectedBytes + (includeRoutine.checked ? routineBytes : 0);
      deleteButton.disabled = count === 0;
      summary.textContent = count
        ? `${count} dosya seçildi · ${formatBytes(bytes)}`
        : 'Dosya seçilmedi';
    }

    function showMore() {
      const end = Math.min(shown + 100, review.length);
      list.insertAdjacentHTML('beforeend', review.slice(shown, end).map(index => {
        const file = files[index];
        return `<label>
          <input type="checkbox" value="${index}" ${selected.has(index) ? 'checked' : ''}>
          <span><bdi>${escapeHtml(file.displayPath)}</bdi>
          <small>${CATEGORY[file.categoryId] || 'Diğer'}</small></span>
          <b>${formatBytes(file.sizeBytes)}</b>
        </label>`;
      }).join(''));
      shown = end;
      more.hidden = shown === review.length;
    }

    list.onchange = ({ target }) => {
      const index = Number(target.value);
      if (target.checked) {
        selected.add(index);
        selectedBytes += files[index].sizeBytes;
      } else {
        selected.delete(index);
        selectedBytes -= files[index].sizeBytes;
      }
      updateSelection();
    };
    includeRoutine.onchange = updateSelection;
    more.onclick = showMore;
    dialog.querySelector('[data-cancel]').onclick = () => dialog.close();
    deleteButton.onclick = () => {
      if (deleteButton.disabled) return;
      approved = [...selected];
      if (includeRoutine.checked) approved = approved.concat(routine);
      approved.sort((a, b) => a - b);
      dialog.close();
    };
    dialog.onclose = () => { dialog.remove(); resolve(approved); };
    document.body.append(dialog);
    showMore();
    updateSelection();
    dialog.showModal();
  });
}
