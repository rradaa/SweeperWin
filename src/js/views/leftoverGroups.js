// Rust owns the decision. Older, incomplete, manual-only, or registry rows stay unchecked.
export function canBulkSelect(item) {
  if (item?.category === 'registry') return false;
  return item.selectable === true && item.selectedByDefault === true
    && item.confidence === 'certain' && !item.riskFlags?.length;
}

export function formatRegistryValueLabel(valueName) {
  if (valueName === '') return '(Varsayılan)';
  return valueName || '';
}

export function isNewerProgress(currentSeq, incoming) {
  if (!incoming || typeof incoming.seq !== 'number') return false;
  return incoming.seq > currentSeq;
}

function isDump(item) {
  return item.category === 'filesystem' && item.kind === 'file'
    && /\.(?:dmp|mdmp|hdmp)$/i.test(item.path);
}

// Keep original items and IDs for the API. Only the visible rows are grouped.
export function groupDumpRows(items, isEligible = () => false) {
  const rows = [];
  const groups = new Map();
  for (const item of items) {
    if (!isDump(item)) {
      rows.push(item);
      continue;
    }
    const conf = item.confidence || 'review';
    const eligible = Boolean(isEligible(item));
    const key = conf + ':' + (eligible ? 'eligible' : 'readonly');
    let group = groups.get(key);
    if (!group) {
      group = {
        id: 'dump-group-' + conf + '-' + (eligible ? 'eligible' : 'readonly'),
        confidence: conf,
        category: 'filesystem',
        memberIds: [],
        sizeBytes: 0,
        reason: 'Tanılama verileri',
        riskFlags: [],
        selectable: eligible,
      };
      groups.set(key, group);
      rows.push(group);
    }
    group.memberIds.push(item.id);
    group.sizeBytes += Number(item.sizeBytes) || 0;
    if (item.riskFlags?.length || conf === 'review') {
      group.riskFlags = ['Aynı dosya adını kullanan başka uygulamalara ait dökümler olabilir'];
    }
    group.path = 'Çökme dökümleri (' + group.memberIds.length + ' dosya)';
  }
  return rows;
}

export function groupDumpResults(results, selected) {
  const dumpIds = new Set(
    (Array.isArray(selected) ? selected : [])
      .filter((item) => item && isDump(item) && typeof item.id === 'string' && item.id)
      .map((item) => item.id),
  );
  const groups = new Map();
  const rows = [];
  for (const result of results) {
    const id = typeof result?.itemId === 'string' ? result.itemId : '';
    if (!id || !dumpIds.has(id)) {
      rows.push(result);
      continue;
    }
    let group = groups.get(result.status);
    if (!group) {
      group = { path: 'Çökme dökümleri', status: result.status, count: 0 };
      groups.set(result.status, group);
      rows.push(group);
    }
    group.count++;
    group.detail = group.count + ' dosya';
  }
  return rows;
}
