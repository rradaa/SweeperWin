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
export function groupDumpRows(items) {
  const rows = [];
  const groups = new Map();
  for (const item of items) {
    if (!isDump(item)) {
      rows.push(item);
      continue;
    }
    const key = item.confidence || 'review';
    let group = groups.get(key);
    if (!group) {
      group = {
        id: 'dump-group-' + key, confidence: key, category: 'filesystem',
        memberIds: [], sizeBytes: 0, reason: 'Tanılama verileri',
        riskFlags: [], selectable: false,
      };
      groups.set(key, group);
      rows.push(group);
    }
    group.memberIds.push(item.id);
    group.sizeBytes += Number(item.sizeBytes) || 0;
    if (item.riskFlags?.length || key === 'review') {
      group.riskFlags = ['Aynı dosya adını kullanan başka uygulamalara ait dökümler olabilir'];
    }
    group.path = 'Çökme dökümleri (' + group.memberIds.length + ' dosya)';
  }
  return rows;
}

export function groupDumpResults(results, selected) {
  const paths = new Set(selected.filter(isDump).map(item => item.path.toLowerCase()));
  const groups = new Map();
  const rows = [];
  for (const result of results) {
    if (!paths.has(result.path.toLowerCase())) {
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
