// Inventory refreshes replace the arrays. Only sizeBytes changes in place.
// Keep original row references so newly resolved sizes remain visible.
const searches = new WeakMap();

export function filterPrograms(items, query) {
  const trimmed = query.trim();
  if (!trimmed) return items;

  let search = searches.get(items);
  if (!search) {
    const text = items.map((item) =>
      `${item.name || ''} ${item.publisher || ''} ${item.browser || ''}`.toLocaleLowerCase('tr-TR'),
    );
    search = { text };
    searches.set(items, search);
  }
  if (search.query !== trimmed) {
    const needle = trimmed.toLocaleLowerCase('tr-TR');
    search.results = items.filter((_, index) => search.text[index].includes(needle));
    search.query = trimmed;
  }
  return search.results;
}
