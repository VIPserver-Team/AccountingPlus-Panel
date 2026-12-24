// Online Users with SEVERAL routers ticked (IBSng's Ras Filter grid). The server answers one router per request and its API is unchanged, so the page reads the first
// (page x size) rows of each router, merges them newest-first (the server's own order: started_at descending, then id) and cuts the page; the total is the sum of the routers' totals.
// No session is ever dropped or counted twice: a session belongs to exactly one router.
const stamp = (item) => Date.parse(item.started_at) || 0
export function newestFirst(a, b) {
  const delta = stamp(b) - stamp(a)
  if (delta) return delta
  if (a.started_at !== b.started_at) return String(a.started_at) < String(b.started_at) ? 1 : -1           // the same millisecond: the full stamp decides
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0
}
// fetchPage(at, size) -> { items, total } for ONE router; takes pages (up to 200 rows each) until `need` rows are in hand or the router has no more
export async function firstRows(fetchPage, need, size = 200) {
  const rows = []
  let total = 0
  for (let at = 1; rows.length < need; at++) {
    const body = await fetchPage(at, size)
    total = body.total
    rows.push(...body.items)
    if (!body.items.length || rows.length >= total) break
  }
  return { items: rows, total }
}
export async function mergedPage(fetchers, at, size) {
  const parts = await Promise.all(fetchers.map((fetchPage) => firstRows(fetchPage, at * size)))
  const merged = parts.flatMap((part) => part.items).sort(newestFirst)
  return { items: merged.slice((at - 1) * size, at * size), total: parts.reduce((sum, part) => sum + part.total, 0) }
}
