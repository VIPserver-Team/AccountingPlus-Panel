// The username pattern of a bulk create, expanded exactly the way the server expands it (backend/ng/domain/batch.py). It exists so the form can show the count, the
// first and the last username the moment the pattern changes; the server preview that follows is the authority (duplicates, price, wallet), and
// tests/fixtures/batch_patterns.json is run against BOTH implementations so they cannot drift apart. Error codes are the server's.
export const MAX_EXPANSION = 5000

const DIGITS = "0-9۰-۹٠-٩"               // ASCII, Persian and Arabic-Indic digits are all accepted inside the braces
const RANGE = new RegExp(`^(.*)\\{([${DIGITS}]+)-([${DIGITS}]+)\\}(.*)$`)
const USERNAME = /^[A-Za-z0-9._@-]{1,64}$/
const ascii = (digits) => digits.replace(/[۰-۹]/g, (c) => String(c.charCodeAt(0) - 0x06f0)).replace(/[٠-٩]/g, (c) => String(c.charCodeAt(0) - 0x0660))

// {ok, error, count, first, last}: never throws, so it can run on every keystroke
export function describePattern(expression) {
  const text = String(expression ?? "").trim()
  const match = RANGE.exec(text)
  if (match === null) {
    return USERNAME.test(text) ? { ok: true, error: null, count: 1, first: text, last: text } : bad("range_invalid")
  }
  const [, prefix, rawStart, rawEnd, suffix] = match
  const start = ascii(rawStart)
  const end = ascii(rawEnd)
  const width = start.length
  const first = BigInt(start)
  const last = BigInt(end)
  if (last < first) return bad("range_invalid")
  if (last - first + 1n > BigInt(MAX_EXPANSION)) return bad("batch_too_large")
  const name = (n) => `${prefix}${String(n).padStart(width, "0")}${suffix}`
  if (!USERNAME.test(name(first)) || !USERNAME.test(name(last))) return bad("username_invalid")
  return { ok: true, error: null, count: Number(last - first + 1n), first: name(first), last: name(last) }
}

function bad(error) {
  return { ok: false, error, count: 0, first: null, last: null }
}
