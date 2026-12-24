// The editing model of the Telegram Menu Builder (Owner only). Restored from the approved legacy editor (vpn-plus-classic-managed-fix: frontend/src/telegramMenu.js) and extended for
// the one persisted schema-54 model: a ROOT page (the bot's reply keyboard) plus up to 16 SUBMENU pages (inline keyboards) in a tree at most 4 levels deep. Every operation returns a NEW
// draft (it never mutates its input), so the preview can be recomputed freely and nothing reaches the bot until an explicit Save. The server (ng/telegram/panel.py `validate_menu`)
// re-validates everything and is the authority; this module only keeps the editor responsive and stops obviously invalid input early, with the same limits.
//
// A draft is `{ rows: [[item]], submenus: { <id>: { title, rows: [[item]] } } }`, an item is `{ action_id, label, emoji, visible, submenu_id? }` (`submenu_id` only on the `submenu`
// action). A page is addressed by `null` (the root) or its id. A button is addressed by its page and its row and column, because the same action may appear on several pages.

export const MAX_PER_ROW = 6          // buttons in one row
export const MAX_ROWS = 24            // rows on one page
export const MAX_PAGES = 16           // submenu pages in all
export const MAX_DEPTH = 4            // levels of submenus below the root
export const MAX_TEXT = 64            // characters of a button's composed text
export const ROLES = ["owner", "isp", "customer"]
export const BACK = "⬅️ بازگشت"
export const MAIN = "🏠 منوی اصلی"
const PAGE_ID = /^[a-z][a-z0-9_-]{0,23}$/

export const buttonText = (item) => ((item.emoji || "") + " " + (item.label || "")).trim()
// the page a button opens: a `submenu` button its own page, the stable `users` button always the page `users`
export const childOf = (item) => (item.action_id === "submenu" ? item.submenu_id || null : item.action_id === "users" ? "users" : null)

const copyItem = (item) => {
  const out = { action_id: item.action_id, label: item.label ?? "", emoji: item.emoji ?? "", visible: item.visible !== false }
  if (item.action_id === "submenu" && item.submenu_id) out.submenu_id = item.submenu_id
  return out
}
const copyRows = (rows) => (rows || []).map((row) => row.map(copyItem))

// the document the server returns (or a draft) -> a draft of exactly the editable parts
export function cloneDraft(doc) {
  const submenus = {}
  for (const [id, page] of Object.entries(doc?.submenus || {})) submenus[id] = { title: page.title, rows: copyRows(page.rows) }
  return { rows: copyRows(doc?.rows), submenus }
}
// the PUT body: both rows and submenus from the same draft, plus the revision the draft was made from
export const draftBody = (draft, revision) => ({ ...cloneDraft(draft), expected_revision: revision })
// two drafts are the same when they would save the same bytes (page order does not matter)
export function sameDraft(a, b) {
  const canon = (draft) => {
    const d = cloneDraft(draft)
    return JSON.stringify({ rows: d.rows, submenus: Object.fromEntries(Object.keys(d.submenus).sort().map((id) => [id, d.submenus[id]])) })
  }
  return canon(a) === canon(b)
}

export const rowsOf = (draft, page) => (page === null || page === undefined ? draft.rows : draft.submenus[page]?.rows || [])
function withRows(draft, page, rows) {
  const next = cloneDraft(draft)
  if (page === null || page === undefined) next.rows = rows
  else if (next.submenus[page]) next.submenus[page].rows = rows
  return next
}
const dropEmpty = (rows) => rows.filter((row) => row.length > 0)
export const itemAt = (draft, page, r, c) => rowsOf(draft, page)[r]?.[c] || null
export const countButtons = (draft) => rowsOf(draft, null).flat().length + Object.values(draft.submenus).reduce((sum, page) => sum + page.rows.flat().length, 0)

// ---- the page tree ------------------------------------------------------------------------------------------------------------------
// every page with its parent and depth, in the order a person walks the menu (root buttons first, a page's children right after it)
export function pageTree(draft) {
  const out = []
  const seen = new Set()
  const walk = (page, depth) => {                                  // a page's buttons open its children: the page being walked IS their parent
    for (const row of rowsOf(draft, page)) {
      for (const item of row) {
        const child = childOf(item)
        if (child && draft.submenus[child] && !seen.has(child)) {
          seen.add(child)
          out.push({ id: child, title: draft.submenus[child].title, parent: page ?? null, depth })
          walk(child, depth + 1)
        }
      }
    }
  }
  walk(null, 1)
  return out
}
export const parentOf = (draft, id) => pageTree(draft).find((p) => p.id === id)?.parent ?? null
// a page and everything below it
export function descendants(draft, id) {
  const tree = pageTree(draft)
  const out = [id]
  let grew = true
  while (grew) {
    grew = false
    for (const p of tree) if (!out.includes(p.id) && out.includes(p.parent)) { out.push(p.id); grew = true }
  }
  return out
}
export const depthOf = (draft, id) => (id === null || id === undefined ? 0 : pageTree(draft).find((p) => p.id === id)?.depth ?? 0)
export const pageTitle = (draft, id, rootTitle = "") => (id === null || id === undefined ? rootTitle : draft.submenus[id]?.title || id)

// ---- buttons ------------------------------------------------------------------------------------------------------------------------
export function updateItem(draft, page, r, c, patch) {
  const rows = copyRows(rowsOf(draft, page))
  if (!rows[r]?.[c]) return draft
  rows[r][c] = copyItem({ ...rows[r][c], ...patch })
  return withRows(draft, page, rows)
}

// Legacy arrows: left/right swap inside the row; up/down take the button to the row above/below (at its end when that row has room, otherwise as a new row next to it).
export function nudge(draft, page, r, c, dir) {
  const rows = copyRows(rowsOf(draft, page))
  const item = rows[r]?.[c]
  if (!item) return draft
  if (dir === "left" || dir === "right") {
    const to = dir === "left" ? c - 1 : c + 1
    if (to < 0 || to >= rows[r].length) return draft
    ;[rows[r][c], rows[r][to]] = [rows[r][to], rows[r][c]]
    return withRows(draft, page, rows)
  }
  const target = dir === "up" ? r - 1 : r + 1
  rows[r].splice(c, 1)
  if (target < 0) rows.unshift([item])
  else if (target >= rows.length) rows.push([item])
  else if (rows[target].length < MAX_PER_ROW) rows[target].push(item)
  else rows.splice(dir === "up" ? target + 1 : target, 0, [item])
  return withRows(draft, page, dropEmpty(rows))
}

// Move one button anywhere: `to = { page, row, col }` puts it before column `col` of row `row` (col past the end appends); `to = { page, newRow: index }` makes a row of its own at that index.
// Returns the new draft, or throws an Error whose message is a code: `telegram_menu_size` (the target row is full), `telegram_menu_submenu` (a submenu cannot move into itself or below itself).
export function moveButton(draft, from, to) {
  const fromPage = from.page ?? null, toPage = to.page ?? null
  const source = copyRows(rowsOf(draft, fromPage))
  const item = source[from.r]?.[from.c]
  if (!item) return draft
  const child = childOf(item)
  if (child && (toPage === child || descendants(draft, child).includes(toPage))) throw new Error("telegram_menu_submenu")
  const same = fromPage === toPage
  const MARK = { mark: true }                                       // keeps every original index valid until the move is done
  source[from.r][from.c] = MARK
  const target = same ? source : copyRows(rowsOf(draft, toPage))
  const live = (line) => line.filter((x) => x !== MARK)
  const clamp = (n, low, high) => Math.max(low, Math.min(n, high))
  if (to.newRow !== undefined) {
    if (target.filter((line) => live(line).length > 0).length >= MAX_ROWS) throw new Error("telegram_menu_size")
    target.splice(clamp(to.newRow, 0, target.length), 0, [item])
  } else {
    const line = target[clamp(to.row, 0, Math.max(0, target.length - 1))]
    if (!line) {
      if (target.length >= MAX_ROWS) throw new Error("telegram_menu_size")
      target.push([item])
    } else {
      if (live(line).length >= MAX_PER_ROW) throw new Error("telegram_menu_size")
      line.splice(clamp(to.col ?? line.length, 0, line.length), 0, item)
    }
  }
  const clean = (rows) => dropEmpty(rows.map(live))
  let next = withRows(draft, fromPage, clean(source))
  if (!same) next = withRows(next, toPage, clean(target))
  return next
}

// Remove a button from its page. A button that opens a page takes that page, and everything below it, with it: no page may be left without a parent.
export function removeButton(draft, page, r, c) {
  const rows = copyRows(rowsOf(draft, page))
  const item = rows[r]?.[c]
  if (!item) return draft
  const child = childOf(item)
  const gone = child && draft.submenus[child] ? descendants(draft, child) : []      // worked out BEFORE the opener goes: afterwards the pages below it are no longer reachable
  rows[r].splice(c, 1)
  const next = withRows(draft, page, dropEmpty(rows))
  for (const id of gone) delete next.submenus[id]
  return next
}
function dropPageOnly(draft, id) {
  const next = cloneDraft(draft)
  for (const page of descendants(draft, id)) delete next.submenus[page]
  return next
}

// What the pool offers on a page: catalog actions not already there. `submenu` can always be added (up to 16 pages); `users` only while no `users` page exists.
export function poolFor(draft, page, catalog) {
  const here = new Set(rowsOf(draft, page).flat().map((item) => item.action_id))
  const hasUsers = Object.prototype.hasOwnProperty.call(draft.submenus, "users")
  return (catalog || []).filter((entry) => {
    if (entry.action_id === "submenu") return Object.keys(draft.submenus).length < MAX_PAGES && depthOf(draft, page) < MAX_DEPTH
    if (entry.action_id === "users") return !hasUsers && !here.has("users")
    return !here.has(entry.action_id)
  })
}

// a fresh page id and title that nothing uses yet
function freshPage(draft) {
  let n = 1
  while (draft.submenus["menu" + n]) n += 1
  return { id: "menu" + n, n }
}
export function addButton(draft, page, entry) {
  if (!entry) return draft
  const rows = copyRows(rowsOf(draft, page))
  let next = draft
  let item
  if (entry.action_id === "submenu") {
    if (Object.keys(draft.submenus).length >= MAX_PAGES || depthOf(draft, page) >= MAX_DEPTH) throw new Error("telegram_menu_size")
    const { id, n } = freshPage(draft)
    next = cloneDraft(draft)
    next.submenus[id] = { title: "زیرمنو" + (n > 1 ? " " + n : ""), rows: [] }
    item = { action_id: "submenu", label: "📂 زیرمنو" + (n > 1 ? " " + n : ""), emoji: "", visible: true, submenu_id: id }
  } else if (entry.action_id === "users") {
    if (Object.prototype.hasOwnProperty.call(draft.submenus, "users")) throw new Error("telegram_menu_action")
    next = cloneDraft(draft)
    next.submenus.users = { title: "👤 کاربران", rows: [] }
    item = { action_id: "users", label: entry.label, emoji: "", visible: true }
  } else {
    item = { action_id: entry.action_id, label: entry.label, emoji: "", visible: true }
  }
  const base = copyRows(rowsOf(next, page))
  const last = base[base.length - 1]
  if (last && last.length < MAX_PER_ROW) last.push(item)
  else { if (base.length >= MAX_ROWS) throw new Error("telegram_menu_size"); base.push([item]) }
  return withRows(next, page, base)
}

// ---- rows ---------------------------------------------------------------------------------------------------------------------------
export function moveRow(draft, page, r, dir) {
  const rows = copyRows(rowsOf(draft, page))
  const to = dir === "up" ? r - 1 : r + 1
  if (!rows[r] || to < 0 || to >= rows.length) return draft
  ;[rows[r], rows[to]] = [rows[to], rows[r]]
  return withRows(draft, page, rows)
}
export function splitRow(draft, page, r, c) {              // the buttons from column c on become a row of their own, right below
  const rows = copyRows(rowsOf(draft, page))
  if (!rows[r] || c <= 0 || c >= rows[r].length) return draft
  if (rows.length >= MAX_ROWS) throw new Error("telegram_menu_size")
  rows.splice(r + 1, 0, rows[r].splice(c))
  return withRows(draft, page, rows)
}
export function mergeRows(draft, page, r) {                // row r+1 joins row r when they fit together
  const rows = copyRows(rowsOf(draft, page))
  if (!rows[r] || !rows[r + 1]) return draft
  if (rows[r].length + rows[r + 1].length > MAX_PER_ROW) throw new Error("telegram_menu_size")
  rows[r].push(...rows.splice(r + 1, 1)[0])
  return withRows(draft, page, rows)
}
export function removeRow(draft, page, r) {
  let next = draft
  const row = rowsOf(draft, page)[r] || []
  for (let c = row.length - 1; c >= 0; c -= 1) next = removeButton(next, page, r, c)
  return next
}

// ---- pages --------------------------------------------------------------------------------------------------------------------------
export function renamePage(draft, id, title) {
  if (!draft.submenus[id]) return draft
  const next = cloneDraft(draft)
  next.submenus[id].title = title
  return next
}
// deleting a page also removes the button that opens it and every page below it
export function deletePage(draft, id) {
  if (!draft.submenus[id]) return draft
  const tree = pageTree(draft)
  const from = tree.find((p) => p.id === id)
  let next = draft
  const parentRows = rowsOf(draft, from ? from.parent : null)
  for (let r = 0; r < parentRows.length; r += 1) {
    const c = parentRows[r].findIndex((item) => childOf(item) === id)
    if (c !== -1) { next = removeButton(next, from ? from.parent : null, r, c); return next }
  }
  return dropPageOnly(next, id)
}

// ---- the same checks the server makes ------------------------------------------------------------------------------------------------
// Returns problems as { code, page?, text? }; the component turns them into words. Empty: the draft looks valid. `catalog` limits the actions to the role's own.
export function validateDraft(draft, catalog) {
  const problems = []
  const known = new Set((catalog || []).map((entry) => entry.action_id))
  const ids = Object.keys(draft.submenus)
  if (ids.length > MAX_PAGES) problems.push({ code: "pages" })
  for (const id of ids) {
    if (!PAGE_ID.test(id)) problems.push({ code: "pageId", page: id })
    if (!String(draft.submenus[id].title || "").trim()) problems.push({ code: "pageTitle", page: id })
  }
  const parents = {}
  const checkPage = (page) => {
    const rows = rowsOf(draft, page)
    if (rows.length > MAX_ROWS) problems.push({ code: "rows", page })
    const seen = new Set()
    const visible = new Set()
    for (const row of rows) {
      if (row.length < 1 || row.length > MAX_PER_ROW) problems.push({ code: "perRow", page })
      for (const item of row) {
        const child = childOf(item)
        if (known.size && !known.has(item.action_id)) problems.push({ code: "action", page, text: item.action_id })
        const identity = item.action_id + "|" + (child || "")
        if (seen.has(identity)) problems.push({ code: "duplicateAction", page, text: buttonText(item) })
        seen.add(identity)
        const text = buttonText(item)
        if (!String(item.label || "").trim()) problems.push({ code: "emptyLabel", page })
        else if (text.length > MAX_TEXT) problems.push({ code: "tooLong", page, text })
        else if (text.startsWith("/")) problems.push({ code: "slash", page, text })
        if (item.visible && text) {
          if (visible.has(text)) problems.push({ code: "duplicateText", page, text })
          visible.add(text)
        }
        if (item.action_id === "submenu" || item.action_id === "users") {
          if (!child || !draft.submenus[child] || child in parents) problems.push({ code: "submenu", page, text })
          else parents[child] = page
        }
      }
    }
  }
  checkPage(null)
  for (const id of ids) checkPage(id)
  for (const id of ids) {
    const steps = new Set()
    let at = id
    while (at !== null && at !== undefined) {
      if (!(at in parents) || steps.has(at) || steps.size === MAX_DEPTH) { problems.push({ code: "depth", page: id }); break }
      steps.add(at)
      at = parents[at]
    }
  }
  if (!rowsOf(draft, null).flat().some((item) => item.visible)) problems.push({ code: "emptyRoot" })     // legacy rule: a menu with nothing visible would leave the bot with no keyboard
  return problems
}

// ---- the preview ---------------------------------------------------------------------------------------------------------------------
// What Telegram shows for one page: the root as a REPLY keyboard (the persistent keyboard under the chat), a submenu as an INLINE keyboard under its message with one navigation row
// appended (Back, then Main Menu). Hidden buttons and rows left empty are dropped; the text is exactly emoji + space + label. `child` is where a button leads, for walking the preview.
export function previewPage(draft, page) {
  const rows = rowsOf(draft, page)
    .map((row) => row.filter((item) => item.visible).map((item) => ({ text: buttonText(item), child: childOf(item) && draft.submenus[childOf(item)] ? childOf(item) : null, action: item.action_id })))
    .filter((row) => row.length > 0)
  const inline = page !== null && page !== undefined
  return { kind: inline ? "inline" : "reply", title: inline ? draft.submenus[page]?.title || "" : "", rows, nav: inline ? [{ text: BACK, to: parentOf(draft, page) }, { text: MAIN, to: null }] : null }
}

// ---- what changed since the last save ------------------------------------------------------------------------------------------------
// Entries: { kind: added | removed | renamed | moved | hidden | shown | pageAdded | pageRemoved | pageRenamed, page, from?, to? }; the component words them.
export function diffDrafts(saved, draft) {
  const out = []
  const index = (d, page) => {
    const map = new Map()
    rowsOf(d, page).forEach((row, r) => row.forEach((item, c) => map.set(item.action_id + "|" + (childOf(item) || ""), { text: buttonText(item), visible: item.visible, r, c })))
    return map
  }
  const pages = [null, ...new Set([...Object.keys(saved.submenus), ...Object.keys(draft.submenus)])]
  for (const page of pages) {
    if (page !== null) {
      if (!saved.submenus[page]) { out.push({ kind: "pageAdded", page, to: draft.submenus[page].title }); continue }
      if (!draft.submenus[page]) { out.push({ kind: "pageRemoved", page, from: saved.submenus[page].title }); continue }
      if (saved.submenus[page].title !== draft.submenus[page].title) out.push({ kind: "pageRenamed", page, from: saved.submenus[page].title, to: draft.submenus[page].title })
    }
    const before = index(saved, page), after = index(draft, page)
    for (const [key, now] of after) {
      const was = before.get(key)
      if (!was) { out.push({ kind: "added", page, to: now.text }); continue }
      if (was.text !== now.text) out.push({ kind: "renamed", page, from: was.text, to: now.text })
      if (was.visible !== now.visible) out.push({ kind: now.visible ? "shown" : "hidden", page, to: now.text })
      if (was.r !== now.r || was.c !== now.c) out.push({ kind: "moved", page, to: now.text })
    }
    for (const [key, was] of before) if (!after.has(key)) out.push({ kind: "removed", page, from: was.text })
  }
  return out
}

// ---- for the history list ----------------------------------------------------------------------------------------------------------
export const summarizeDoc = (doc) => ({ buttons: countButtons(doc), pages: Object.keys(doc.submenus || {}).length })

// ---- who sees which menu ------------------------------------------------------------------------------------------------------------
// The bot decides by the PAIRED ADMINISTRATOR, not by the tab being edited (backend workflows._menu_role): a chat gets the central-management menu only when its administrator is an
// owner AND the bot is owned by an owner; every other chat gets the ISP menu. detail = GET /api/telegram/bots/{id}; admins = GET /api/admins items.
export const menuRoleFor = (adminRole, botOwnerRole) => (adminRole === "owner" && botOwnerRole === "owner" ? "owner" : "isp")

// -> { known, operators: [{ id, name, telegram, role }], roles }; `known` is false when a role could not be read, and then nothing is claimed.
export function effectiveMenus(detail, admins) {
  const byId = new Map((admins || []).map((admin) => [admin.id, admin]))
  const ownerRole = byId.get(detail?.owner_admin_id)?.role
  const operators = (detail?.operators || []).map((op) => {
    const adminRole = byId.get(op.admin_id)?.role
    return { id: op.id, name: op.username || "", telegram: op.telegram_username || "", role: adminRole && ownerRole ? menuRoleFor(adminRole, ownerRole) : null }
  })
  const known = !!detail && !!ownerRole && operators.every((op) => op.role)
  return { known, operators, roles: ROLES.filter((r) => operators.some((op) => op.role === r)) }
}

