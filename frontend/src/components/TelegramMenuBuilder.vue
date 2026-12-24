<script setup>
// Telegram -> Bot menu (Owner only): the graphical Menu Builder restored from the approved legacy editor, on the one persisted schema-54 model of the backend (/api/telegram/menus/{role}).
// Three menu types (central management, ISP, customer), an optional exact bot, a root page (the bot's reply keyboard) and nested submenu pages (inline keyboards), buttons you add, rename,
// give an emoji and an action, show or hide, and place by arrows or by dragging. The editor works on a LOCAL DRAFT: nothing reaches the bot until Save. The server re-validates everything
// and is the authority; the preview is a preview of the draft, not Telegram. All the editing logic is in ../telegramMenu.js (unit-tested in Node).
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue"
import { api } from "../api"
import { formatStamp } from "../format"
import { errorText, t } from "../i18n"
import { post } from "../manage"
import * as M from "../telegramMenu"
import ConfirmDialog from "./ConfirmDialog.vue"

const emit = defineEmits(["dirty"])

const role = ref("owner")
const botId = ref("")                           // "" = the default layout every bot without its own uses
const bots = ref([])
const admins = ref(null)                        // GET /api/admins items, read once: the roles that decide which menu a paired chat gets
const effective = ref(null)                     // { known, operators, roles } for the selected bot (see M.effectiveMenus), null when no bot is selected or it could not be read
let effectiveRun = 0
const doc = ref(null)                           // what the server holds: { rows, submenus, revision, history, catalog }
const draft = ref({ rows: [], submenus: {} })   // what is being edited
const page = ref(null)                          // the page on the canvas: null (the main menu) or a submenu id
const sel = ref(null)                           // { page, key }: the selected button, found again after every edit by its identity
const previewAt = ref(null)                     // the page the preview shows
const busy = ref(false)
const error = ref("")
const notice = ref("")
const loadError = ref("")
const conflict = ref(null)                      // { revision, doc } when a save found a newer version
const confirming = ref(null)                    // previous | default | switch | page | remove
const pendingSwitch = ref(null)
const removing = ref(null)                      // { page, r, c, name } awaiting an answer
const dragFrom = ref(null)

const f = (key, vars = {}) => Object.entries(vars).reduce((text, [name, value]) => text.replaceAll("{" + name + "}", String(value ?? "")), t(key))
const catalog = computed(() => doc.value?.catalog || [])
const dirty = computed(() => !!doc.value && !M.sameDraft(draft.value, doc.value))
const problems = computed(() => (doc.value ? M.validateDraft(draft.value, catalog.value) : []))
const changes = computed(() => (doc.value ? M.diffDrafts(doc.value, draft.value) : []))
const tree = computed(() => M.pageTree(draft.value))
const rows = computed(() => M.rowsOf(draft.value, page.value))
const pool = computed(() => M.poolFor(draft.value, page.value, catalog.value))
const identity = (item) => item.action_id + "|" + (M.childOf(item) || "")
const pos = computed(() => {
  if (!sel.value) return null
  const list = M.rowsOf(draft.value, sel.value.page)
  for (let r = 0; r < list.length; r += 1) for (let c = 0; c < list[r].length; c += 1) if (identity(list[r][c]) === sel.value.key) return { r, c }
  return null
})
const item = computed(() => (pos.value ? M.itemAt(draft.value, sel.value.page, pos.value.r, pos.value.c) : null))
const entry = computed(() => (item.value ? catalog.value.find((e) => e.action_id === item.value.action_id) || null : null))
const structural = computed(() => !!item.value && (item.value.action_id === "submenu" || item.value.action_id === "users"))
const childPage = computed(() => (item.value ? M.childOf(item.value) : null))
const actionChoices = computed(() => {                         // another ordinary action for this button: not one already on the page, not a structural one
  if (!item.value || structural.value) return []
  const here = new Set(rows.value.flat().map((x) => x.action_id))
  return catalog.value.filter((e) => e.action_id !== "submenu" && e.action_id !== "users" && (e.action_id === item.value.action_id || !here.has(e.action_id)))
})
const pv = computed(() => M.previewPage(draft.value, previewAt.value))
const pageName = (id) => (id === null || id === undefined ? t("mb_root") : draft.value.submenus[id]?.title || doc.value?.submenus?.[id]?.title || id)
const botName = (bot) => bot.name || bot.username || bot.id.slice(0, 8)
const roleLabel = (r) => t("mb_role_" + r)
const effectiveLine = computed(() => (effective.value?.operators || []).map((op) => (op.name || "?") + (op.telegram ? " (@" + op.telegram + ")" : "") + " → " + roleLabel(op.role)).join(" · "))
// the tab being edited is one no paired chat of this bot gets (the live failure: the Owner menu edited for a bot whose only chat belongs to an ISP administrator)
const mismatch = computed(() => (botId.value && effective.value?.known && effective.value.operators.length && role.value !== "customer" && !effective.value.roles.includes(role.value) ? effective.value.roles[0] : null))
const goEffective = () => { const next = mismatch.value; if (next) chooseRole(next) }
const problemText = (p) => f("mb_p_" + p.code, { page: p.page ? pageName(p.page) : "", text: p.text || "" })
const changeText = (c) => f("mb_c_" + c.kind, { from: c.from, to: c.to }) + (c.page ? f("mb_inPage", { name: pageName(c.page) }) : "")
const summary = (d) => M.summarizeDoc({ rows: d.rows || [], submenus: d.submenus || {} })
const historyRows = computed(() => (doc.value?.history || []).map((entryRow, index) => ({ ...entryRow, ...summary(entryRow), next: index === 0 })))

// ---- loading ------------------------------------------------------------------------------------------------------------------------
const scope = (extra = {}) => {
  const query = new URLSearchParams(extra)
  if (botId.value) query.set("bot_id", botId.value)
  const text = query.toString()
  return text ? "?" + text : ""
}
async function load(keepPage = false) {
  loadError.value = ""
  try {
    const out = await api(`/api/telegram/menus/${role.value}${scope()}`)
    doc.value = out
    draft.value = M.cloneDraft(out)
    if (!keepPage || (page.value !== null && !draft.value.submenus[page.value])) page.value = null
    sel.value = null
    previewAt.value = page.value
    conflict.value = null
  } catch (exc) { doc.value = null; loadError.value = exc.status === 403 || exc.message === "permission" ? "forbidden" : exc.message }
}
async function loadBots() { try { bots.value = (await api("/api/telegram/bots")).items || [] } catch { bots.value = [] } }
async function loadEffective() {
  const mine = ++effectiveRun
  effective.value = null
  if (!botId.value) return
  try {
    if (!admins.value) admins.value = (await api("/api/admins")).items || []
    const detail = await api("/api/telegram/bots/" + botId.value)
    if (mine === effectiveRun) effective.value = M.effectiveMenus(detail, admins.value)
  } catch { /* nothing is claimed about who sees the menu when it cannot be read */ }
}
onMounted(async () => { await Promise.all([load(), loadBots()]) })

// ---- switching the menu type or the bot while a draft exists ---------------------------------------------------------------------------
function requestSwitch(apply) {
  if (dirty.value) { pendingSwitch.value = apply; confirming.value = "switch"; return }
  apply()
}
const chooseRole = (next) => { if (next !== role.value) requestSwitch(() => { role.value = next; return load() }) }
function chooseBot(event) {
  const next = event.target.value
  event.target.value = botId.value
  if (next !== botId.value) requestSwitch(() => { botId.value = next; loadEffective(); return load() })
}
async function confirmSwitch() { const apply = pendingSwitch.value; confirming.value = null; pendingSwitch.value = null; if (apply) await apply() }

// ---- editing ------------------------------------------------------------------------------------------------------------------------
function mutate(change) {
  error.value = ""
  notice.value = ""
  try { draft.value = change(draft.value) } catch (exc) { error.value = errorText(exc.message) }
}
function select(it, onPage = page.value) { sel.value = { page: onPage, key: identity(it) } }
function selectPage(id) { page.value = id; sel.value = null; previewAt.value = id }
function setField(patch) {
  if (!pos.value) return
  const { r, c } = pos.value
  mutate((d) => M.updateItem(d, sel.value.page, r, c, patch))
}
function changeAction(id) {
  if (!item.value || !pos.value) return
  const next = catalog.value.find((e) => e.action_id === id)
  const { r, c } = pos.value
  const keepsDefault = entry.value && item.value.label === entry.value.label
  mutate((d) => M.updateItem(d, sel.value.page, r, c, { action_id: id, label: keepsDefault && next ? next.label : item.value.label }))
  sel.value = { page: sel.value.page, key: id + "|" }
}
function nudgeSel(dir) {
  if (!pos.value) return
  const { r, c } = pos.value
  mutate((d) => M.nudge(d, sel.value.page, r, c, dir))
}
function moveToRow(event) {
  const value = event.target.value
  event.target.value = ""
  if (!pos.value || value === "") return
  const { r, c } = pos.value
  mutate((d) => M.moveButton(d, { page: sel.value.page, r, c }, value === "new" ? { page: sel.value.page, newRow: M.rowsOf(d, sel.value.page).length } : { page: sel.value.page, row: Number(value) }))
}
function splitSel() { if (pos.value) mutate((d) => M.splitRow(d, sel.value.page, pos.value.r, pos.value.c)) }
function askRemove() {
  if (!pos.value) return
  const { r, c } = pos.value
  const child = childPage.value
  if (child && draft.value.submenus[child] && (M.descendants(draft.value, child).length > 1 || draft.value.submenus[child].rows.length)) { removing.value = { page: sel.value.page, r, c, name: M.buttonText(item.value) }; confirming.value = "remove"; return }
  doRemove({ page: sel.value.page, r, c })
}
function doRemove(target) {
  confirming.value = null
  removing.value = null
  mutate((d) => M.removeButton(d, target.page, target.r, target.c))
  sel.value = null
}
function addEntry(e) {
  const before = new Set(rows.value.flat().map(identity))
  mutate((d) => M.addButton(d, page.value, e))
  const added = M.rowsOf(draft.value, page.value).flat().find((x) => !before.has(identity(x)))
  if (added) select(added)
}
const rowUp = (r) => mutate((d) => M.moveRow(d, page.value, r, "up"))
const rowDown = (r) => mutate((d) => M.moveRow(d, page.value, r, "down"))
const rowMerge = (r) => mutate((d) => M.mergeRows(d, page.value, r))
const rowRemove = (r) => { mutate((d) => M.removeRow(d, page.value, r)); sel.value = null }
function renamePage(event) { if (page.value !== null) mutate((d) => M.renamePage(d, page.value, event.target.value)) }
function askDeletePage() { confirming.value = "page" }
function doDeletePage() {
  confirming.value = null
  const id = page.value
  mutate((d) => M.deletePage(d, id))
  selectPage(null)
}

// ---- dragging: a button onto a row (at its end), before another button, or onto a gap (a row of its own) ---------------------------------------
function dragStart(event, r, c) {
  dragFrom.value = { page: page.value, r, c }
  try { event.dataTransfer.setData("text/plain", r + "," + c); event.dataTransfer.effectAllowed = "move" } catch { /* the state above is what counts */ }
}
function drop(target) {
  const from = dragFrom.value
  dragFrom.value = null
  if (!from) return
  const moved = M.itemAt(draft.value, from.page, from.r, from.c)
  mutate((d) => M.moveButton(d, from, { page: page.value, ...target }))
  if (moved) select(moved)
}
const dropOnRow = (r) => drop({ row: r })
const dropBefore = (r, c) => drop({ row: r, col: c })
const dropNewRow = (index) => drop({ newRow: index })

// ---- the preview --------------------------------------------------------------------------------------------------------------------
const tap = (key) => { if (key.child) previewAt.value = key.child }
const navigate = (to) => { previewAt.value = to }
watch(() => draft.value, () => { if (previewAt.value !== null && !draft.value.submenus[previewAt.value]) previewAt.value = null })

// ---- saving, restoring, conflicts ---------------------------------------------------------------------------------------------------
async function guard(work) {
  busy.value = true
  error.value = ""
  notice.value = ""
  try { await work() } catch (exc) {
    if (exc.status === 409 || exc.message === "telegram_menu_revision_conflict") {
      try { const newer = await api(`/api/telegram/menus/${role.value}${scope()}`); conflict.value = { revision: newer.revision, doc: newer } } catch { conflict.value = { revision: doc.value.revision, doc: doc.value } }
    } else error.value = errorText(exc.message)
  } finally { busy.value = false }
}
async function save() {
  if (!doc.value || !dirty.value || problems.value.length) return
  await guard(async () => {
    const out = await api(`/api/telegram/menus/${role.value}${scope()}`, { method: "PUT", body: JSON.stringify(M.draftBody(draft.value, doc.value.revision)) })
    await load(true)                                                            // read back what the server now holds
    notice.value = f("mb_savedMsg", { n: out.revision }) + " " + f("mb_readBack", { buttons: M.countButtons(doc.value), pages: Object.keys(doc.value.submenus).length, n: doc.value.revision })
  })
}
async function restore(kind) {
  confirming.value = null
  await guard(async () => {
    const out = await post(`/api/telegram/menus/${role.value}/restore-${kind}${scope({ expected_revision: doc.value.revision })}`)
    await load(false)
    notice.value = f(kind === "previous" ? "mb_restoredPrev" : "mb_restoredDefault", { n: out.revision })
  })
}
function revert() { if (!doc.value) return; draft.value = M.cloneDraft(doc.value); sel.value = null; error.value = ""; notice.value = t("mb_revertedMsg"); if (page.value !== null && !draft.value.submenus[page.value]) selectPage(null) }
function loadNewer() { const newer = conflict.value.doc; doc.value = newer; draft.value = M.cloneDraft(newer); selectPage(null); conflict.value = null }
function keepMine() { doc.value = { ...conflict.value.doc, catalog: conflict.value.doc.catalog || doc.value.catalog }; conflict.value = null }       // the next Save is made against the newer revision, on purpose

watch(dirty, (value) => emit("dirty", value), { immediate: true })
const warn = (event) => { if (dirty.value) { event.preventDefault(); event.returnValue = "" } }
onMounted(() => window.addEventListener("beforeunload", warn))
onBeforeUnmount(() => window.removeEventListener("beforeunload", warn))
</script>

<template>
  <section class="card mb" data-testid="menu-builder">
    <div class="card-head">{{ t('mb_title') }}</div>
    <p class="hint">{{ t('mb_lead') }}</p>

    <p v-if="loadError === 'forbidden'" class="error" role="alert" data-testid="menu-forbidden">{{ t('mb_forbidden') }}</p>
    <p v-else-if="loadError" class="error" role="alert" data-testid="menu-error">{{ errorText(loadError) }}</p>
    <p v-else-if="!doc" class="hint">{{ t('mb_loading') }}</p>

    <template v-else>
      <div class="mb-bar">
        <div class="mb-tabs" role="tablist" :aria-label="t('mb_roles')" data-testid="menu-roles">
          <button v-for="r in M.ROLES" :key="r" type="button" role="tab" :data-role="r" :class="{ on: role === r }" :aria-selected="role === r" @click="chooseRole(r)">{{ roleLabel(r) }}</button>
        </div>
        <label class="mb-bot">{{ t('mb_bot') }}
          <select :value="botId" data-field="menu-bot" @change="chooseBot">
            <option value="">{{ t('mb_botAll') }}</option>
            <option v-for="bot in bots" :key="bot.id" :value="bot.id">{{ botName(bot) }}</option>
          </select>
        </label>
        <span class="chip" data-field="menu-revision">{{ doc.revision ? f('mb_revision', { n: doc.revision }) : t('mb_neverSaved') }}</span>
        <button type="button" class="quiet" :disabled="busy" data-action="menu-reload" @click="requestSwitch(() => { loadEffective(); return load(true) })">{{ t('mb_reload') }}</button>
      </div>
      <p class="hint">{{ t('mb_botNote') }}</p>
      <div v-if="botId && effective && effective.known" class="notice mb-effective" role="note" data-testid="menu-effective"><div>
        <template v-if="!effective.operators.length"><b data-field="effective-none">{{ t('mb_eff_none') }}</b></template>
        <template v-else><b>{{ f('mb_eff_line', { who: effectiveLine }) }}</b><br /><span class="muted">{{ t('mb_eff_why') }}</span></template>
        <div v-if="mismatch" class="mb-mismatch" data-testid="menu-role-mismatch">
          <b>{{ t('mb_mm_title') }}</b><br />{{ f('mb_mm_body', { effective: roleLabel(mismatch), current: roleLabel(role) }) }}
          <div class="row"><button type="button" class="primary" data-action="menu-go-effective" @click="goEffective">{{ f('mb_mm_go', { effective: roleLabel(mismatch) }) }}</button></div>
        </div>
      </div></div>

      <p v-if="error" class="error" role="alert" data-testid="menu-error">{{ error }}</p>
      <p v-if="notice" class="notice" role="status" data-testid="menu-notice"><span>{{ notice }}</span></p>
      <div v-if="conflict" class="notice mb-conflict" role="alert" data-testid="menu-conflict"><div>
        <b>{{ t('mb_conflictTitle') }}</b><br />{{ f('mb_conflictBody', { n: conflict.revision }) }}
        <div class="row">
          <button type="button" class="primary" data-action="conflict-load" @click="loadNewer">{{ t('mb_conflictLoad') }}</button>
          <button type="button" class="quiet" data-action="conflict-keep" @click="keepMine">{{ t('mb_conflictKeep') }}</button>
        </div>
      </div></div>

      <div class="mb-grid">
        <!-- the pages -->
        <div class="mb-pages" data-testid="menu-pages">
          <h3>{{ t('mb_pages') }}</h3>
          <button type="button" class="mb-page" :class="{ on: page === null }" data-page="root" @click="selectPage(null)">{{ t('mb_root') }}<small>{{ t('mb_rootKind') }}</small></button>
          <button v-for="p in tree" :key="p.id" type="button" class="mb-page" :class="{ on: page === p.id }" :style="{ paddingInlineStart: 10 + p.depth * 14 + 'px' }" :data-page="p.id" @click="selectPage(p.id)">{{ p.title }}<small>{{ f('mb_buttonsIn', { n: M.rowsOf(draft, p.id).flat().length }) }}</small></button>
          <template v-if="page !== null && draft.submenus[page]">
            <label>{{ t('mb_pageTitle') }}<input :value="draft.submenus[page].title" maxlength="64" data-field="page-title" @input="renamePage" /></label>
            <button type="button" class="danger" data-action="page-delete" @click="askDeletePage">{{ t('mb_pageDelete') }}</button>
          </template>
        </div>

        <!-- the canvas, the pool and the selected button -->
        <div class="mb-canvas">
          <h3>{{ t('mb_structure') }} · <small>{{ pageName(page) }} <span class="muted">({{ page === null ? t('mb_rootKind') : t('mb_pageKind') }})</span></small></h3>
          <p v-if="!rows.length" class="hint" data-testid="menu-empty-page">{{ t('mb_noButtons') }}</p>
          <div class="mb-rows" dir="ltr">
            <template v-for="(row, ri) in rows" :key="ri">
              <div class="mb-gap" :data-drop-new="ri" :title="t('mb_newRowHere')" @dragover.prevent @drop.prevent="dropNewRow(ri)" />
              <div class="mb-rowline" :data-row="ri">
                <div class="mb-rowtools" dir="auto">
                  <span class="muted">{{ f('mb_row', { n: ri + 1 }) }}</span>
                  <button type="button" class="quiet icon" :disabled="ri === 0" :title="t('mb_rowUp')" :aria-label="t('mb_rowUp')" data-action="row-up" @click="rowUp(ri)">↑</button>
                  <button type="button" class="quiet icon" :disabled="ri === rows.length - 1" :title="t('mb_rowDown')" :aria-label="t('mb_rowDown')" data-action="row-down" @click="rowDown(ri)">↓</button>
                  <button type="button" class="quiet icon" :disabled="ri === rows.length - 1" :title="t('mb_rowMerge')" :aria-label="t('mb_rowMerge')" data-action="row-merge" @click="rowMerge(ri)">⇅</button>
                  <button type="button" class="quiet icon" :title="t('mb_rowRemove')" :aria-label="t('mb_rowRemove')" data-action="row-remove" @click="rowRemove(ri)">✕</button>
                </div>
                <div class="mb-row" @dragover.prevent @drop.prevent="dropOnRow(ri)">
                  <button v-for="(it, ci) in row" :key="identity(it)" type="button" class="mb-chip" :class="{ on: sel && sel.page === page && sel.key === identity(it), off: !it.visible, sub: M.childOf(it) }" :data-btn="ri + ',' + ci" :data-text="M.buttonText(it)" :aria-pressed="sel && sel.page === page && sel.key === identity(it)" draggable="true"
                    @click="select(it)" @dragstart="dragStart($event, ri, ci)" @dragover.prevent @drop.stop.prevent="dropBefore(ri, ci)">
                    <bdi>{{ M.buttonText(it) }}</bdi><small v-if="!it.visible"> · {{ t('mb_hiddenMark') }}</small>
                  </button>
                </div>
              </div>
            </template>
            <div v-if="rows.length" class="mb-gap" :data-drop-new="rows.length" :title="t('mb_newRowHere')" @dragover.prevent @drop.prevent="dropNewRow(rows.length)" />
          </div>
          <p class="hint">{{ t('mb_dragHint') }}</p>

          <h3>{{ t('mb_pool') }}</h3>
          <div class="mb-pool" data-testid="menu-pool">
            <button v-for="e in pool" :key="e.action_id" type="button" class="quiet" :data-add="e.action_id" :title="e.description" @click="addEntry(e)"><bdi>+ {{ e.action_id === 'submenu' ? t('mb_addSubmenu') : e.label }}</bdi></button>
            <span v-if="!pool.length" class="muted">{{ t('mb_poolEmpty') }}</span>
          </div>

          <div class="mb-props" data-testid="menu-props">
            <h3>{{ t('mb_props') }}</h3>
            <p v-if="!item" class="hint">{{ t('mb_selectHint') }}</p>
            <template v-else>
              <div class="mb-fields">
                <label>{{ t('mb_label') }}<input :value="item.label" maxlength="64" data-field="btn-label" @input="setField({ label: $event.target.value })" /></label>
                <label>{{ t('mb_emoji') }}<input :value="item.emoji" maxlength="16" data-field="btn-emoji" @input="setField({ emoji: $event.target.value })" /></label>
                <label>{{ t('mb_action') }}
                  <select v-if="!structural" :value="item.action_id" data-field="btn-action" @change="changeAction($event.target.value)">
                    <option v-for="e in actionChoices" :key="e.action_id" :value="e.action_id">{{ e.label }}</option>
                  </select>
                  <span v-else class="muted" data-field="btn-action-fixed">{{ childPage && draft.submenus[childPage] ? f('mb_actionPage', { name: draft.submenus[childPage].title }) : entry?.label }}</span>
                </label>
              </div>
              <p v-if="entry" class="hint" data-field="btn-description">{{ entry.description }}<template v-if="entry.permission"> · {{ f('mb_needs', { p: entry.permission }) }}</template></p>
              <label class="check"><input type="checkbox" :checked="item.visible" data-field="btn-visible" @change="setField({ visible: $event.target.checked })" />{{ t('mb_visible') }}</label>
              <div class="row">
                <button type="button" data-action="btn-up" @click="nudgeSel('up')">↑ {{ t('mb_up') }}</button>
                <button type="button" data-action="btn-down" @click="nudgeSel('down')">↓ {{ t('mb_down') }}</button>
                <button type="button" data-action="btn-left" @click="nudgeSel('left')">← {{ t('mb_left') }}</button>
                <button type="button" data-action="btn-right" @click="nudgeSel('right')">→ {{ t('mb_right') }}</button>
                <button v-if="childPage && draft.submenus[childPage]" type="button" data-action="btn-open-page" @click="selectPage(childPage)">{{ t('mb_openPage') }}</button>
              </div>
              <div class="row">
                <label class="inline">{{ t('mb_moveRow') }}
                  <select data-field="btn-row" @change="moveToRow">
                    <option value="" />
                    <option v-for="(row, ri) in rows" :key="ri" :value="ri">{{ ri + 1 }}</option>
                    <option value="new">{{ t('mb_newRow') }}</option>
                  </select>
                </label>
                <button type="button" class="quiet" :disabled="!pos || pos.c === 0" data-action="btn-split" @click="splitSel">{{ t('mb_split') }}</button>
                <button type="button" class="danger" data-action="btn-remove" @click="askRemove">{{ t('mb_remove') }}</button>
              </div>
            </template>
          </div>
        </div>

        <!-- the preview -->
        <div class="mb-side">
          <h3>{{ t('mb_preview') }}</h3>
          <div class="mb-chat" data-testid="menu-preview" :data-kind="pv.kind" :aria-label="t('mb_preview')">
            <div class="mb-bubble">{{ pv.kind === 'inline' ? pv.title : t('mb_botSays') }}</div>
            <div v-if="pv.kind === 'inline'" class="mb-kb inline" dir="ltr">
              <div v-for="(row, ri) in pv.rows" :key="'i' + ri" class="mb-kbrow">
                <button v-for="key in row" :key="key.text" type="button" class="mb-key" :data-key="key.text" :class="{ nav: key.child }" @click="tap(key)"><bdi>{{ key.text }}</bdi></button>
              </div>
              <div class="mb-kbrow"><button v-for="(n, ni) in pv.nav" :key="n.text" type="button" class="mb-key nav" :data-nav="ni === 0 ? 'back' : 'main'" @click="navigate(n.to)"><bdi>{{ n.text }}</bdi></button></div>
            </div>
            <p v-if="!pv.rows.length" class="muted">{{ t('mb_previewEmpty') }}</p>
          </div>
          <div v-if="pv.kind === 'reply'" class="mb-kb reply" dir="ltr" data-testid="menu-reply-kb">
            <div v-for="(row, ri) in pv.rows" :key="'r' + ri" class="mb-kbrow">
              <button v-for="key in row" :key="key.text" type="button" class="mb-key" :data-key="key.text" :class="{ nav: key.child }" @click="tap(key)"><bdi>{{ key.text }}</bdi></button>
            </div>
          </div>
          <p class="hint">{{ pv.kind === 'reply' ? t('mb_replyKb') : t('mb_inlineKb') }}</p>
          <p class="hint">{{ t('mb_previewNote') }}</p>
        </div>
      </div>

      <div v-if="problems.length" class="error mb-problems" role="alert" data-testid="menu-problems"><div>
        <b>{{ t('mb_problems') }}</b>
        <div v-for="(p, i) in problems" :key="i">{{ problemText(p) }}</div>
      </div></div>
      <details v-if="changes.length" class="mb-changes" open data-testid="menu-changes">
        <summary>{{ f('mb_changes', { n: changes.length }) }}</summary>
        <ul><li v-for="(c, i) in changes" :key="i">{{ changeText(c) }}</li></ul>
      </details>
      <p v-else class="hint" data-testid="menu-no-changes">{{ t('mb_noChanges') }}</p>

      <div class="row mb-actions">
        <button type="button" class="primary" :disabled="busy || !dirty || problems.length > 0" data-action="menu-save" @click="save">{{ t('mb_save') }}</button>
        <button type="button" :disabled="busy || !dirty" data-action="menu-revert" @click="revert">{{ t('mb_revert') }}</button>
        <button type="button" :disabled="busy || !doc.history.length" data-action="menu-restore-previous" @click="confirming = 'previous'">{{ t('mb_restorePrev') }}</button>
        <button type="button" :disabled="busy" data-action="menu-restore-default" @click="confirming = 'default'">{{ t('mb_restoreDefault') }}</button>
      </div>

      <details class="mb-history" data-testid="menu-history">
        <summary>{{ f('mb_history', { n: historyRows.length }) }}</summary>
        <p v-if="!historyRows.length" class="hint">{{ t('mb_historyEmpty') }}</p>
        <ul v-else><li v-for="h in historyRows" :key="h.revision + h.replaced_at" :data-revision="h.revision">{{ f('mb_historyRow', { n: h.revision, when: formatStamp(h.replaced_at), buttons: h.buttons, pages: h.pages }) }}<b v-if="h.next"> · {{ t('mb_historyNext') }}</b></li></ul>
        <p class="hint">{{ t('mb_historyNote') }}</p>
      </details>
    </template>

    <ConfirmDialog v-if="confirming === 'previous'" :title="t('mb_confirmPrevTitle')" :confirm-label="t('mb_confirmRestore')" :danger="false" :busy="busy" @cancel="confirming = null" @confirm="restore('previous')"><p>{{ t('mb_confirmPrevBody') }}</p></ConfirmDialog>
    <ConfirmDialog v-if="confirming === 'default'" :title="t('mb_confirmDefaultTitle')" :confirm-label="t('mb_confirmRestore')" :danger="false" :busy="busy" @cancel="confirming = null" @confirm="restore('default')"><p>{{ t('mb_confirmDefaultBody') }}</p></ConfirmDialog>
    <ConfirmDialog v-if="confirming === 'switch'" :title="t('mb_discardTitle')" :confirm-label="t('mb_discard')" @cancel="confirming = null; pendingSwitch = null" @confirm="confirmSwitch"><p>{{ t('mb_discardBody') }}</p></ConfirmDialog>
    <ConfirmDialog v-if="confirming === 'page' && page !== null" :title="f('mb_pageDeleteTitle', { name: pageName(page) })" :confirm-label="t('mb_pageDelete')" @cancel="confirming = null" @confirm="doDeletePage"><p>{{ t('mb_pageDeleteBody') }}</p></ConfirmDialog>
    <ConfirmDialog v-if="confirming === 'remove' && removing" :title="f('mb_pageDeleteTitle', { name: removing.name })" :confirm-label="t('mb_remove')" @cancel="confirming = null; removing = null" @confirm="doRemove(removing)"><p>{{ t('mb_pageDeleteBody') }}</p></ConfirmDialog>
  </section>
</template>

<style>
.mb-bar { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: end; margin-block-end: 6px; }
.mb-tabs { display: flex; flex-wrap: wrap; gap: 6px; }
.mb-tabs button { padding: 6px 14px; }
.mb-tabs button.on { background: var(--accent, #38bdf8); color: #04121f; border-color: transparent; font-weight: 700; }
.mb-bot { display: grid; gap: 4px; font-size: 14px; }
.mb-grid { display: grid; grid-template-columns: minmax(170px, 210px) minmax(0, 1fr) minmax(250px, 310px); gap: 16px; align-items: start; margin-block: 8px; }
.mb-pages, .mb-canvas, .mb-side { display: grid; gap: 8px; align-content: start; min-width: 0; }
.mb-pages h3, .mb-canvas h3, .mb-side h3 { margin: 4px 0; font-size: 14px; }
.mb-mismatch { margin-top: 10px; padding-top: 10px; border-top: 1px solid var(--line, #3a4a66); }
.mb-page { display: grid; text-align: start; padding: 7px 10px; border: 1px solid var(--line, #3a4a66); border-radius: var(--radius-sm, 8px); background: transparent; color: inherit; cursor: pointer; }
.mb-page small { color: var(--ink-3, #8a9ab8); font-size: 12.5px; }
.mb-page.on { border-color: var(--accent, #38bdf8); background: color-mix(in srgb, var(--accent, #38bdf8) 14%, transparent); }
.mb-rows { display: grid; gap: 0; }
.mb-gap { height: 8px; border-radius: 4px; }
.mb-gap:hover, .mb-gap:focus { background: color-mix(in srgb, var(--accent, #38bdf8) 25%, transparent); }
.mb-rowline { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 8px; align-items: center; }
.mb-rowtools { display: flex; align-items: center; gap: 2px; min-width: 150px; font-size: 13px; }
.mb-rowtools .icon { padding: 0 6px; min-height: 24px; }
.mb-row { display: flex; flex-wrap: wrap; gap: 6px; padding: 6px; border: 1px dashed var(--line, #3a4a66); border-radius: var(--radius-sm, 8px); min-height: 40px; }
.mb-chip { padding: 6px 12px; border: 1px solid var(--line, #3a4a66); border-radius: 999px; background: var(--surface-2, #16233a); color: inherit; cursor: grab; font: inherit; }
.mb-chip.on { border-color: var(--accent, #38bdf8); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent, #38bdf8) 40%, transparent); }
.mb-chip.off { opacity: .55; border-style: dashed; }
.mb-chip.sub { border-style: double; border-width: 3px; }
.mb-pool { display: flex; flex-wrap: wrap; gap: 6px; }
.mb-props { display: grid; gap: 8px; padding-block-start: 6px; border-block-start: 1px solid var(--line, #3a4a66); }
.mb-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }
.mb-fields label, .mb-props label.inline { display: grid; gap: 4px; font-size: 14px; }
.mb-chat { display: grid; gap: 8px; padding: 12px; border-radius: 12px; background: var(--surface-2, #16233a); border: 1px solid var(--line, #3a4a66); }
.mb-bubble { padding: 8px 12px; border-radius: 12px 12px 12px 2px; background: color-mix(in srgb, var(--accent, #38bdf8) 18%, transparent); justify-self: start; max-width: 100%; }
.mb-kb { display: grid; gap: 4px; }
.mb-kb.reply { padding: 8px; border-radius: 10px; background: color-mix(in srgb, #fff 6%, transparent); border: 1px solid var(--line, #3a4a66); }
.mb-kbrow { display: flex; gap: 4px; }
.mb-key { flex: 1 1 0; min-width: 0; padding: 8px 6px; border: 0; border-radius: 6px; background: color-mix(in srgb, #fff 14%, transparent); color: inherit; cursor: default; font: inherit; font-size: 14px; text-align: center; overflow-wrap: anywhere; }
.mb-key.nav { cursor: pointer; }
.mb-kb.inline .mb-key { background: color-mix(in srgb, var(--accent, #38bdf8) 22%, transparent); }
.mb-changes ul { margin: 6px 0 0; padding-inline-start: 22px; }
.mb-actions { margin-block: 10px; }
@media (max-width: 960px) { .mb-grid { grid-template-columns: 1fr; } .mb-rowline { grid-template-columns: 1fr; } }
</style>
