<script setup>
import { onDataChanged } from "../changes"
import { computed, nextTick, onMounted, ref, watch } from "vue"
import { useRoute } from "vue-router"
import { loadPhones, phones } from "../phones"
loadPhones()
import { api } from "../api"
import Icon from "../components/Icon.vue"
import IspTree from "../components/IspTree.vue"
import ServiceChips from "../components/ServiceChips.vue"
import StatusPill from "../components/StatusPill.vue"
import { errorText, t } from "../i18n"
import PermissionEditor from "../components/PermissionEditor.vue"
import { can, isOwner, loadMe, me } from "../manage"
import { notify } from "../notify"
import { TEMPLATES, catalog, BUNDLES, heldOf } from "../permissions"
import { SERVICES, ceilingOf, configuredOf, effectiveOf, inOrder, loadRegistry, offered } from "../services"
import { useDirty } from "../useDirty"

const route = useRoute()
const items = ref([])
const error = ref("")
const loaded = ref(false)
const query = ref("")
const collapsed = ref({})
const selected = ref(null)
const tab = ref("overview")
const rootInfo = ref(null)           // the Owner node (global administrators only): its own customers and the branch total
const mode = ref(readMode())         // list (table) | tree (org chart)
function readMode() { try { return localStorage.getItem("ng-isp-view") === "tree" ? "tree" : "list" } catch { return "list" } }       // the table is the default: it scales to many ISPs; the org chart is one click away
function setMode(value) { mode.value = value; try { localStorage.setItem("ng-isp-view", value) } catch { /* private mode */ } }
const creating = ref(false)
const saving = ref(false)
const edit = ref({})
const { dirty, markClean } = useDirty(edit)
// The backend stores an unlimited session limit as -1 (every imported ISP has it). A number field cannot show that: it is an EMPTY field, and the form never turns it into a
// positive number the person did not type (the old min="1" field made the stored -1 invalid, so saving anything else forced a made-up limit that the ISP's own children refuse).
const UNLIMITED = -1
const capField = (value) => (value === null || value === undefined || Number(value) === UNLIMITED ? "" : value)
const capValue = (text) => (text === "" || text === null || text === undefined ? UNLIMITED : Number(text))
const capTouched = computed(() => !!selected.value && capValue(edit.value.max_session_cap) !== Number(selected.value.max_session_cap))       // the parent's bound judges a number only once it is changed
const finiteCap = (row) => (row && Number(row.max_session_cap) > 0 ? Number(row.max_session_cap) : undefined)       // the parent's limit as a bound; none when the parent is unlimited
const blankDraft = () => ({ name: "", parent_id: "", max_session_cap: 1, max_customers: "", services: [], login_on: true, username: "", password: "", status: "active", template: "customers", copy: "" })
const draft = ref(blankDraft())
// Allowed groups: the SAME mapping the Groups page edits (which ISPs may use a group); the Owner only
const groupAccess = ref(null)            // GET /api/resellers/{id}/groups
const groupPick = ref(new Set())
const groupNote = ref("")
const groupBusy = ref(false)
async function loadGroupAccess() {
  groupAccess.value = null
  groupNote.value = ""
  if (!selected.value || selected.value.root || !isOwner()) return
  try {
    const view1 = await api("/api/resellers/" + selected.value.id + "/groups")
    groupAccess.value = view1
    groupPick.value = new Set(view1.groups.filter((row) => row.allowed).map((row) => row.id))
  } catch (exc) { notify(errorText(exc.message), "error") }
}
function toggleGroup(id) {
  const next = new Set(groupPick.value)
  next.has(id) ? next.delete(id) : next.add(id)
  groupPick.value = next
}
async function saveGroupAccess() {
  groupBusy.value = true
  groupNote.value = ""
  try {
    const result = await api("/api/resellers/" + selected.value.id + "/groups", { method: "PUT", body: JSON.stringify({ group_ids: [...groupPick.value] }) })
    groupAccess.value = result
    groupPick.value = new Set(result.groups.filter((row) => row.allowed).map((row) => row.id))
    const kept = (result.kept_customers || []).reduce((sum, row) => sum + row.customers, 0)
    groupNote.value = t("gr_allowedSaved").replace("{n}", String(result.allowed)) + (kept ? " " + t("gr_accessKept").replace("{c}", String(kept)) : "")
    await load()
  } catch (exc) { notify(errorText(exc.message), "error") } finally { groupBusy.value = false }
}
// the ISP's Telegram bot (the earlier panel's reseller detail had the same section): read from the one bot list, never a second data source
const tgBots = ref(null)
const tgBusy = ref(false)
async function loadTelegram() {
  tgBusy.value = true
  try { tgBots.value = (await api("/api/telegram/bots")).items } catch { tgBots.value = [] } finally { tgBusy.value = false }
}
const tgBotOf = (ispId) => (tgBots.value || []).find((bot) => bot.isp_id === ispId) || null
const tgState = (bot) => {
  if (!bot.configured) return "needs_token"
  if (!bot.verified) return "needs_verify"
  if (!bot.enabled) return "disabled"
  if (bot.status === "error" || bot.last_error) return "error"
  if (!bot.runtime_allowed) return "blocked"
  return bot.last_poll_at && (Date.now() - new Date(bot.last_poll_at).getTime()) / 1000 < 120 ? "polling" : "waiting"
}
const TG_PILL = { needs_token: "not_configured", needs_verify: "unverified", disabled: "disabled", blocked: "blocked", waiting: "pending", polling: "online", error: "error" }
watch([selected, tab], () => { if (tab.value === "groups") loadGroupAccess(); if (tab.value === "telegram" && tgBots.value === null && can("telegram.read")) loadTelegram() })
const logins = ref(new Map())            // ISP id -> its login (from /api/isps); one ISP, one login
const adminRows = ref([])                // every login the viewer may see, for the permission editor
const loginForm = ref({ username: "", password: "", status: "active" })
const holds_ = (name) => isOwner() || !!me.value?.permissions?.includes(name)
const grantable = (names) => names.filter((name) => catalog.has(name) && !BUNDLES[name] && holds_(name))
const randomPassword = () => { const bytes = new Uint8Array(12); crypto.getRandomValues(bytes); return Array.from(bytes, (b) => "abcdefghjkmnpqrstuvwxyz23456789"[b % 31]).join("") }
const loginOf = (id) => logins.value.get(id)?.login || null
const extrasOf = (id) => logins.value.get(id)?.extra_logins || []

const byId = computed(() => new Map(items.value.map((row) => [row.id, row])))
const kids = (id) => items.value.filter((row) => row.parent_id === id).sort((a, b) => a.name.localeCompare(b.name))
const roots = computed(() => {
  const ids = new Set(items.value.map((row) => row.id))
  return items.value.filter((row) => !row.parent_id || !ids.has(row.parent_id)).sort((a, b) => a.name.localeCompare(b.name))
})
// customers directly under an ISP, and in its whole branch (the tree API counts the branch; invisible parents are already cut off)
const totalOf = (id) => byId.value.get(id)?.subtree_customers ?? byId.value.get(id)?.customers ?? 0
function hit(id) {
  const q = query.value.trim().toLowerCase()
  if (!q) return true
  const row = byId.value.get(id)
  return (row && row.name.toLowerCase().includes(q)) || kids(id).some((child) => hit(child.id))
}
const rows = computed(() => {
  const out = []
  const walk = (row, depth) => {
    if (!hit(row.id)) return
    const children = kids(row.id)
    out.push({ ...row, depth, hasKids: children.length > 0, total: totalOf(row.id) })
    if (collapsed.value[row.id] && !query.value) return
    children.forEach((child) => walk(child, depth + 1))
  }
  roots.value.forEach((row) => walk(row, 0))
  return out
})
const crumbs = computed(() => {
  const chain = []
  let cursor = selected.value
  const guard = new Set()
  while (cursor && !guard.has(cursor.id)) { guard.add(cursor.id); chain.unshift(cursor); cursor = byId.value.get(cursor.parent_id) }
  if (rootInfo.value && chain.length && !chain[0].root) chain.unshift({ id: "__owner__", root: true, name: t("is_ownerRoot"), customers: rootInfo.value.customers, subtree_customers: rootInfo.value.subtree_customers, holder_id: rootInfo.value.holder_id })
  return chain
})
function descendants(id, seen = new Set()) {
  seen.add(id)
  for (const row of items.value) if (row.parent_id === id && !seen.has(row.id)) descendants(row.id, seen)
  return seen
}
const moveChoices = computed(() => (selected.value && !selected.value.root ? items.value.filter((row) => !descendants(selected.value.id).has(row.id)) : []))
const parentRow = computed(() => (selected.value && !selected.value.root ? byId.value.get(selected.value.parent_id) : null))
const parentCeiling = computed(() => ceilingOf(parentRow.value))
const currentCeiling = computed(() => new Set(selected.value ? effectiveOf(selected.value) : []))
const holds = (service) => !!selected.value && configuredOf(selected.value).includes(service.id)
const percent = (row) => (row.max_customers ? Math.min(100, Math.round((row.customers / row.max_customers) * 100)) : 0)

function reveal() {
  nextTick(() => document.getElementById("isp-detail")?.scrollIntoView({ behavior: "smooth", block: "nearest" }))      // the chart is tall: bring the opened ISP into view
}
function open(row) {
  if (row.root) { selected.value = row; creating.value = false; tab.value = "overview"; reveal(); return }       // the Owner node: no ISP record behind it
  reveal()
  selected.value = row
  tab.value = tab.value === "login" || tab.value === "permissions" ? tab.value : "overview"
  creating.value = false
  loginForm.value = { username: "", password: "", status: "active" }
  edit.value = { name: row.name, status: row.status, parent_id: row.parent_id || "", max_session_cap: capField(row.max_session_cap), max_customers: row.max_customers || "", add: [] }
  markClean()
}
const addable = (service) => (parentRow.value ? parentCeiling.value : ceilingOf(null)).has(service.id) && !currentCeiling.value.has(service.id)
function toggleAdd(id) {
  const next = new Set(edit.value.add)
  next.has(id) ? next.delete(id) : next.add(id)
  edit.value.add = [...next]
}
async function load() {
  try {
    const body = await api("/api/business/tree")
    items.value = body.items
    rootInfo.value = body.root
    logins.value = new Map((await api("/api/isps")).items.map((row) => [row.id, row]))
    adminRows.value = can("admins.read") ? (await api("/api/admins")).items : []
  } catch (exc) { error.value = errorText(exc.message) } finally { loaded.value = true }
}
async function save() {
  const f = edit.value
  const row = selected.value
  // Only what the person CHANGED is sent: an untouched limit is not sent back to be judged again (granting a service must not depend on a number nobody edited).
  const body = {}
  if (f.name !== row.name) body.name = f.name
  if (f.status !== row.status) body.status = f.status
  const cap = capValue(f.max_session_cap)
  if (cap !== Number(row.max_session_cap)) body.max_session_cap = cap
  const limit = f.max_customers ? Number(f.max_customers) : null
  if (limit !== (row.max_customers || null)) body.max_customers = limit
  if ((f.parent_id || "") !== (row.parent_id || "")) body.parent_id = f.parent_id || null
  if (f.add.length) body.services = inOrder([...new Set([...configuredOf(row), ...f.add])])      // the backend caps it by every ancestor
  saving.value = true
  try {
    await api("/api/resellers/" + row.id, { method: "POST", body: JSON.stringify(body) })
    notify(t(body.services ? "is_savedServices" : "is_saved"))
    markClean()
    const id = selected.value.id
    await load()
    const again = byId.value.get(id)
    if (again) open(again)
  } catch (exc) { notify(errorText(exc.message), "error") } finally { saving.value = false }
}
function startCreate(parentId = "") {
  creating.value = true
  selected.value = null
  const parent = byId.value.get(parentId)
  draft.value = { ...blankDraft(), parent_id: parentId, services: inOrder([...ceilingOf(parent)]) }
}
function parentChanged() {
  draft.value.services = inOrder([...draftCeiling.value])
  const cap = finiteCap(byId.value.get(draft.value.parent_id))
  if (cap && (draft.value.max_session_cap === "" || Number(draft.value.max_session_cap) > cap)) draft.value.max_session_cap = cap       // a limited parent needs a limit
}
const draftCeiling = computed(() => ceilingOf(byId.value.get(draft.value.parent_id)))
function toggleDraft(id) {
  const next = new Set(draft.value.services)
  next.has(id) ? next.delete(id) : next.add(id)
  draft.value.services = inOrder([...next])
}
// the permissions a new ISP login starts with: a quick-set template, or another login's permissions, never more than the creator holds
async function startingGrants() {
  const d = draft.value
  if (d.template === "copy") return grantable(heldOf(await api("/api/admins/" + d.copy))).map((name) => ({ name }))
  return grantable(TEMPLATES.find((item) => item.id === d.template)?.names || []).map((name) => ({ name }))
}
async function create() {
  const d = draft.value
  try {
    const body = { name: d.name.trim(), parent_id: d.parent_id || null, max_session_cap: capValue(d.max_session_cap),
      max_customers: d.max_customers ? Number(d.max_customers) : null, services: inOrder(d.services) }
    if (d.login_on && can("admins.create")) body.login = { username: d.username.trim(), password: d.password, status: d.status, grants: await startingGrants() }
    const made = await api("/api/isps", { method: "POST", body: JSON.stringify(body) })
    notify(t("is_created").replace("{name}", d.name.trim()))
    creating.value = false
    tab.value = body.login ? "permissions" : "overview"
    await load()
    const row = byId.value.get(made.id)
    if (row) open(row)                                 // the new ISP opens on its permissions, ready to fine-tune
  } catch (exc) { notify(errorText(exc.message), "error") }
}
// Delete (Owner only): the ISP with its whole branch (sub-ISPs, customers, groups, logins). One look at what goes, one confirmation.
const deletable = computed(() => isOwner() && !!selected.value && !selected.value.root && !selected.value.owner_root)
async function deleteIsp() {
  if (!deletable.value) return
  try {
    const plan = await api("/api/isps/" + selected.value.id + "/delete-preview", { method: "POST", body: "{}" })
    if (plan.blockers.length) { notify(t("is_deleteBlocked") + " " + plan.blockers.map((b) => t("is_blk_" + b.kind) + (b.customer ? " (" + b.customer + ")" : "")).join(" · "), "error"); return }
    const text = t("is_confirmDeleteBranch").replace("{name}", plan.isp.name).replace("{subs}", String(plan.sub_isps.length)).replace("{customers}", String(plan.customers))
      .replace("{groups}", String(plan.groups)).replace("{logins}", String(plan.logins.length))
    if (!window.confirm(text)) return
    await api("/api/isps/" + selected.value.id + "/delete", { method: "POST", body: JSON.stringify({ cascade: true, confirm: true }) })
    notify(t("is_deleted"))
    selected.value = null
    await load()
  } catch (exc) { notify(errorText(exc.message), "error") }
}
async function saveLogin(extra = {}) {
  saving.value = true
  try {
    const f = loginForm.value
    const body = { ...extra }
    if (!loginOf(selected.value.id)) Object.assign(body, { username: f.username.trim(), password: f.password, status: f.status })
    else if (f.password) body.password = f.password
    await api("/api/isps/" + selected.value.id + "/login", { method: "POST", body: JSON.stringify(body) })
    notify(t("is_loginSaved"))
    loginForm.value = { username: "", password: "", status: "active" }
    const id = selected.value.id
    await load()
    const again = byId.value.get(id)
    if (again) open(again)
  } catch (exc) { notify(errorText(exc.message), "error") } finally { saving.value = false }
}
onMounted(() => { loadRegistry() })
onDataChanged(["/api/resellers", "/api/business", "/api/admins", "/api/isps", "/api/wallet", "/api/money"], load)
onMounted(async () => {
  await loadMe()
  await load()
  const wanted = byId.value.get(String(route.query.id || ""))           // a link from a group or a customer opens that ISP
  if (wanted) open(wanted)
})
</script>

<template>
  <h1>{{ t('is_title') }}</h1>
  <p v-if="error" class="error" role="alert"><Icon name="alert" :size="16" />{{ error }}</p>
  <div v-else-if="!loaded" class="pn"><div class="pn-body"><div class="skeleton" style="width: 40%; margin-bottom: 10px" /><div class="skeleton" /></div></div>
  <div v-else-if="!items.length && !creating" class="empty"><b>{{ t('empty') }}</b><button v-if="isOwner()" class="primary" type="button" style="margin-top: 8px" @click="startCreate()">{{ t('is_new') }}</button></div>
  <template v-else>
    <IspTree v-if="mode === 'tree'" :items="items" :root="rootInfo" :selected-id="selected ? selected.id : ''" @select="open">
      <template #lead>
        <div class="seg" role="tablist" data-field="isp-view">
          <button type="button" role="tab" data-view="list" :aria-selected="false" @click="setMode('list')"><Icon name="list" :size="14" /> {{ t('isp_viewList') }}</button>
          <button type="button" role="tab" data-view="tree" :aria-selected="true" class="on" @click="setMode('tree')"><Icon name="tree" :size="14" /> {{ t('isp_viewChart') }}</button>
        </div>
      </template>
      <template #actions>
        <button v-if="can('resellers.create')" class="primary" type="button" @click="startCreate(selected && !selected.root ? selected.id : '')"><Icon name="plus" :size="15" />{{ t('is_new') }}</button>
      </template>
    </IspTree>
    <div v-else class="pbar">
      <div class="seg" role="tablist" data-field="isp-view">
        <button type="button" role="tab" data-view="list" :aria-selected="true" class="on" @click="setMode('list')"><Icon name="list" :size="14" /> {{ t('isp_viewList') }}</button>
        <button type="button" role="tab" data-view="tree" :aria-selected="false" @click="setMode('tree')"><Icon name="tree" :size="14" /> {{ t('isp_viewChart') }}</button>
      </div>
      <div class="grow"><input v-model="query" type="search" data-field="isp-filter" :placeholder="t('isp_filter')" :aria-label="t('isp_filter')" /></div>
      <button type="button" @click="collapsed = {}">{{ t('is_expandAll') }}</button>
      <button type="button" @click="collapsed = Object.fromEntries(items.map((row) => [row.id, true]))">{{ t('is_collapseAll') }}</button>
      <span class="count">{{ t('isp_count').replace('{n}', String(rows.length)).replace('{total}', String(items.length)) }}</span>
      <button v-if="can('resellers.create')" class="primary" type="button" @click="startCreate(selected && !selected.root ? selected.id : '')"><Icon name="plus" :size="15" />{{ t('is_new') }}</button>
    </div>
    <div class="pn-split" :class="{ single: mode === 'tree' || (!creating && !selected), open: !!selected || creating }">
      <div v-if="mode === 'list'" class="table-wrap">
        <table class="list" data-table="isp-list">
          <thead><tr><th>{{ t('is_ispCol') }}</th><th v-if="isOwner()" data-col="phone">{{ t('agy_phone') }}</th><th>{{ t('status') }}</th><th class="num">{{ t('is_direct') }}</th><th class="num">{{ t('is_total') }}</th><th class="num hide-open">{{ t('groups') }}</th><th class="hide-open">{{ t('is_login') }}</th><th class="hide-open">{{ t('services') }}</th></tr></thead>
          <tbody>
            <tr v-for="row in rows" :key="row.id" class="go" :class="{ selected: selected && selected.id === row.id }" :data-isp="row.id" @click="open(row)">
              <td>
                <span class="tree-row" :style="{ paddingInlineStart: row.depth * 18 + 'px' }">
                  <button v-if="row.hasKids" class="tree-toggle" type="button" :aria-expanded="!collapsed[row.id] || !!query" :aria-label="row.name" @click.stop="collapsed[row.id] = !collapsed[row.id]"><Icon name="chevron" :size="14" /></button>
                  <span v-else class="tree-spacer" />
                  <button class="tree-name" type="button" :aria-current="selected && selected.id === row.id" @click.stop="open(row)">{{ row.name }}</button>
                </span>
              </td>
              <td v-if="isOwner()" class="tech" dir="ltr">{{ phones.resellers[row.id] || '—' }}</td>
              <td><StatusPill :state="row.status" /></td>
              <td class="num">{{ row.customers }}<template v-if="row.max_customers"> <span class="meter" :class="{ hot: percent(row) > 85 }" :title="row.customers + ' / ' + row.max_customers"><i :style="{ width: percent(row) + '%' }" /></span><span class="muted">/ {{ row.max_customers }}</span></template></td>
              <td class="num">{{ row.total }}</td>
              <td class="num hide-open">{{ row.groups }}</td>
              <td class="hide-open"><span v-if="loginOf(row.id)" class="chips"><b class="tech">{{ loginOf(row.id).username }}</b><StatusPill :state="loginOf(row.id).status" /></span><span v-else class="muted">{{ t('is_noLogin') }}</span></td>
              <td class="hide-open"><ServiceChips :item="row" /></td>
            </tr>
            <tr v-if="!rows.length"><td colspan="7" class="muted" style="text-align: center">{{ t('cu_none') }}</td></tr>
          </tbody>
        </table>
      </div>

      <!-- create -->
      <form v-if="creating" class="pn" data-panel="isp-create" @submit.prevent="create">
        <div class="pn-head"><b>{{ t('is_new') }}</b><span class="spacer" /><button class="ib" type="button" :aria-label="t('close')" @click="creating = false"><Icon name="x" :size="15" /></button></div>
        <div class="fs">
          <div class="fg">
            <label class="field"><span>{{ t('resellers') }}</span><input v-model="draft.name" required minlength="2" /></label>
            <label class="field"><span>{{ t('parent') }}</span><select v-model="draft.parent_id" @change="parentChanged"><option value="">—</option><option v-for="row in items" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
            <label class="field"><span>{{ t('sessionCap') }}</span><input v-model="draft.max_session_cap" type="number" min="1" :max="finiteCap(byId.get(draft.parent_id))" :required="!!finiteCap(byId.get(draft.parent_id))" :placeholder="t('unlimited')" /></label>
            <label class="field"><span>{{ t('is_customerLimit') }}</span><input v-model="draft.max_customers" type="number" min="1" :placeholder="t('unlimited')" /></label>
          </div>
          <div class="notes">
            <span v-if="finiteCap(byId.get(draft.parent_id))"><Icon name="lock" :size="12" /> {{ t('gr_ispLimit').replace('{n}', String(finiteCap(byId.get(draft.parent_id)))) }}</span>
            <span v-else>{{ draft.parent_id ? t('is_capUnlimited') + ' ' : '' }}{{ t('is_capHint') }}</span>
          </div>
        </div>
        <div class="fs">
          <div class="fs-title">{{ t('is_servicesCeiling') }}</div>
          <div class="services">
            <label v-for="service in SERVICES.filter(offered)" :key="service.id" class="service" :class="{ on: draft.services.includes(service.id), disabled: !draftCeiling.has(service.id) }">
              <input type="checkbox" :checked="draft.services.includes(service.id)" :disabled="!draftCeiling.has(service.id)" @change="toggleDraft(service.id)" />
              <b>{{ t(service.label) }}</b><small>{{ draftCeiling.has(service.id) ? t(service.note) : t('cu_notInCeiling') }}</small>
            </label>
          </div>
        </div>
        <div v-if="can('admins.create')" class="fs">
          <div class="fs-title">{{ t('is_login') }}</div>
          <label class="check"><input v-model="draft.login_on" type="checkbox" />{{ t('is_withLogin') }}</label>
          <div v-if="draft.login_on" class="fg" style="margin-top: 8px">
            <label class="field"><span>{{ t('username') }}</span><input v-model="draft.username" class="tech" required autocomplete="off" /></label>
            <label class="field"><span>{{ t('password') }}</span><span class="row" style="flex-wrap: nowrap"><input v-model="draft.password" class="tech grow" required autocomplete="new-password" style="min-width: 0" /><button type="button" :title="t('cu_generate')" :aria-label="t('cu_generate')" @click="draft.password = randomPassword()"><Icon name="refresh" :size="14" /></button></span></label>
            <label class="field"><span>{{ t('status') }}</span><select v-model="draft.status"><option value="active">{{ t('st_active') }}</option><option value="disabled">{{ t('st_disabled') }}</option></select></label>
            <label class="field"><span>{{ t('ad_startWith') }}</span>
              <select v-model="draft.template"><option v-for="item in TEMPLATES.filter((x) => x.names !== null)" :key="item.id" :value="item.id">{{ t(item.label) }}</option><option v-if="can('admins.read')" value="copy">{{ t('ad_copyFrom') }}</option></select></label>
            <label v-if="draft.template === 'copy'" class="field"><span>{{ t('ad_copyFrom') }}</span>
              <select v-model="draft.copy" required><option value="">—</option><option v-for="row in adminRows.filter((a) => !a.owner)" :key="row.id" :value="row.id">{{ row.username }}</option></select></label>
          </div>
          <p v-if="draft.login_on" class="hint" style="margin-top: 6px">{{ t('is_loginHint') }}</p>
        </div>
        <div class="pn-foot"><button class="primary" type="submit">{{ t('create') }}</button><button type="button" @click="creating = false">{{ t('cancel') }}</button></div>
      </form>

      <!-- the Owner node -->
      <section v-else-if="selected && selected.root" id="isp-detail" class="pn">
        <div class="pn-head"><b>{{ t('is_ownerRoot') }}</b><StatusPill state="active" /><span class="spacer" />
          <button class="ib" type="button" :aria-label="t('close')" @click="selected = null"><Icon name="x" :size="15" /></button></div>
        <div class="fs">
          <dl class="kv">
            <div><dt>{{ t('is_customers') }}</dt><dd><b class="num">{{ rootInfo.customers }}</b> {{ t('is_direct') }} · <b class="num">{{ rootInfo.subtree_customers }}</b> {{ t('is_total') }}</dd></div>
            <div><dt>{{ t('childIsps') }}</dt><dd>{{ roots.map((row) => row.name).join(", ") || "—" }}</dd></div>
          </dl>
          <p class="hint" style="margin-top: 6px">{{ t('is_ownerHint') }}</p>
        </div>
        <div class="pn-foot">
          <RouterLink class="btn sm" :to="{ path: '/users' }"><Icon name="users" :size="14" />{{ t('is_branchCustomers') }}</RouterLink>
          <RouterLink v-if="rootInfo.holder_id" class="btn sm" :to="{ path: '/users', query: { reseller_id: rootInfo.holder_id } }"><Icon name="user" :size="14" />{{ t('is_ownCustomers') }}</RouterLink>
          <button v-if="can('resellers.create')" class="sm" type="button" @click="startCreate('')"><Icon name="plus" :size="14" />{{ t('is_new') }}</button>
        </div>
      </section>

      <!-- detail -->
      <section v-else-if="selected" id="isp-detail" class="pn" data-panel="isp-detail">
        <div class="pn-head">
          <b>{{ selected.name }}</b><StatusPill :state="selected.status" />
          <span v-if="phones.resellers[selected.id]" class="tag" dir="ltr">{{ phones.resellers[selected.id] }}</span>
          <span v-if="crumbs.length > 1" class="crumbs-line" style="margin: 0"><button v-for="row in crumbs" :key="row.id" type="button" @click="open(row)">{{ row.name }}</button></span>
          <span class="spacer" /><button class="ib" type="button" :aria-label="t('close')" @click="selected = null"><Icon name="x" :size="15" /></button>
        </div>
        <div class="pn-tabs" role="tablist">
          <button type="button" role="tab" :class="{ on: tab === 'overview' }" @click="tab = 'overview'">{{ t('is_overview') }}</button>
          <button v-if="can('resellers.edit') || can('resellers.services')" type="button" role="tab" :class="{ on: tab === 'edit' }" @click="tab = 'edit'">{{ t('edit') }}</button>
          <button v-if="loginOf(selected.id) || can('admins.create')" type="button" role="tab" :class="{ on: tab === 'login' }" @click="tab = 'login'">{{ t('is_login') }}</button>
          <button v-if="loginOf(selected.id) && can('admins.read')" type="button" role="tab" :class="{ on: tab === 'permissions' }" @click="tab = 'permissions'">{{ t('permissions') }}</button>
          <button v-if="isOwner()" type="button" role="tab" :class="{ on: tab === 'groups' }" @click="tab = 'groups'">{{ t('gr_allowed') }}</button>
          <button v-if="can('telegram.read')" type="button" role="tab" data-tab="telegram" :class="{ on: tab === 'telegram' }" @click="tab = 'telegram'">{{ t('tg_nav') }}</button>
        </div>
        <template v-if="tab === 'overview'">
          <div class="fs">
            <dl class="kv">
              <div><dt>{{ t('parent') }}</dt><dd>{{ selected.parent_name || "—" }}</dd></div>
              <div><dt>{{ t('childIsps') }}</dt><dd>{{ (selected.children || []).join(", ") || "—" }}</dd></div>
              <div><dt>{{ t('is_customers') }}</dt><dd><b class="num">{{ selected.customers }}</b> {{ t('is_direct') }} · <b class="num">{{ totalOf(selected.id) }}</b> {{ t('is_total') }}<span v-if="selected.max_customers"> · {{ t('is_customerLimit') }} <b class="num">{{ selected.max_customers }}</b></span></dd></div>
              <div><dt>{{ t('sessionCap') }}</dt><dd class="num">{{ Number(selected.max_session_cap) === UNLIMITED ? t('unlimited') : selected.max_session_cap }}</dd></div>
              <div><dt>{{ t('is_servicesCeiling') }}</dt><dd><ServiceChips :item="selected" /></dd></div>
              <div><dt>{{ t('gr_allowed') }}</dt><dd><b class="num">{{ selected.groups }}</b><button v-if="isOwner()" class="btn sm" type="button" @click="tab = 'groups'">{{ t('gr_manageGroups') }}</button></dd></div>
              <div><dt>{{ t('is_login') }}</dt><dd><span v-if="loginOf(selected.id)" class="chips"><b class="tech">{{ loginOf(selected.id).username }}</b><StatusPill :state="loginOf(selected.id).status" /></span><span v-else class="muted">{{ t('is_noLogin') }}</span></dd></div>
              <div v-if="can('wallet.read') && selected.wallet_units !== undefined"><dt>{{ t('wallet') }}</dt><dd class="num">{{ selected.wallet_units }} <span class="muted">· {{ t('is_unitNote') }}</span></dd></div>
            </dl>
          </div>
          <div class="pn-foot">
            <RouterLink class="btn sm" :to="{ path: '/users', query: { reseller_id: selected.id } }"><Icon name="users" :size="14" />{{ t('is_ownCustomers') }}</RouterLink>
            <RouterLink v-if="(selected.children || []).length" class="btn sm" :to="{ path: '/users', query: { reseller_id: selected.id, include_children: 1 } }"><Icon name="users" :size="14" />{{ t('is_branchCustomers') }}</RouterLink>
            <button v-if="loginOf(selected.id) && can('admins.read')" class="sm" type="button" @click="tab = 'permissions'"><Icon name="shield" :size="14" />{{ t('permissions') }}</button>
            <button v-if="loginOf(selected.id) || can('admins.create')" class="sm" type="button" @click="tab = 'login'"><Icon name="key" :size="14" />{{ t('is_passwordAccess') }}</button>
            <RouterLink v-if="can('groups.read')" class="btn sm" :to="{ path: '/groups', query: { reseller_id: selected.id } }"><Icon name="group" :size="14" />{{ t('openGroups') }}</RouterLink>
            <button v-if="can('resellers.create')" class="sm" type="button" @click="startCreate(selected.id)"><Icon name="plus" :size="14" />{{ t('addChild') }}</button>
            <button v-if="deletable" class="danger sm" type="button" @click="deleteIsp"><Icon name="x" :size="14" />{{ t('is_delete') }}</button>
          </div>
        </template>
        <!-- the groups this ISP may use: one group definition, many ISPs; the Groups page edits the very same mapping -->
        <div v-else-if="tab === 'telegram' && can('telegram.read')" class="fs" data-form="isp-telegram">
          <p v-if="tgBots === null || tgBusy" class="hint">{{ t('loading') }}</p>
          <template v-else-if="tgBotOf(selected.id)">
            <table class="view"><tbody>
              <tr><th>{{ t('tg_colBot') }}</th><td><b>{{ tgBotOf(selected.id).name || '—' }}</b> <bdi v-if="tgBotOf(selected.id).username">@{{ tgBotOf(selected.id).username }}</bdi></td></tr>
              <tr><th>{{ t('tg_colState') }}</th><td data-field="isp-bot-state"><StatusPill :state="TG_PILL[tgState(tgBotOf(selected.id))]" :label="t('tg_s_' + tgState(tgBotOf(selected.id)))" /></td></tr>
              <tr><th>{{ t('tg_pairedCount') }}</th><td>{{ tgBotOf(selected.id).paired_admins }}</td></tr>
              <tr v-if="tgBotOf(selected.id).last_error"><th>{{ t('tg_lastError') }}</th><td class="error">{{ errorText(tgBotOf(selected.id).last_error) }}</td></tr>
            </tbody></table>
            <RouterLink class="btn sm" :to="{ path: '/telegram', query: { bot: tgBotOf(selected.id).id } }" data-action="isp-bot-manage">{{ t('tg_manage') }}</RouterLink>
          </template>
          <template v-else>
            <p class="hint" data-field="isp-bot-none">{{ t('tg_ispNoBot') }}</p>
            <RouterLink v-if="can('telegram.write') && loginOf(selected.id)" class="btn sm" :to="{ path: '/telegram', query: { register: loginOf(selected.id).id } }" data-action="isp-bot-register">{{ t('tg_addBot') }}</RouterLink>
            <p v-else-if="!loginOf(selected.id)" class="hint">{{ t('tg_ispNeedsLogin') }}</p>
          </template>
        </div>
        <div v-else-if="tab === 'groups' && isOwner()" class="fs" data-form="isp-groups">
          <p class="hint" style="margin-bottom: 6px">{{ t('gr_allowedHint') }}</p>
          <div v-if="groupAccess" class="table-wrap" style="max-height: 320px; overflow: auto"><table class="list dense">
            <thead><tr><th class="chk" /><th>{{ t('group') }}</th><th class="num">{{ t('gr_customersHere') }}</th><th /></tr></thead>
            <tbody><tr v-for="row in groupAccess.groups" :key="row.id">
              <td class="chk"><input type="checkbox" :checked="groupPick.has(row.id)" :aria-label="row.name" @change="toggleGroup(row.id)" /></td>
              <td><b>{{ row.name }}</b> <span class="tag">{{ row.catalog ? t('gr_catalog') : t('gr_private') + ' · ' + row.home_name }}</span></td>
              <td class="num">{{ row.customers }}</td>
              <td><span v-if="row.customers > 0 && !groupPick.has(row.id)" class="tag warn" :title="t('gr_keepHint')">{{ t('gr_keepsCustomers') }}</span></td></tr></tbody></table></div>
          <p v-else class="hint">{{ t('loading') }}</p>
          <div class="row" style="margin-top: 8px"><button class="primary" type="button" :disabled="groupBusy || !groupAccess" @click="saveGroupAccess">{{ t('save') }}</button>
            <RouterLink v-if="can('groups.read')" class="btn sm" :to="{ path: '/groups' }"><Icon name="group" :size="14" />{{ t('openGroups') }}</RouterLink></div>
          <p v-if="groupNote" class="ok" role="status"><Icon name="check" :size="15" />{{ groupNote }}</p>
        </div>
        <!-- the ISP's one login: create it, set or reset its password, switch it on or off -->
        <div v-else-if="tab === 'login'" class="fs">
          <template v-if="loginOf(selected.id)">
            <dl class="kv">
              <div><dt>{{ t('username') }}</dt><dd><b class="tech">{{ loginOf(selected.id).username }}</b></dd></div>
              <div><dt>{{ t('status') }}</dt><dd><StatusPill :state="loginOf(selected.id).status" /></dd></div>
              <div><dt>{{ t('permissions') }}</dt><dd>{{ loginOf(selected.id).permissions_mode === 'explicit' ? t('ad_modeExplicit') : t('ad_modeRole') }}</dd></div>
              <div v-if="loginOf(selected.id).parent_username"><dt>{{ t('parentAdmin') }}</dt><dd class="tech">{{ loginOf(selected.id).parent_username }}</dd></div>
            </dl>
            <p v-if="extrasOf(selected.id).length" class="notice"><Icon name="info" :size="15" />{{ t('is_extraLogins').replace('{names}', extrasOf(selected.id).join(', ')) }}</p>
            <form v-if="can('admins.password.change')" class="row" style="margin-top: 10px" @submit.prevent="saveLogin()">
              <input v-model="loginForm.password" class="tech grow" required type="password" autocomplete="new-password" :placeholder="t('is_newPassword')" />
              <button type="button" @click="loginForm.password = randomPassword()"><Icon name="refresh" :size="14" />{{ t('cu_generate') }}</button>
              <button class="primary" type="submit" :disabled="saving">{{ t('ad_setPassword') }}</button>
            </form>
            <p v-if="can('admins.password.change')" class="hint">{{ t('is_passwordHint') }}</p>
            <div v-if="can('admins.edit')" class="row" style="margin-top: 10px">
              <button v-if="loginOf(selected.id).status === 'active'" type="button" @click="saveLogin({ status: 'disabled' })">{{ t('disable') }}</button>
              <button v-else type="button" class="primary" @click="saveLogin({ status: 'active' })">{{ t('enable') }}</button>
            </div>
          </template>
          <form v-else-if="can('admins.create')" @submit.prevent="saveLogin()">
            <p class="hint" style="margin-bottom: 6px">{{ t('is_noLoginHint') }}</p>
            <div class="fg">
              <label class="field"><span>{{ t('username') }}</span><input v-model="loginForm.username" class="tech" required autocomplete="off" /></label>
              <label class="field"><span>{{ t('password') }}</span><span class="row" style="flex-wrap: nowrap"><input v-model="loginForm.password" class="tech grow" required autocomplete="new-password" style="min-width: 0" /><button type="button" :title="t('cu_generate')" :aria-label="t('cu_generate')" @click="loginForm.password = randomPassword()"><Icon name="refresh" :size="14" /></button></span></label>
              <label class="field"><span>{{ t('status') }}</span><select v-model="loginForm.status"><option value="active">{{ t('st_active') }}</option><option value="disabled">{{ t('st_disabled') }}</option></select></label>
            </div>
            <div class="row" style="margin-top: 10px"><button class="primary" type="submit" :disabled="saving">{{ t('create') }}</button></div>
          </form>
        </div>
        <PermissionEditor v-else-if="tab === 'permissions' && loginOf(selected.id)" :admin-id="loginOf(selected.id).id" :admins="adminRows" @saved="load" />
        <form v-else @submit.prevent="save">
          <div class="fs">
            <div class="fg">
              <label class="field"><span>{{ t('resellers') }}</span><input v-model="edit.name" required minlength="2" /></label>
              <label class="field"><span>{{ t('status') }}</span><select v-model="edit.status"><option value="active">{{ t('st_active') }}</option><option value="disabled">{{ t('st_disabled') }}</option></select></label>
              <label class="field"><span>{{ t('move') }}</span><select v-model="edit.parent_id"><option value="">{{ t('parent') }}</option><option v-for="row in moveChoices" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
              <label class="field"><span>{{ t('sessionCap') }}</span><input v-model="edit.max_session_cap" type="number" min="1" :max="capTouched ? finiteCap(parentRow) : undefined" :required="capTouched && !!finiteCap(parentRow)" :placeholder="t('unlimited')" /></label>
              <label class="field"><span>{{ t('is_customerLimit') }}</span><input v-model="edit.max_customers" type="number" min="1" :placeholder="t('unlimited')" /></label>
            </div>
            <div class="notes">
              <span v-if="finiteCap(parentRow)"><Icon name="lock" :size="12" /> {{ t('gr_ispLimit').replace('{n}', String(finiteCap(parentRow))) }}</span>
              <span v-else>{{ parentRow ? t('is_capUnlimited') + ' ' : '' }}{{ t('is_capHint') }}</span>
            </div>
          </div>
          <div v-if="isOwner()" class="fs">
            <div class="fs-title">{{ t('is_servicesCeiling') }}<span class="hint">{{ t('m_allowProtocolNote') }}</span></div>
            <div class="services">
              <label v-for="service in SERVICES.filter(offered)" :key="service.id" class="service locked"
                     :class="{ on: holds(service) || edit.add.includes(service.id), disabled: !holds(service) && !addable(service) }">
                <input type="checkbox" :checked="holds(service) || edit.add.includes(service.id)" :disabled="holds(service) || !addable(service)" @change="toggleAdd(service.id)" />
                <b>{{ t(service.label) }}</b><small>{{ holds(service) ? t('is_alreadyAllowed') : addable(service) ? t(service.note) : t('cu_notInCeiling') }}</small>
              </label>
            </div>
          </div>
          <div class="pn-foot"><button class="primary" type="submit" :disabled="saving || !dirty">{{ t('save') }}</button><span v-if="dirty" class="hint">{{ t('cu_unsaved') }}</span></div>
        </form>
      </section>
    </div>
  </template>
</template>
