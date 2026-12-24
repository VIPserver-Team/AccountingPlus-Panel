<script setup>
// The permissions of one ISP login: a grid of what it may do, quick sets, copy from another login, and what is really in force.
// Saving sends the complete list; the backend enforces every permission on every request, so this is only the way to set them.
import { computed, ref, watch } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can, isOwner, isRealOwner, me } from "../manage"
import { notify } from "../notify"
import { useDirty } from "../useDirty"
import Icon from "./Icon.vue"

const props = defineProps({ adminId: { type: String, required: true }, admins: { type: Array, default: () => [] } })
const emit = defineEmits(["saved"])
const selected = ref(null)
const saving = ref(false)
const have = ref({})                   // dotted permission name -> granted
const { dirty, markClean } = useDirty(have)

import { BUNDLES, KINDS, kindOf, LABEL, FEATURES, INFRA, catalog, TEMPLATES, heldOf } from "../permissions"

const rowsOf = computed(() => (isOwner() ? [...FEATURES, ...INFRA] : FEATURES).map((row) => ({
  ...row, cells: Object.fromEntries(KINDS.map((kind) => [kind, row.names.filter((name) => kindOf(name) === kind)])),
})))
// Item 12: the rows grouped by module, each one a collapsible section with its own count and select/clear (only modules this editor shows)
const MODULES = [
  { id: "customers", label: "pm_m_customers", rows: ["customers"] },
  { id: "management", label: "pm_m_management", rows: ["groups", "isps", "admins"] },
  { id: "network", label: "pm_m_network", rows: ["classic", "wireguard", "proxy", "servers", "sessions"] },
  { id: "money", label: "pm_m_money", rows: ["wallet", "pricing"] },
  { id: "reports", label: "pm_m_reports", rows: ["audit"] },
  { id: "system", label: "pm_m_system", rows: ["backups", "ops", "telegram", "clientapp"] },
]
const modules = computed(() => MODULES.map((mod) => ({ ...mod, rows: mod.rows.map((id) => rowsOf.value.find((row) => row.id === id)).filter(Boolean) })).filter((mod) => mod.rows.length))
const openModules = ref(new Set())
function toggleModule(id, event) {
  const next = new Set(openModules.value)
  event.target.open ? next.add(id) : next.delete(id)
  openModules.value = next
}
const namesOf = (mod) => mod.rows.flatMap((row) => row.names)
const countOf = (mod) => ({ all: namesOf(mod).length, on: namesOf(mod).filter((name) => wildcard.value || have.value[name]).length })
function setModule(mod, on) {
  if (gridLocked.value) return
  const next = { ...have.value }
  for (const name of holdable(namesOf(mod))) next[name] = on
  have.value = next
}
const templateId = ref("")          // the template picked on the permission tab
const copySource = ref("")          // the administrator to copy from
const appliedNote = ref("")
const holdable = (names) => names.filter((name) => catalog.has(name) && !BUNDLES[name] && actorHolds(name))
const toggles = (names) => Object.fromEntries(holdable(names).map((name) => [name, true]))
function setApplied(names, label) {
  const wanted = names.filter((name) => catalog.has(name) && !BUNDLES[name])
  const given = holdable(names)
  appliedNote.value = t("ad_applied").replace("{what}", label).replace("{n}", String(given.length)) + (given.length < wanted.length ? " " + t("ad_leftOut").replace("{m}", String(wanted.length - given.length)) : "")
}
const everyName = computed(() => rowsOf.value.flatMap((row) => KINDS.flatMap((kind) => row.cells[kind])))
function selectAll(on) {
  if (gridLocked.value) return
  have.value = on ? toggles(everyName.value) : {}
}
function applyTemplate() {
  const template = TEMPLATES.find((item) => item.id === templateId.value)
  if (!template || template.names === null || readOnly.value) return
  have.value = toggles(template.names)
  setApplied(template.names, t(template.label))
  templateId.value = ""
}
async function copyPermissions() {
  if (!copySource.value || readOnly.value) return
  try {
    const source = await api("/api/admins/" + copySource.value)
    const names = heldOf(source)
    have.value = toggles(names)
    setApplied(names, source.username)
    copySource.value = ""
  } catch (exc) { notify(errorText(exc.message), "error") }
}
// ---- permission state of one admin ----
const wildcard = computed(() => (selected.value?.operations || []).includes("*"))
const actorHolds = (name) => isOwner() || !!me.value?.permissions?.includes(name)
const legacy = computed(() => (selected.value?.permissions || []).filter((row) => !catalog.has(row.name) && row.name !== "GOD"))      // GOD is its own switch below, never a stored scope
const readOnly = computed(() => !selected.value || selected.value.owner || !can("admins.permissions") || me.value?.id === selected.value?.id && !isRealOwner())
// An administrator whose effective permission list is empty shows an empty grid. Say why: a disabled administrator, or a disabled one
// further up the chain (a parent is a live ceiling), removes everything below it, whatever the role would normally allow.
// Stored grants can exceed what is in force: a parent administrator or the ISP limits them. Those boxes are ticked but marked.
const inForce = computed(() => new Set(selected.value ? heldOfEffective(selected.value) : []))
const heldOfEffective = (detail) => {
  const ops = new Set(detail.operations || [])
  for (const [broad, precise] of Object.entries(BUNDLES)) if (ops.has(broad)) precise.forEach((name) => ops.add(name))
  return [...ops]
}
const limited = (name) => !!selected.value && !wildcard.value && selected.value.status === "active" && !!have.value[name] && !inForce.value.has(name) && !heldNothing.value
const limitedCount = computed(() => Object.keys(have.value).filter((name) => have.value[name] && limited(name)).length)
const allAdmins = computed(() => new Map(props.admins.map((row) => [row.id, row])))
const heldNothing = computed(() => !!selected.value && !selected.value.owner && !wildcard.value && !(selected.value.operations || []).length)
const blockedBy = computed(() => {
  if (!heldNothing.value) return null
  const seen = new Set()
  for (let cursor = selected.value; cursor && !seen.has(cursor.id); cursor = allAdmins.value.get(cursor.parent_admin_id)) {
    if (cursor.status !== "active") return cursor
    seen.add(cursor.id)
  }
  return null
})
const emptyText = computed(() => {
  if (!blockedBy.value) return t("ad_heldNothing")
  return blockedBy.value.id === selected.value.id ? t("ad_heldNothingSelf") : t("ad_heldNothingParent").replace("{name}", blockedBy.value.username)
})
// the access level: Standard (the role's own permissions), Custom (an explicit list) or GOD (every operation across the whole hierarchy; only the Owner grants or revokes it)
const level = ref("standard")
// Full (own branch), BUG-013: every feature permission this editor may grant, stored as an explicit list. The backend confines an explicit administrator to their
// home ISP and its sub-ISPs, so this is everything inside that branch and nothing outside it (no infrastructure rows, never GOD, never their own permissions).
const fullNames = computed(() => holdable(FEATURES.flatMap((row) => row.names)))
const isFull = (detail) => detail?.permissions_mode === "explicit" && fullNames.value.length > 0 && fullNames.value.every((name) => heldOf(detail).includes(name))
const levelOf = (detail) => (detail?.god ? "god" : isFull(detail) ? "full" : detail?.permissions_mode === "explicit" ? "custom" : "standard")
watch(level, (value, before) => { if (value === "full" && before && before !== "full") have.value = { ...have.value, ...Object.fromEntries(fullNames.value.map((name) => [name, true])) } })
const levelChanged = computed(() => !!selected.value && level.value !== levelOf(selected.value))
const gridLocked = computed(() => readOnly.value || level.value !== "custom")         // Standard, Full and GOD are levels, not hand-picked lists
const modeText = computed(() => (selected.value?.permissions_mode === "explicit" ? t("ad_modeExplicit") : t("ad_modeRole")))
const grantedCount = computed(() => Object.values(have.value).filter(Boolean).length)

async function open() {
  try {
    selected.value = await api("/api/admins/" + props.adminId)
    // start from what the login effectively holds (role operations included) plus the stored grants, with broad names spelled out
    have.value = Object.fromEntries(heldOf(selected.value).map((name) => [name, true]))
    appliedNote.value = ""
    level.value = levelOf(selected.value)
    markClean()
  } catch (exc) { notify(errorText(exc.message), "error") }
}
async function savePermissions() {
  if (readOnly.value && !(isOwner() && levelChanged.value)) return
  if (level.value === "god" || selected.value.god) {
    saving.value = true
    try {
      if ((level.value === "god") !== !!selected.value.god) await api("/api/admins/" + selected.value.id + "/god", { method: "POST", body: JSON.stringify({ enabled: level.value === "god" }) })
      if (level.value !== "god" && dirty.value) await saveGrants()
      notify(t("ad_permissionsSaved"))
      await open()
      emit("saved")
    } catch (exc) { notify(errorText(exc.message), "error") } finally { saving.value = false }
    return
  }
  await saveGrants()
}
async function saveGrants() {
  const grants = legacy.value.map((row) => ({ name: row.name, value: row.value || "" }))            // imported value grants (scopes) are kept as they are
  const names = new Set(Object.entries(have.value).filter(([name, on]) => on && catalog.has(name) && !BUNDLES[name]).map(([name]) => name))
  for (const [broad, precise] of Object.entries(BUNDLES)) if (precise.every((name) => names.has(name))) names.add(broad)
  for (const name of names) grants.push({ name, value: "" })
  saving.value = true
  try {
    await api("/api/admins/" + selected.value.id + "/grants", { method: "POST", body: JSON.stringify({ grants }) })
    notify(t("ad_permissionsSaved"))
    await open()
    emit("saved")
  } catch (exc) { notify(errorText(exc.message), "error") } finally { saving.value = false }
}
watch(() => props.adminId, open, { immediate: true })
</script>

<template>
<form v-if="selected" @submit.prevent="savePermissions">
    <p class="hint" data-step="identity"><b class="tech">{{ selected.username }}</b> · {{ t('ad_parentIsp') }}: <b>{{ selected.home_reseller_name || '—' }}</b> · {{ t('ad_role') }}: <b>{{ level === 'god' ? 'GOD' : selected.role }}</b></p>
    <p class="hint">{{ t('ad_permHint') }}</p>
    <p v-if="selected.owner" class="notice"><Icon name="shield" :size="15" />{{ t('ad_ownerAll') }}</p>
    <p v-else-if="readOnly" class="notice"><Icon name="lock" :size="15" />{{ t('ad_readOnly') }}</p>
    <p v-if="heldNothing" class="notice" role="status"><Icon name="alert" :size="15" /><span>{{ emptyText }}{{ selected.permissions_mode !== 'explicit' && !readOnly ? ' ' + t('ad_replaceWarn') : '' }}</span></p>
    <fieldset v-if="!selected.owner" class="level" data-section="access-level">
      <legend>{{ t('ad_level') }}</legend>
      <label class="check"><input v-model="level" type="radio" value="standard" :disabled="readOnly || selected.permissions_mode === 'explicit'" />{{ t('ad_levelStandard') }}</label>
      <label class="check"><input v-model="level" type="radio" value="custom" :disabled="readOnly" />{{ t('ad_levelCustom') }}</label>
      <label class="check"><input v-model="level" type="radio" value="full" :disabled="readOnly" data-level="full" />{{ t('ad_levelFull') }}</label>
      <label v-if="isOwner() || selected.god" class="check"><input v-model="level" type="radio" value="god" :disabled="!isOwner()" data-level="god" />GOD</label>
      <p v-if="level === 'god'" class="notice" data-step="god-note"><Icon name="shield" :size="15" />{{ t('ad_godNote') }}</p>
      <p v-if="level === 'full'" class="notice" data-step="full-note"><Icon name="shield" :size="15" />{{ t('ad_fullNote') }}</p>
    </fieldset>
    <div v-if="!readOnly && !selected.owner && level === 'custom'" class="toolbar perm-quick">
      <label class="field"><span>{{ t('ad_quickSet') }}</span>
        <select v-model="templateId" @change="applyTemplate"><option value="">—</option>
          <option v-for="item in TEMPLATES.filter((x) => x.names !== null)" :key="item.id" :value="item.id">{{ t(item.label) }}</option></select></label>
      <label class="field"><span>{{ t('ad_copyFrom') }}</span>
        <select v-model="copySource" @change="copyPermissions"><option value="">—</option>
          <option v-for="row in admins.filter((item) => !item.owner && item.id !== selected.id)" :key="row.id" :value="row.id">{{ row.username }}</option></select></label>
    </div>
    <div v-if="!gridLocked && !selected.owner" class="row" data-step="select-all"><button type="button" class="quiet" @click="selectAll(true)">{{ t('ad_selectAll') }}</button><button type="button" class="quiet" @click="selectAll(false)">{{ t('ad_deselectAll') }}</button></div>
    <p v-if="appliedNote" class="hint" role="status"><Icon name="info" :size="12" /> {{ appliedNote }} {{ t('ad_notSavedYet') }}</p>
    <p v-if="limitedCount" class="notice" role="status"><Icon name="alert" :size="15" />{{ t('ad_limitedNote').replace('{n}', String(limitedCount)) }}</p>
    <p v-if="level === 'god'" class="hint" data-step="god-summary"><Icon name="shield" :size="12" /> {{ t('pm_godAll') }}</p>
    <div v-else class="perm-modules" data-section="permission-matrix">
      <div class="perm-modules-head"><b>{{ t('ad_matrix') }}</b> <span class="muted">({{ grantedCount }})</span><span class="grow" />
        <button type="button" class="quiet" data-action="perm-open-all" @click="openModules = new Set(modules.map((m) => m.id))">{{ t('pm_openAll') }}</button>
        <button type="button" class="quiet" data-action="perm-close-all" @click="openModules = new Set()">{{ t('pm_closeAll') }}</button></div>
      <details v-for="mod in modules" :key="mod.id" class="perm-module" :open="openModules.has(mod.id)" :data-module="mod.id" @toggle="toggleModule(mod.id, $event)">
        <summary><b>{{ t(mod.label) }}</b><span class="perm-count" :class="{ full: countOf(mod).on === countOf(mod).all && countOf(mod).all }">{{ countOf(mod).on }} / {{ countOf(mod).all }}</span>
          <span v-if="!gridLocked" class="perm-mod-actions"><button type="button" class="quiet" @click.prevent="setModule(mod, true)">{{ t('ad_selectAll') }}</button><button type="button" class="quiet" @click.prevent="setModule(mod, false)">{{ t('ad_deselectAll') }}</button></span></summary>
        <div v-for="row in mod.rows" :key="row.id" class="perm-row" :class="{ solo: mod.rows.length === 1 && !row.note }" :data-row="row.id">
          <div v-if="mod.rows.length > 1 || row.note" class="perm-row-label"><b v-if="mod.rows.length > 1">{{ t(row.label) }}</b><span v-if="row.note" class="cell-sub">{{ t(row.note) }}</span></div>
          <div class="perm-row-boxes">
            <label v-for="name in row.names" :key="name" class="perm" :class="{ locked: !actorHolds(name) && !have[name], limited: limited(name) }"
                   :title="name + (!actorHolds(name) && !have[name] ? ' · ' + t('ad_cannotGrant') : '') + (limited(name) ? ' · ' + t('ad_limitedHint') : '')">
              <input type="checkbox" :checked="wildcard || !!have[name]" :disabled="gridLocked || (!actorHolds(name) && !have[name])" @change="have[name] = $event.target.checked" />
              <span>{{ t(LABEL[name] || 'pm_col_' + kindOf(name)) }}</span>
              <Icon v-if="!actorHolds(name) && !have[name]" name="lock" :size="11" />
              <Icon v-else-if="limited(name)" name="alert" :size="11" />
            </label>
          </div>
        </div>
      </details>
    </div>
    <p class="hint" style="margin-top: 8px"><Icon name="info" :size="12" /> {{ modeText }} <Icon name="lock" :size="11" /> {{ t('pm_legend') }}</p>
    <div v-if="legacy.length" class="card" style="margin-top: 12px; background: var(--surface-2)">
      <div class="card-head">{{ t('ad_imported') }}</div>
      <p class="hint">{{ t('ad_importedHint') }}</p>
      <p v-for="row in legacy" :key="row.name"><code class="tech">{{ row.name }}</code><span v-if="row.value" class="muted"> = {{ row.value }}</span></p>
    </div>
    <div v-if="!readOnly || (isOwner() && levelChanged)" class="row" style="margin-top: 12px"><button class="primary" type="submit" :disabled="saving || (!dirty && !levelChanged)">{{ t('save') }}</button><span class="hint">{{ t('ad_grantedCount').replace('{n}', String(grantedCount)) }}</span><span v-if="dirty" class="hint">{{ t('cu_unsaved') }}</span></div>
    <p class="hint" style="margin-top: 10px">{{ t('delegationNote') }}</p>
  </form>
</template>

<style scoped>
.level { display: flex; flex-wrap: wrap; gap: 6px 16px; }
.perm-modules { display: grid; gap: 8px; margin-top: 8px; }
.perm-modules-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.perm-module { border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface-2); }
.perm-module > summary { cursor: pointer; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; padding: 8px 12px; }
.perm-count { font-size: 12px; padding: 1px 8px; border-radius: 999px; background: var(--surface-3); }
.perm-count.full { background: var(--ok-soft, var(--surface-3)); }
.perm-mod-actions { margin-inline-start: auto; display: inline-flex; gap: 4px; }
.perm-row { display: grid; grid-template-columns: minmax(120px, 200px) 1fr; gap: 6px 12px; padding: 8px 12px; border-top: 1px solid var(--line); }
.perm-row-label { display: grid; gap: 2px; min-width: 0; overflow-wrap: anywhere; }
.perm-row-boxes { display: flex; flex-wrap: wrap; gap: 4px 14px; min-width: 0; }
.perm { display: inline-flex; align-items: center; gap: 4px; white-space: normal; overflow-wrap: anywhere; }
.perm.locked { opacity: .55; }
.perm-row.solo { grid-template-columns: 1fr; }
@media (max-width: 640px) { .perm-row { grid-template-columns: 1fr; } }
</style>
