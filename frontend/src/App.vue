<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue"
import { useRoute, useRouter } from "vue-router"
import BrandLogo from "./components/BrandLogo.vue"
import CreatorCredit from "./components/CreatorCredit.vue"
import Icon from "./components/Icon.vue"
import { api } from "./api"
import { calendarMode, setCalendar } from "./format"
import { savePreference } from "./themes"
function toggleCalendar() { const next = calendarMode.value === "jalali" ? "gregorian" : "jalali"; setCalendar(next); savePreference("calendar", next) }
import { applyLocale, t, useI18n } from "./i18n"
import { loadMe, loadServerAccess, serverAccess } from "./manage"
import { dismiss, toasts } from "./notify"
import { THEMES, choice, pick, resolve, restore, start } from "./themes"

const route = useRoute()
const router = useRouter()
const { locale, toggle } = useI18n()
const profile = ref(null)
const menuOpen = ref(false)
const railOpen = ref(false)
const quick = ref("")
const searchEl = ref(null)
const themeOpen = ref(false)
const themeOptions = [{ id: "system", name: "th_system" }, ...THEMES]          // the switcher offers what Settings offers: every preset and System
let restored = false                      // the account's saved theme is fetched once per sign-in

// The sidebar follows IBSng's own grouping (its icon menu: Home, User, Group, Report, Admin, Setting) so it is familiar at once, as collapsible groups: Customers (find, add, bulk create, history, import),
// Groups, Reports (online users, logs, usage, accounting, audit), Administration (ISPs and their administrators, wallet, pricing), then what IBSng calls Setting split in two: Infrastructure (RAS and
// the servers behind it) and System. One page, one place: nothing is listed twice. An item may name a query (`?focus=create`) so that a creation form has its own entry; every entry is shown only to an
// administrator who holds its permission.
const sections = [
  { label: "nav_home", single: true, icon: "dashboard", items: [{ to: "/", key: "dashboard", icon: "dashboard" }] },
  { label: "nav_customers", icon: "users", items: [
    { to: "/customer-search", key: "customerSearch", icon: "search", perm: "customers.read" },
    { to: "/users", query: { focus: "create" }, key: "addUser", icon: "plus", perm: "customers.create" },
    { to: "/users", query: { focus: "bulk" }, key: "batchCreate", icon: "copy", perm: "customers.create" },
    { to: "/users", query: { tab: "history" }, key: "cu_history", icon: "list", perm: "customers.read" },
  ] },
  { label: "nav_groups", icon: "group", items: [
    { to: "/groups", key: "groups", icon: "group", perm: "groups.read" },
    { to: "/groups", query: { focus: "create" }, key: "addGroup", icon: "plus", perm: "groups.create" },
  ] },
  { label: "nav_reports", icon: "reports", items: [
    { to: "/online", key: "onlineUsers", icon: "online", perm: "sessions.read" },
    { to: "/connections", key: "connectionLogs", icon: "list", perm: "sessions.read" },
    { to: "/reports", key: "reports", icon: "reports", perm: "customers.read" },
    { to: "/accounting", key: "ac_nav", icon: "reports", perm: "wallet.read" },
    { to: "/audit", key: "audit", icon: "audit", perm: "audit.read" },
  ] },
  { label: "nav_admin", icon: "tree", items: [
    { to: "/resellers", key: "nav_isps", icon: "tree", perm: "resellers.read" },
    { to: "/agency", key: "agy_nav", icon: "tree", perm: "resellers.read" },
    { to: "/tickets", key: "tk_nav", icon: "list", perm: "customers.read" },
    { to: "/wallet", key: "wallet", icon: "wallet", perm: "wallet.read" },
    { to: "/pricing", key: "pricing", icon: "tag", perm: "pricing.read" },
  ] },
  { label: "nav_infra", icon: "server", items: [
    { to: "/ras", key: "ras", icon: "router", perm: "ras.read" },
    { to: "/nas", key: "nas", icon: "router", perm: "nas.read" },
    { to: "/servers", key: "m_servers", icon: "server", perm: "servers.read", servers: true },
    { to: "/sanaei", key: "m_sanaei", icon: "globe", perm: "servers.read", servers: true },
    { to: "/shahan", key: "m_shahan", icon: "globe", perm: "servers.read", servers: true },
    { to: "/tunnels", key: "m_tunnels", icon: "swap", perm: "servers.read", servers: true },
    { to: "/wireguard", key: "wireguard", icon: "lock", perm: "wireguard.read" },
  ] },
  { label: "nav_system", icon: "sliders", items: [
    { to: "/application", key: "app_nav", icon: "phone", perm: "clientapp.read", sub: [["servers", "app_tabServers"], ["openvpn", "app_tabOpenvpn"], ["guides", "agy_tab"], ["unlock", "un_tab"], ["publish", "app_tabPublish"]] },
    { to: "/telegram", key: "tg_nav", icon: "online", perm: "telegram.read", sub: [["bots", "tg_tabBots"], ["egress", "tg_tabEgress", true], ["menus", "mb_tab", true], ["health", "tg_tabHealth"]] },
    { to: "/backups", key: "backupRestore", icon: "archive", perm: "backups.read" },
    { to: "/app-builder", key: "ab_nav", icon: "phone", owner: true },
    { to: "/domains", key: "ds_nav", icon: "globe", owner: true },
    { to: "/import", key: "im_nav", icon: "download", owner: true },
    { to: "/settings", key: "settings", icon: "sliders", sub: [["modules", "set_tab_modules"], ["system", "set_tab_system"], ["account", "set_tab_account"], ["enforcement", "set_tab_enforcement", true]] },
    { to: "/account", key: "acct_nav", icon: "user", owner: true },
  ] },
]
// no page-head "add" buttons: every creation form has its own sidebar entry (and, on its page, its own tab)
const quickActions = {}

function allowed(item) {
  if (!profile.value) return false
  if (item.owner) return profile.value.role === "owner"          // the Owner's own tools
  if (!item.perm) return true
  // servers, panels and tunnels (B31): the precise `servers.read` (the servers assigned to the administrator's ISP), or the older `ras.read` for an administrator with no ISP limit only
  if (item.servers) return profile.value.role === "owner" || !!profile.value.god || !!profile.value.permissions?.includes("servers.read") || !!serverAccess.value?.read_all
  return profile.value.role === "owner" || !!profile.value.god || profile.value.permissions?.includes(item.perm)          // a GOD administrator sees what the Owner sees (the Owner's own tools aside)
}
// a page with its own tabs lists them beneath its sidebar entry while it is open: [tab, label key, Owner/GOD only]
const subOpen = ref("")                                                    // the one tabbed page whose sections are unfolded (a drawer: open and close with its caret)
const isCurrent = (item) => !!current.value && itemId(current.value) === itemId(item)
const subOf = (item) => (item.sub || []).filter(([, , ownerOnly]) => !ownerOnly || profile.value?.role === "owner" || !!profile.value?.god)
const subOn = (item, tab) => (subOf(item).some(([id]) => id === route.query.tab) ? route.query.tab : subOf(item)[0]?.[0]) === tab
const visible = computed(() => sections.map((section) => ({ ...section, items: section.items.filter(allowed) })).filter((section) => section.items.length))
// the phone's bottom bar: the four pages used all day; everything else is behind "More" (the same drawer as the menu button)
const TAB_PATHS = ["/", "/customer-search", "/online", "/groups"]
const TAB_LABEL = { "/customer-search": "tabSearch", "/online": "tabOnline" }          // short words: four labels and "More" share one phone-wide row
const tabs = computed(() => flat.value.filter((item) => !item.query && TAB_PATHS.includes(item.to) && allowed(item)).sort((x, y) => TAB_PATHS.indexOf(x.to) - TAB_PATHS.indexOf(y.to)))
const flat = computed(() => sections.flatMap((section) => section.items.map((item) => ({ ...item, section: section.label }))))
const sameQuery = (item) => Object.entries(item.query || {}).every(([key, value]) => String(route.query[key] ?? "") === String(value))
const itemId = (item) => item.to + JSON.stringify(item.query || {})
const target = (item) => (item.to === "/customer-search" ? { path: item.to, query: { fresh: "1" } } : item.query ? { path: item.to, query: item.query } : item.to)   // Customer Search from the menu: an empty form (BUG-003)
// the item of the current page: the longest path that matches, and among entries of the same path the one whose query matches too (the plain page when none does)
const current = computed(() => {
  const path = route.path
  if (/^\/users\/[^/]+/.test(path)) return flat.value.find((item) => item.to === "/customer-search") || null          // a customer's own page belongs to Customer Search (IBSng: User Information)
  const matches = flat.value.filter((item) => (item.to === "/" ? path === "/" : path.startsWith(item.to)) && sameQuery(item))
  return matches.sort((a, b) => b.to.length - a.to.length || Object.keys(b.query || {}).length - Object.keys(a.query || {}).length)[0] || null
})
const pageTitle = computed(() => {
  if (route.path.startsWith("/users/") && route.params.id) return t("userInformation")
  return current.value ? t(current.value.key) : t("dashboard")
})
watch(() => current.value?.to, (to) => { if (to && sections.some((section) => section.items.some((item) => item.to === to && item.sub))) subOpen.value = to }, { immediate: true })
const sectionTitle = computed(() => (current.value && current.value.to !== "/" ? t(current.value.section) : ""))
// collapsible groups: the one that holds the current page opens by itself; what the administrator opens or closes is remembered in this browser
const NAV_STORE = "ng-nav-open"
const openGroups = ref((() => { try { return JSON.parse(localStorage.getItem(NAV_STORE) || "{}") || {} } catch { return {} } })())
const isOpen = (section) => !!openGroups.value[section.label]
const holdsCurrent = (section) => !!current.value && section.items.some((item) => itemId(item) === itemId(current.value))
function remember(next) {
  openGroups.value = next
  try { localStorage.setItem(NAV_STORE, JSON.stringify(next)) } catch { /* a remembered state is a convenience */ }
}
function toggleGroup(section) { remember({ ...openGroups.value, [section.label]: !isOpen(section) }) }
// going to another section opens that one and folds the rest, so the menu stays short; moving inside a section never touches what the administrator opened or closed
watch(() => current.value?.section, (label, before) => { if (label) remember(before === undefined ? { ...openGroups.value, [label]: true } : { [label]: true }) }, { immediate: true })
const action = computed(() => {
  const base = "/" + route.path.split("/")[1]
  const item = quickActions[base]
  if (!item || route.path !== base || route.query.focus === "create") return null
  return allowed(item) ? item : null
})
const initial = computed(() => (profile.value?.username || "?").slice(0, 2))
const now = ref(new Date())                                                // the header clock: one tick a second, Tehran time like the rest of the panel
let ticker = 0
const clock = computed(() => new Intl.DateTimeFormat(locale.value === "fa" ? "fa-IR" : "en-GB", { numberingSystem: "latn", timeZone: "Asia/Tehran", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(now.value))
const today = computed(() => new Intl.DateTimeFormat(locale.value === "fa" ? "fa-IR" : "en-GB", {
  calendar: calendarMode.value === "jalali" ? "persian" : "gregory", numberingSystem: "latn", timeZone: "Asia/Tehran",
  weekday: "short", year: "numeric", month: "short", day: "numeric",
}).format(now.value))

async function loadProfile() {
  if (!localStorage.getItem("ng-token") || route.path === "/login" || route.path === "/c") {          // /c is the customer's own page: no administrator involved
    profile.value = null
    restored = false
    return
  }
  try { profile.value = await api("/api/me") } catch { profile.value = null }
  if (profile.value) { await loadMe(); await loadServerAccess() }          // what this administrator may do with servers (the pages and the menu read it)
  if (profile.value && !restored) { restored = true; restore() }
}
function runQuick() {
  const q = quick.value.trim()
  if (!q) return
  router.push({ path: "/customer-search", query: { adv: JSON.stringify([{ field: "username", op: "contains", value: q }]), run: "1" } })          // IBSng's quick lookup: the same search, already run
  quick.value = ""
}
function logout() {
  const token = localStorage.getItem("ng-token")
  if (token) fetch("/api/logout", { method: "POST", headers: { authorization: `Bearer ${token}` }, keepalive: true }).catch(() => {})       // best effort: the token is also dropped here
  localStorage.removeItem("ng-token")
  menuOpen.value = false
  router.push("/login")
}
function outside(event) {
  if (!event.target.closest?.(".account")) menuOpen.value = false
  if (!event.target.closest?.(".theme-switch")) themeOpen.value = false
}
function chooseTheme(id) { pick(id); themeOpen.value = false }
function escape(event) {
  if (event.key === "Escape") { menuOpen.value = false; themeOpen.value = false; railOpen.value = false }
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(event.target?.tagName || "") || event.target?.isContentEditable
  if (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey && searchEl.value) { event.preventDefault(); searchEl.value.focus() }          // "/" jumps to the quick search, as in most consoles
}
onMounted(async () => {
  applyLocale()
  start()
  document.addEventListener("click", outside)
  document.addEventListener("keydown", escape)
  ticker = setInterval(() => { now.value = new Date() }, 1000)
  await loadProfile()
})
onBeforeUnmount(() => {
  document.removeEventListener("click", outside)
  document.removeEventListener("keydown", escape)
  clearInterval(ticker)
})
watch(() => route.fullPath, () => { railOpen.value = false })
watch(() => route.path, loadProfile)
watch(locale, applyLocale)
</script>

<template>
  <RouterView v-if="route.path === '/login' || route.path === '/c'" />
  <div v-else class="shell">
    <a class="skip" href="#main">{{ t('skipToContent') }}</a>
    <aside class="rail" :class="{ open: railOpen }" :aria-label="t('navigation')">
      <div class="brand"><BrandLogo size="sm" /></div>
      <nav class="nav" :aria-label="t('navigation')">
        <div v-for="section in visible" :key="section.label" class="nav-group" :data-group="section.label">
          <template v-if="section.single">
            <RouterLink v-for="item in section.items" :key="itemId(item)" :to="target(item)" active-class="nav-off" exact-active-class="nav-off" class="nav-link nav-top"
                        :class="{ 'router-link-active': current && itemId(current) === itemId(item) }" :aria-current="current && itemId(current) === itemId(item) ? 'page' : undefined">
              <Icon :name="item.icon" :size="17" />{{ t(item.key) }}
            </RouterLink>
          </template>
          <template v-else>
            <button type="button" class="nav-head" :class="{ 'has-current': holdsCurrent(section) }" :aria-expanded="isOpen(section)" :aria-controls="'nav-' + section.label" :data-toggle="section.label" @click="toggleGroup(section)">
              <Icon :name="section.icon" :size="17" /><span>{{ t(section.label) }}</span><Icon name="down" :size="14" class="nav-caret" />
            </button>
            <div v-show="isOpen(section)" :id="'nav-' + section.label" class="nav-items">
              <template v-for="item in section.items" :key="itemId(item)">
                <div class="nav-row">
                  <RouterLink :to="target(item)" active-class="nav-off" exact-active-class="nav-off" class="nav-link"
                              :class="{ 'router-link-active': isCurrent(item) }" :aria-current="isCurrent(item) ? 'page' : undefined" @click="item.sub && (subOpen = item.to)">
                    <Icon :name="item.icon" :size="16" />{{ t(item.key) }}
                  </RouterLink>
                  <button v-if="item.sub" type="button" class="nav-subcaret" :aria-expanded="subOpen === item.to" :aria-label="t(item.key)" @click="subOpen = subOpen === item.to ? '' : item.to"><Icon name="down" :size="13" /></button>
                </div>
                <div class="nav-sub" :class="{ open: item.sub && subOpen === item.to }">
                  <div>
                    <a v-for="[tab, key] in subOf(item)" :key="tab" :href="router.resolve({ path: item.to, query: { tab } }).href" class="nav-sublink"
                       :class="{ on: isCurrent(item) && subOn(item, tab) }" :data-sub="tab" @click.prevent="router.push({ path: item.to, query: { tab } })">{{ t(key) }}</a>
                  </div>
                </div>
              </template>
            </div>
          </template>
        </div>
      </nav>
    </aside>
    <div class="scrim" :class="{ open: railOpen }" @click="railOpen = false" />
    <nav class="tabbar" :aria-label="t('navigation')">
      <RouterLink v-for="item in tabs" :key="itemId(item)" :to="target(item)" active-class="nav-off" exact-active-class="nav-off" class="tab" :class="{ on: current && itemId(current) === itemId(item) }" :aria-current="current && itemId(current) === itemId(item) ? 'page' : undefined">
        <Icon :name="item.icon" :size="20" /><span>{{ t(TAB_LABEL[item.to] || item.key) }}</span>
      </RouterLink>
      <button type="button" class="tab" :class="{ on: railOpen }" :aria-expanded="railOpen" @click.stop="railOpen = !railOpen"><Icon name="menu" :size="20" /><span>{{ t('tabMore') }}</span></button>
    </nav>
    <div class="main">
      <header class="topbar">
        <button class="menu-btn icon" type="button" :aria-label="t('navigation')" @click="railOpen = !railOpen"><Icon name="menu" /></button>
        <div class="crumbs-top" :title="pageTitle"><span v-if="sectionTitle" class="crumb-sec">{{ sectionTitle }}</span><h1 class="crumb-page">{{ pageTitle }}</h1></div>
        <form v-if="allowed({ perm: 'customers.read' })" class="top-search" role="search" @submit.prevent="runQuick">
          <Icon name="search" :size="15" />
          <input ref="searchEl" v-model="quick" type="search" class="tech" :placeholder="t('quickSearch')" :aria-label="t('quickSearch')" /><kbd class="kbd" aria-hidden="true">/</kbd>
        </form>
        <div class="top-clock" :title="t('ap_clock')" data-section="clock"><b class="tech">{{ clock }}</b><span>{{ today }}</span></div>
        <div class="theme-switch">
          <button class="theme-btn icon" type="button" :title="t('ap_title')" :aria-label="t('ap_title')" aria-haspopup="menu" :aria-expanded="themeOpen" data-action="theme-menu" @click.stop="themeOpen = !themeOpen"><i class="sw" :data-theme-preview="resolve(choice)" aria-hidden="true" /></button>
          <div v-if="themeOpen" class="menu theme-menu" role="menu" :aria-label="t('ap_title')">
            <button v-for="item in themeOptions" :key="item.id" type="button" role="menuitemradio" :aria-checked="choice === item.id" :data-theme-option="item.id" @click="chooseTheme(item.id)">
              <i v-if="item.id !== 'system'" class="sw" :data-theme-preview="item.id" aria-hidden="true" /><i v-else class="sw sw-sys" aria-hidden="true" />{{ t(item.name) }}<Icon v-if="choice === item.id" name="check" :size="16" />
            </button>
          </div>
        </div>
        <div class="account">
          <button class="account-btn" type="button" :aria-expanded="menuOpen" aria-haspopup="menu" @click.stop="menuOpen = !menuOpen">
            <span class="avatar">{{ initial }}</span><span class="who-name">{{ profile?.username }}</span><Icon name="down" :size="14" />
          </button>
          <div v-if="menuOpen" class="menu" role="menu">
            <div class="who"><b class="tech">{{ profile?.username }}</b><span class="muted">{{ profile?.role }} · {{ today }}</span></div>
            <RouterLink v-if="profile?.role === 'owner'" class="menu-link" role="menuitem" to="/account" data-action="my-account" @click="menuOpen = false"><Icon name="user" />{{ t('acct_nav') }}</RouterLink>
            <RouterLink class="menu-link" role="menuitem" :to="{ path: '/settings', hash: '#appearance' }" @click="menuOpen = false"><Icon :name="THEMES.find((x) => x.id === choice)?.dark === false ? 'sun' : 'moon'" />{{ t('ap_title') }}: {{ t(choice === 'system' ? 'th_system' : 'th_' + choice) }}</RouterLink>
            <button type="button" role="menuitem" @click="toggle"><Icon name="globe" />{{ t('language') }}</button>
            <button type="button" role="menuitem" @click="toggleCalendar"><Icon name="clock" />{{ calendarMode === 'jalali' ? t('jalali') : t('gregorian') }}</button>
            <button type="button" role="menuitem" @click="logout"><Icon name="logout" />{{ t('exit') }}</button>
          </div>
        </div>
      </header>
      <div class="content">
        <div v-if="action" class="page-head">
          <div class="actions"><RouterLink :to="action.to" class="primary btn"><Icon name="plus" :size="15" />{{ t(action.key) }}</RouterLink></div>
        </div>
        <main id="main" class="page" tabindex="-1"><RouterView /></main>
      </div>
      <footer class="foot"><CreatorCredit /></footer>
    </div>
    <div class="toasts" aria-live="polite">
      <div v-for="item in toasts" :key="item.id" class="toast" :class="item.kind" :role="item.kind === 'error' ? 'alert' : 'status'">
        <Icon :name="item.kind === 'error' ? 'alert' : 'check'" :size="16" /><span>{{ item.text }}</span>
        <button class="quiet icon" type="button" :aria-label="t('close')" @click="dismiss(item.id)"><Icon name="x" :size="14" /></button>
      </div>
    </div>
  </div>
</template>
