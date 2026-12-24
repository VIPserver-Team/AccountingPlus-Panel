// Settings redesign (2026-12-10). Five tabs; the Modules tab shows one state per module, the counts its own API gives this login and a next action.
// Every state shown is compared with what the backend holds; every control on every tab is exercised; three viewport sizes; three roles.
const OWNER = ["owner", "owner-password"]
const MODULE_IDS = ["customers", "groups", "resellers", "sessions", "nas", "ras", "wireguard", "sanaei", "shahan", "backup", "restore", "ibsng-import", "audit", "telegram"]
const overflow = (h) => h.eval("document.documentElement.scrollWidth - window.innerWidth")
const settled = (h) => h.waitFor("document.querySelectorAll('[data-module]').length === 14 && ![...document.querySelectorAll('[data-module]')].some((c) => c.dataset.state === 'checking')",
  { label: "every module checked", timeout: 15000 })
const stateOf = (h, id) => h.eval(`document.querySelector('[data-module="${id}"]').dataset.state`)
const states = (h) => h.eval("Object.fromEntries([...document.querySelectorAll('[data-module]')].map((c) => [c.dataset.module, c.dataset.state]))")
// no element sticks out of its card (clipped text, overlapping rows)
const clipped = (h) => h.eval(`[...document.querySelectorAll('.ms-card')].filter((card) => { const box = card.getBoundingClientRect();
  return [...card.querySelectorAll('*')].some((el) => { const r = el.getBoundingClientRect(); return r.width && (r.right > box.right + 1 || r.left < box.left - 1) }) }).map((c) => c.dataset.module)`)

export const scenarios = [
  {
    id: "U30-settings", pkg: "U30", title: "Settings: tabs, one honest state per module matching the backend, a working next action, every control, no remote-operations switch, desktop/tablet/mobile, three roles",
    async run(h) {
      // ---- layout at three sizes, Persian right to left
      for (const [width, height] of [[1440, 1000], [820, 1180], [390, 844]]) {
        await h.setViewport(width, height)
        await h.signIn(...OWNER, { locale: "fa" })
        await h.goto("/settings", { settle: 1500 })
        await settled(h)
        h.check((await h.count("[data-module]")) === 14, `${width}px: fourteen modules`)
        h.check((await h.eval("document.documentElement.dir")) === "rtl", `${width}px: right to left`)
        h.check((await overflow(h)) <= 1, `${width}px: no sideways scroll`, String(await overflow(h)))
        h.check((await clipped(h)).length === 0, `${width}px: nothing sticks out of a module card`, JSON.stringify(await clipped(h)))
        h.check(!/\b(ms|set)_[a-z_]+\b/.test(await h.text("main, .page")), `${width}px: no raw translation key`)
        h.check((await h.count(".ms-card .pill")) === 14, `${width}px: exactly one state per module`)
        await h.shot(`settings-modules-${width}`)
      }
      await h.setViewport(1440, 1100)
      await h.signIn(...OWNER)
      await h.goto("/settings", { settle: 1500 })
      await settled(h)
      const shown = await states(h)
      h.check(MODULE_IDS.every((id) => shown[id]), "every module of the Owner's list is on the page", JSON.stringify(shown))

      // ---- each state agrees with the backend
      const items = async (path) => (await h.api("GET", path)).body.items || []
      const ras = await items("/api/ras")
      for (const kind of ["sanaei", "shahan"]) {
        const rows = ras.filter((row) => row.kind === kind)
        const expected = rows.some((row) => row.last_error) ? "failed" : rows.length ? "partial" : "not_configured"
        h.check(shown[kind] === expected, `${kind}: ${expected} (${rows.length} registered)`, shown[kind])
      }
      const pairs = { nas: ["/api/nas", "live"], wireguard: ["/api/wireguard/servers", "partial"], telegram: ["/api/telegram/bots", "lab"], backup: ["/api/backups", "verified"] }
      for (const [id, [path, level]] of Object.entries(pairs)) {
        const count = (await items(path)).length
        h.check(shown[id] === (count ? level : "not_configured"), `${id}: ${count ? level : "not configured"} with ${count} registered`, shown[id])
      }
      h.check(shown.telegram !== "live" && shown.telegram !== "verified", "Telegram is never shown as verified live: no real bot token was ever used")
      const total = (await h.api("GET", "/api/customers?page_size=1")).body.total
      h.check((await h.text('[data-module="customers"] [data-col=live]')).includes(String(total)), "the customer count is the backend's own total", String(total))
      h.check(shown.customers === "verified" && shown.groups === "verified", "core business modules are verified, not more")

      // ---- the evidence folds open; the legend explains every state
      await h.click('[data-module="shahan"] .ms-why summary')
      h.check((await h.text('[data-module="shahan"] .ms-why')).includes("SSH panel"), "the Shahan evidence says what was and was not proven")
      await h.click(".ms-legend-wrap summary")
      h.check((await h.count(".ms-legend dt")) === 7, "the legend names all seven states")

      // ---- a module whose API fails shows Error with the diagnostic, not a green state
      await h.intercept([{ path: /\/api\/backups$/, method: "GET", status: 500, json: { detail: "backup_store_unreadable" } }])
      h.mark()
      await h.click("[data-action=recheck-modules]")
      await settled(h)
      h.check((await stateOf(h, "backup")) === "failed" && (await stateOf(h, "restore")) === "failed", "a failing backup API shows Error on Backup and Restore")
      h.check((await h.text('[data-module="backup"] [data-col=live]')).length > 0, "the error is described on the card")
      h.check(h.calls("GET", /\/api\/nas$/).length === 1, "Check again re-runs the probes once each")
      await h.clearIntercept()
      // a registered panel that reports an error is shown as Error with that error
      await h.intercept([{ path: /\/api\/ras$/, method: "GET", json: { items: [{ id: "x", kind: "sanaei", name: "lab-panel", last_error: "panel_login_failed", operational: false, live_qualified: false }] } }])
      await h.click("[data-action=recheck-modules]")
      await settled(h)
      h.check((await stateOf(h, "sanaei")) === "failed", "a Sanaei panel with an error is shown as Error")
      h.check((await h.text('[data-module="sanaei"] [data-action=module-next]')).length > 0, "and offers the next action")
      await h.clearIntercept()
      await h.click("[data-action=recheck-modules]")
      await settled(h)

      // ---- next action goes to the module's own page
      for (const [id, path] of [["nas", "/nas"], ["sanaei", "/sanaei"], ["ibsng-import", "/import"], ["telegram", "/telegram"]]) {
        await h.goto("/settings", { settle: 800 })
        await settled(h)
        await h.click(`[data-module="${id}"] [data-action=module-next]`)
        await h.waitFor(`location.pathname === ${JSON.stringify(path)}`, { label: `${id} opens ${path}` })
        h.check((await h.eval("location.pathname")) === path, `${id}: the next action opens ${path}`)
      }

      // ---- System tab: update status, customer-app gate, migrations (every control is a real API call)
      await h.goto("/settings?tab=system", { settle: 1500 })
      h.check(await h.exists("[data-section=system-update]"), "System: the update card is there")
      h.check(await h.exists("[data-section=migrations]"), "System: the migrations list is there")
      const migrations = (await h.api("GET", "/api/migrations")).body.items
      h.check((await h.text("[data-section=migrations] summary")).includes(`${migrations.filter((m) => m.applied).length}/${migrations.length}`), "the migration count is the backend's")
      if (await h.exists("[data-action=open-gate]")) {
        await h.eval("window.confirm = () => true; 1")
        await h.click("[data-action=open-gate]")
        await h.waitFor("!!document.querySelector('[data-action=close-gate]')", { label: "gate opened" })
        h.check((await h.api("GET", "/api/client-app/config")).body.restricted === false, "Open the app gate: the backend holds it open")
        await h.click("[data-action=close-gate]")
        await h.waitFor("!!document.querySelector('[data-action=open-gate]')", { label: "gate closed" })
        h.check((await h.api("GET", "/api/client-app/config")).body.restricted === true, "Close the app gate: the backend holds it closed again")
      }

      // ---- Account tab: the Owner's own account page and the theme
      await h.goto("/settings?tab=account", { settle: 1000 })
      h.check(await h.exists("[data-action=open-my-account]"), "Account: the link to the Administrator's own account page")
      await h.click('[data-theme-option="pearl"]')
      h.check((await h.eval("document.documentElement.dataset.theme || document.body.dataset.theme || ''")) !== "" , "choosing a theme applies it")
      await h.click('[data-theme-option="midnight"]')
      await h.click("[data-action=open-my-account]")
      await h.waitFor("location.pathname === '/account'", { label: "account page" })

      // ---- Enforcement and Advanced tabs (Owner only)
      await h.goto("/settings?tab=enforcement", { settle: 1000 })
      h.check(await h.exists("[data-section=enforcement-preview]") && await h.exists("[data-section=scoped-enforcement]"), "Enforcement: preview and scoped jobs")
      // there is no global remote-operations switch: no Advanced tab, no switch on any tab, and its API is gone
      h.check(!(await h.exists("[data-tab=advanced]")), "no Advanced tab: remote operations need no global switch")
      for (const name of ["modules", "system", "account", "enforcement"]) {
        await h.goto(`/settings?tab=${name}`, { settle: 600 })
        h.check(!(await h.exists(".remote-bar[data-remote]")), `${name}: no remote-operations switch`)
      }
      const gone = [(await h.api("GET", "/api/remote")).status, (await h.api("POST", "/api/remote", { enabled: true })).status]
      h.check(gone.every((code) => code === 404), "the switch's API no longer exists (GET and POST /api/remote answer 404)", JSON.stringify(gone))

      // ---- a read-only operator: modules it may not read are Not available, owner tabs are absent
      await h.signIn("viewer1", "password")
      await h.goto("/settings", { settle: 1500 })
      await settled(h)
      const viewer = await states(h)
      h.check(Object.values(viewer).includes("unavailable"), "modules that login may not read show as Not available", JSON.stringify(viewer))
      h.check(viewer.customers !== "unavailable", "a login that may read customers sees their state")
      h.check(!(await h.exists("[data-tab=enforcement]")) && !(await h.exists("[data-tab=advanced]")), "no Enforcement or Advanced tab for the operator")
      h.check((await h.count('[data-state="unavailable"] [data-action=module-next]')) === 0, "no next action is offered for what the login may not see")

      // ---- an ISP administrator sees its own scope only
      await h.signIn("deskhos", "password")
      await h.goto("/settings", { settle: 1500 })
      await settled(h)
      const ispTotal = (await h.api("GET", "/api/customers?page_size=1")).body.total
      h.check((await h.text('[data-module="customers"] [data-col=live]')).includes(String(ispTotal)), "the ISP administrator's customer count is its own scope", String(ispTotal))
      h.check(!(await h.exists("[data-tab=enforcement]")), "no Enforcement tab for an ISP administrator")
    },
  },
]
