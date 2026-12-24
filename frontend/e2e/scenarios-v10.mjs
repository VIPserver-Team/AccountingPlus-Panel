// Delegated administration of servers, panels and tunnels (B31/B32, the Admin's decision of 2026-11-30: ISP administrators operate the servers assigned to their ISP). The same disposable lab as the
// others, against the REAL backend rules: nothing here is mocked except where a scenario says so. The rows come from the lab's on-demand seeding (`/__lab/seed-delegation`), so no earlier
// scenario sees them. It proves what each kind of administrator is OFFERED and that the backend then agrees; the security itself is enforced and tested in the backend, never by hiding buttons.
const OWNER = ["owner", "owner-password"]
const PASSWORD = "password"
const THEMES = ["midnight", "graphite", "ocean", "pearl", "sand"]          // the five Galaxy themes
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const overflow = (h) => h.eval("document.documentElement.scrollWidth - window.innerWidth")
const names = (h, list) => h.eval(`[...document.querySelectorAll('[data-list=${list}] tbody tr[data-server], [data-list=${list}] tbody tr[data-tunnel]')].map((r) => r.dataset.server || r.dataset.tunnel)`)
const actionsOf = (h, row) => h.eval(`[...document.querySelectorAll(${JSON.stringify(row)} + ' [data-action]')].map((b) => b.dataset.action)`)
// WCAG contrast of an element's text against the first opaque background above it
const contrast = (h, selector) => h.eval(`(() => {
  const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return null
  const parse = (c) => (c.match(/[\\d.]+/g) || [0, 0, 0]).map(Number)
  const lum = ([r, g, b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4) }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b) }
  let bg = null
  for (let node = el; node && !bg; node = node.parentElement) { const c = parse(getComputedStyle(node).backgroundColor); if ((c[3] ?? 1) > 0.9) bg = c }
  const a = lum(parse(getComputedStyle(el).color)), b = lum(bg || [255, 255, 255])
  return Math.round(((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)) * 100) / 100
})()`)
// the account's saved theme wins over the one stored in the browser, so a theme is chosen the way a person does: from the header menu, then checked on the page itself
const useTheme = async (h, theme) => {
  await h.click("[data-action=theme-menu]")
  await h.click(`[data-theme-option=${theme}]`)
  await sleep(300)
  return (await h.eval("document.documentElement.dataset.theme")) === theme
}
const delegated = async (h, who, theme = "midnight", locale = "en") => {
  const ok = await h.signIn(who, PASSWORD, { theme, locale })
  return ok && (theme === "midnight" || await useTheme(h, theme))
}

export const scenarios = [
  {
    id: "U20-server-delegation", pkg: "U20", title: "Delegated servers: the Admin assigns servers and panels to ISPs (with the dependency warning), ISP administrators see and operate only what is assigned to them, the older ras.read opens nothing, in all five themes",
    async run(h) {
      await h.setViewport(1440, 1100)
      h.check(await h.signIn(...OWNER), "the lab Admin signs in")
      const seed = (await h.api("POST", "/__lab/seed-delegation")).body
      if (!seed.supported) { h.check(true, "this backend has no delegated server administration (an older release): the scenario is skipped, nothing is claimed"); return }
      const S = seed.servers, P = seed.panels

      // ---- the Admin: who may use what, and the editor that changes it
      await h.goto("/servers", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr[data-server]')", { label: "the server list" })
      const adminRows = await names(h, "servers")
      h.check(["lab-srv-hossein", "lab-srv-hossein-2", "lab-srv-sina", "lab-srv-owner"].every((n) => adminRows.includes(n)), "the Admin sees every server", adminRows.join(", "))
      h.check(/Hossein/.test(await h.text(`[data-isps="server:${S.hossein}"]`)) && /Admin only/.test(await h.text(`[data-isps="server:${S.owner}"]`)), "each row says which ISPs may use it (an unassigned one: Admin only)")
      h.check((await h.api("GET", "/api/servers/assignments")).body.some((row) => row.id === S.hossein && row.isps.length === 1), "the backend holds the same assignment")
      // shrinking a server that a tunnel needs: the dialog warns, nothing is changed, going back keeps the selection
      await h.click(`[data-isps="server:${S.hossein}"] [data-action=isps-edit]`)
      await h.waitFor("!!document.querySelector('[data-block=isp-list] input[type=checkbox]')", { label: "the ISP list" })
      await h.eval("[...document.querySelectorAll('[data-block=isp-list] input:checked')].forEach((box) => box.click()); 1")
      await h.click("[data-action=isps-save]")
      await h.waitFor("!!document.querySelector('[data-block=isp-conflicts]')", { label: "the dependency warning" })
      h.check(await h.exists("[data-conflict=tunnel_uses_server]") && /lab-tunnel-hossein/.test(await h.text("[data-block=isp-conflicts]")), "removing the last ISP warns about the tunnel that needs this server", await h.text("[data-block=isp-conflicts]"))
      h.check((await h.api("GET", "/api/servers/assignments")).body.some((row) => row.id === S.hossein && row.isps.length === 1), "and nothing was changed on the server")
      await h.click("[data-action=isps-back]")
      h.check(!(await h.exists("[data-block=isp-conflicts]")), "going back returns to the list")
      await h.click("[data-action=isps-cancel]")
      h.check(!(await h.exists("[data-action=isps-save]")), "cancel closes the dialog")
      // an assignment with no dependency: saved at once, then taken back
      await h.click(`[data-isps="server:${S.owner}"] [data-action=isps-edit]`)
      await h.waitFor("!!document.querySelector('[data-block=isp-list] input[type=checkbox]')", { label: "the ISP list" })
      await h.click("[data-block=isp-list] input[data-isp=Sina]")
      await h.click("[data-action=isps-save]")
      await h.waitFor(`/Sina/.test(document.querySelector('[data-isps="server:${S.owner}"] [data-field=isps-list]')?.textContent || '')`, { label: "the saved assignment" })
      h.check((await h.api("GET", "/api/servers/assignments")).body.find((row) => row.id === S.owner).isps.map((i) => i.name).join() === "Sina", "an assignment without dependants is saved and the backend holds it")
      await h.api("PUT", `/api/servers/server/${S.owner}/isps`, { reseller_ids: [] })
      // a panel's editor lives in its detail
      await h.goto("/sanaei", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-action=view-panel]')", { label: "the panels" })
      await h.eval(`[...document.querySelectorAll('tbody tr')].find((r) => r.textContent.includes('Lab Panel Hossein')).querySelector('[data-action=view-panel]').click(); 1`)
      await h.waitFor(`!!document.querySelector('[data-isps="panel:${P.hossein}"]')`, { label: "the panel's ISP line" })
      h.check(/Hossein/.test(await h.text(`[data-isps="panel:${P.hossein}"]`)), "a panel shows its ISPs to the Admin too")

      // ---- an ISP administrator with every servers.* permission
      h.check(await delegated(h, "srvedit"), "the ISP administrator srvedit signs in")
      await h.goto("/servers", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr')", { label: "their servers" })
      const mine = await names(h, "servers")
      h.check(JSON.stringify([...mine].sort()) === JSON.stringify(["lab-srv-hossein", "lab-srv-hossein-2"]), "only the servers assigned to their ISP are listed", mine.join(", "))
      h.check(await h.exists("[data-note=delegated]") && await h.exists("[data-action=add-server]"), "a note says so, and Add is offered (servers.create)")
      const inRow = await actionsOf(h, '[data-server="lab-srv-hossein"]')
      await h.click('[data-server="lab-srv-hossein"] [data-action=more]')
      await h.waitFor("!!document.querySelector('[data-menu-for=\"lab-srv-hossein\"] [data-action]')", { label: "their More menu" })
      const inMenu = await h.eval("[...document.querySelectorAll('[data-menu-for=\"lab-srv-hossein\"] [data-action]')].map((b) => b.dataset.action)")
      await h.press("Escape")
      const own = [...inRow, ...inMenu]
      h.check(inRow.includes("test") && ["edit", "remove-record"].every((a) => inMenu.includes(a)) && !own.some((a) => ["install-sanaei", "delete", "domain-ssl"].includes(a)), "a row offers Test, and its More menu Edit and Remove the record, but never install, decommission or domain", own.join(", "))
      h.check(!(await h.exists("[data-isps]")), "the ISP editor is the Admin's alone")
      await h.menuAction("lab-srv-hossein", "edit")
      await h.waitFor("!!document.querySelector('[data-form=server]')", { label: "the edit dialog" })
      h.check(!(await h.exists("[data-block=permission]")), "the write-approval block is not offered (it is the Admin's)")
      await h.click("[data-action=modal-close]")
      await h.menuAction("lab-srv-hossein", "remove-record")
      await h.waitFor("!!document.querySelector('[role=alertdialog] [data-action=confirm]')", { label: "the confirmation" })
      h.check(/Nothing is changed on the server itself/.test(await h.text("[role=alertdialog]")), "removing is a record removal and says that nothing changes on the server")
      await h.click("[role=alertdialog] [data-action=cancel]")
      h.check((await h.api("GET", "/api/tunnels/servers")).body.items.length === 2, "cancelled: nothing was removed")

      await h.goto("/sanaei", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-action=view-panel]')", { label: "their panels" })
      const panelRows = await h.eval("[...document.querySelectorAll('tbody tr')].map((r) => (r.querySelector('td .sx-open b') || r.querySelector('td'))?.textContent.trim()).filter(Boolean)")      // the name button, not the line under it that says which server the panel lives on
      h.check(panelRows.includes("Lab Panel Hossein") && !panelRows.includes("Lab Panel Sina") && !panelRows.includes("Lab Panel Admin"), "only the panel assigned to their ISP is listed", panelRows.join(", "))
      h.check(!(await h.eval("document.querySelector('[data-action=add-existing-panel]').disabled")), "Connect panel is offered")
      h.check(await h.exists("[data-action=edit-panel]") && await h.exists("[data-action=test-panel]") && !(await h.exists('a[href="/servers"].quiet')), "edit and test are offered, installing is not")
      await h.click("[data-action=view-panel]")
      await h.waitFor("!!document.querySelector('[data-section=overview]')", { label: "the panel detail" })
      h.check(await h.exists("[data-action=test-selected]") && await h.exists("[data-action=sync-panel]") && await h.exists("[data-action=remove-panel]"), "test, synchronise and remove are offered")
      h.check(!(await h.exists("[data-form=assign]")) && !(await h.exists("[data-form=inbound]")) && !(await h.exists("[data-isps]")), "assigning customers, inbounds and the ISP editor stay the Admin's")

      await h.goto("/tunnels", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-list=tunnels] tbody tr[data-tunnel]')", { label: "their tunnel" })
      const tun = await actionsOf(h, '[data-tunnel="lab-tunnel-hossein"]')
      h.check(JSON.stringify(tun) === JSON.stringify(["edit"]) && !(await h.exists("[data-action=add-tunnel]")), "a tunnel of two assigned servers offers Edit only: no ordering, enabling, testing, deleting or adding", tun.join(", "))
      await h.click('[data-tunnel="lab-tunnel-hossein"] [data-action=edit]')
      await h.waitFor("!!document.querySelector('[data-action=save-tunnel]')", { label: "the tunnel dialog" })
      h.check(!(await h.exists("[data-action=diagnose]")), "the diagnose button (it runs commands on the servers) is not offered")
      await h.click("[data-action=modal-close]")

      await h.goto("/shahan", { settle: 1200 })
      h.check(await h.exists("[data-action=shahan-add]") && !(await h.exists("[data-testid=shahan-error]")), "the Shahan page opens and offers Add (servers.create), with no error")

      // ---- read only
      h.check(await delegated(h, "srvread"), "srvread signs in")
      await h.goto("/servers", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr[data-server]')", { label: "their servers" })
      const readonly = await actionsOf(h, '[data-list=servers] tbody tr[data-server]')
      h.check(!(await h.exists("[data-action=add-server]")) && readonly.length === 0, "with servers.read only there is nothing to press", readonly.join(", "))
      await h.goto("/sanaei", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-action=view-panel]')", { label: "their panel" })
      h.check((await h.eval("document.querySelector('[data-action=add-existing-panel]').disabled")) && !(await h.exists("[data-action=edit-panel]")) && !(await h.exists("[data-action=test-panel]")), "Connect is disabled and no edit or test is offered")

      // ---- the older ras.read: no menu entry, no data, a plain sentence
      h.check(await delegated(h, "srvlegacy"), "srvlegacy (the older ras.read only, an ISP administrator) signs in")
      await h.goto("/", { settle: 1200 })
      const menu = await h.eval("[...document.querySelectorAll('a[href]')].map((a) => a.getAttribute('href'))")
      h.check(!["/servers", "/sanaei", "/shahan", "/tunnels"].some((p) => menu.includes(p)), "the menu offers no server page to an ISP administrator who holds only ras.read", menu.filter((p) => /servers|sanaei|shahan|tunnels/.test(p)).join(", "))
      await h.goto("/servers", { settle: 1500 })
      const legacyError = await h.text("[role=alert]")
      h.check(/permission/i.test(legacyError) && !/e_permission|server_not_assigned/.test(legacyError), "opening the page anyway shows a plain sentence, never a raw code", legacyError)
      for (const path of ["/api/tunnels/servers", "/api/tunnels", `/api/ras/endpoint/${P.hossein}`, `/api/ras/endpoint/${P.hossein}/assignments`]) {
        h.check((await h.api("GET", path)).status === 403, `the backend refuses ${path} for ras.read alone`)
      }

      // ---- another ISP, and the permission-denied sentence in Persian
      h.check(await delegated(h, "srvsina"), "srvsina (the other ISP) signs in")
      await h.goto("/servers", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr[data-server]')", { label: "their servers" })
      h.check(JSON.stringify(await names(h, "servers")) === JSON.stringify(["lab-srv-sina"]), "the other ISP sees only its own server")
      const foreign = await h.api("GET", `/api/ras/endpoint/${P.hossein}`)
      h.check(foreign.status === 403 && foreign.body.detail === "server_not_assigned", "another ISP's panel is refused with the exact reason", JSON.stringify(foreign.body))
      h.check(await delegated(h, "srvsina", "midnight", "fa"), "the same administrator in Persian")
      await h.intercept([{ path: /\/api\/tunnels\/servers$/, method: "GET", status: 403, json: { detail: "server_not_assigned" } }])
      await h.goto("/servers", { settle: 1500 })
      const fa = await h.text("[role=alert]")
      await h.clearIntercept()
      h.check(/اختصاص/.test(fa) && !/server_not_assigned/.test(fa) && (await h.eval("document.documentElement.dir")) === "rtl", "the refusal is a Persian sentence, right-to-left", fa)

      // ---- the five themes: the Admin's editor and the delegated page are readable and fit, on a desktop and a phone
      for (const theme of THEMES) {
        await h.setViewport(1440, 1100)
        h.check(await h.signIn(...OWNER, { theme }), `[${theme}] the Admin signs in`)
        await h.goto("/servers", { settle: 1200 })
        h.check(await useTheme(h, theme), `[${theme}] the page really shows this theme`, await h.eval("document.documentElement.dataset.theme"))
        await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr[data-server]')", { label: "the list" })
        await h.click(`[data-isps="server:${S.hossein}"] [data-action=isps-edit]`)
        await h.waitFor("!!document.querySelector('[data-block=isp-list] label')", { label: "the editor" })
        const title = await contrast(h, ".dialog-title"), label = await contrast(h, "[data-block=isp-list] label")
        h.check(title >= 4.5 && label >= 4.5, `[${theme}] the editor's title and ISP names are legible (contrast ${title} / ${label})`)
        await h.shot(`u20-${theme}-assign`)
        await h.click("[data-action=isps-cancel]")
        const lead = await contrast(h, "[data-list=servers] td.lead b")
        h.check(lead >= 4.5 && (await overflow(h)) <= 0, `[${theme}] the Admin's list is legible and does not scroll sideways (contrast ${lead})`)
        h.check(await delegated(h, "srvedit", theme), `[${theme}] the ISP administrator signs in`)
        await h.goto("/servers", { settle: 1200 })
        await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr[data-server]')", { label: "their list" })
        await h.click('[data-server="lab-srv-hossein"] [data-action=more]')                                   // an ISP administrator's Remove lives in the same More menu as everyone's (a real menu in <body>)
        await h.waitFor('!!document.querySelector(\'[data-menu-for="lab-srv-hossein"] [data-action=remove-record]\')', { label: "their menu" })
        const note = await contrast(h, "[data-note=delegated]"), remove = await contrast(h, '[data-menu-for="lab-srv-hossein"] [data-action=remove-record]')
        await h.press("Escape")
        h.check(note >= 4.5 && remove >= 3 && (await overflow(h)) <= 0, `[${theme}] their list is legible (note ${note}, remove ${remove}) and fits`)
        await h.shot(`u20-${theme}-delegated`)
      }
      await h.setViewport(390, 844)
      await h.goto("/servers", { settle: 1200 })
      await h.waitFor("!!document.querySelector('[data-list=servers] tbody tr[data-server]')", { label: "the phone list" })
      await h.click('[data-server="lab-srv-hossein"] [data-action=more]')
      await h.waitFor('!!document.querySelector(\'[data-menu-for="lab-srv-hossein"] [data-action=edit]\')', { label: "their menu on a phone" })
      h.check((await overflow(h)) <= 0 && await h.visible('[data-menu-for="lab-srv-hossein"] [data-action=edit]') && await h.visible('[data-menu-for="lab-srv-hossein"] [data-action=remove-record]'), "on a phone the delegated list fits and its actions (Edit, Remove) are reachable in the More menu")
      await h.press("Escape")
      await h.setViewport(1440, 1100)
    },
  },
]
