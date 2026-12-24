// Scenarios for the simplified, IBSng-style customer screens (2026-11-26): Customer Search (quick form, folded Advanced search, display columns, selection-only action bar, quick edit),
// Customer Details (essentials, folded details, service configuration, direct edit), the Admin label, Server Management without the remote bar, and the empty-database screens.
// Same disposable lab as the others; everything asserted is checked against the real application code behind it.
const OWNER = ["owner", "owner-password"]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const GB = 1024 ** 3
const visible = (h, selector) => h.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); return !!el && el.offsetParent !== null })()`)
const folded = (h, selector) => h.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); return !!el && el.tagName === "DETAILS" && !el.open })()`)
const heads = (h) => h.eval("[...document.querySelectorAll('[data-table=advanced-results] thead th')].map((th) => th.textContent.trim().toLowerCase()).filter(Boolean)")

export const scenarios = [
  {
    id: "U12-delegated-customer-edit", pkg: "U12", title: "Precise edit grants work without unrelated inventory grants, and a refused ISP transfer leaves the account unchanged",
    async run(h) {
      await h.signIn(...OWNER)
      const customers = (await h.api("GET", "/api/customers?q=ali011&page_size=10")).body.items
      const source = customers.find((row) => row.username === "ali011")
      const target = (await h.api("GET", "/api/customers?q=sara001&match=exact")).body.items[0]
      await h.signIn("quotaonly", "password")
      await h.goto("/customer-search", { settle: 1500 })
      await h.fill("[data-quick=username]", source.username)
      await h.click("[data-action=adv-search]")
      await h.click(`[data-quick-edit=${source.username}]`)
      await h.waitFor("!!document.querySelector('[data-field=traffic-mode]')", { label: "the quota-only edit form" })
      h.check(await h.eval("!document.querySelector('[data-field=traffic-mode]').disabled && document.querySelector('[data-field=edit-status]').disabled && document.querySelector('[data-field=edit-isp]').disabled"), "the quota-only administrator can edit quota and sees the status and ISP fields disabled")
      await h.fill("[data-field=traffic-mode]", "unlimited")
      await h.click("[data-action=save-account]")
      await h.waitFor("!!document.querySelector('[data-testid=edit-done]')", { label: "quota saved" })
      h.check((await h.api("GET", `/api/customers/${source.id}`)).body.quota_mode === "unlimited", "the scoped quota grant saves through the real API")
      h.check((await h.api("POST", `/api/customers/${target.id}`, { quota_mode: "unlimited" })).status === 403, "the backend rejects the same change outside the administrator's ISP")
      await h.goto(`/users/${source.id}`, { settle: 1000 })
      h.check(await h.exists("[data-action=user-edit]"), "the same grant opens Edit from Customer Details")

      await h.signIn("legacyedit", "password")
      await h.goto(`/users/${source.id}?tab=edit`, { settle: 1000 })
      h.check(await h.eval("!document.querySelector('[data-field=edit-expiry]').disabled && document.querySelector('[data-field=edit-status]').disabled && !document.querySelector('[data-section=renew]')"), "legacy Edit expands to expiry, but leaves status and renewal to their separate grants")

      await h.signIn(...OWNER)
      await h.goto(`/users/${source.id}?tab=edit`, { settle: 1000 })
      await h.fill("[data-field=edit-isp]", target.reseller_id)
      await h.fill("[data-field=edit-group]", target.group_id)
      await h.click("[data-field=edit-status]")                                 // the Enabled switch, turned off
      let requests = 0
      const reassign = /\/api\/customers\/bulk\/reassign$/
      await h.intercept([
        { path: { test: (path) => reassign.test(path) && ++requests === 1 }, method: "POST", passThrough: true },
        { path: reassign, method: "POST", json: { ok: 0, failed: 1, results: [{ id: source.id, ok: false, error: "customer_provisioned" }] } },
      ])
      try {
        await h.click("[data-action=save-account]")
        await h.waitFor("!!document.querySelector('[data-testid=edit-error]')", { label: "the confirmed transfer refusal" })
        h.check(requests === 2 && !(await h.exists("[data-testid=edit-done]")), "the panel reports the refusal after a real preview")
        const unchanged = (await h.api("GET", `/api/customers/${source.id}`)).body
        h.check(unchanged.reseller_id === source.reseller_id && unchanged.status === source.status, "a refused transfer prevents the accompanying status edit")
      } finally { await h.clearIntercept() }
      await h.click("[data-action=save-account]")
      await h.waitFor("!!document.querySelector('[data-testid=edit-done]')", { label: "the confirmed transfer and status change" })
      const moved = (await h.api("GET", `/api/customers/${source.id}`)).body
      h.check(moved.reseller_id === target.reseller_id && moved.group_id === target.group_id && moved.status === "disabled", "a successful transfer and status change use the deployed API shape")
    },
  },
  {
    id: "U12-simple-search-and-details", pkg: "U12", title: "Customer Search and Customer Details the IBSng way: quick fields, folded Advanced search, compact result columns, action bar only after a tick, quick edit from the row, essentials with folded details, service configuration, direct edit of group, expiry, quota, status and password",
    async run(h) {
      await h.setViewport(1440, 1300)
      await h.signIn(...OWNER)
      const customers = (await h.api("GET", "/api/customers?q=ali00&page_size=10")).body.items
      const byName = Object.fromEntries(customers.map((c) => [c.username, c.id]))

      // ---- search: the everyday fields are always there, the rest is folded
      await h.goto("/customer-search", { settle: 1500 })
      if (await h.exists("[data-action=adv-clear]")) await h.click("[data-action=adv-clear]")           // the page restores this administrator's last search (by design): start from an empty form, as a new visit would
      for (const field of ["username", "isp", "group", "status", "expires_from", "used_from"]) h.check(await h.exists(`[data-quick=${field}]`), `the search form shows ${field} without opening anything`)
      h.check(!(await visible(h, "[data-section=advanced-search]")), "Advanced search is folded until it is asked for")
      await h.click("[data-action=adv-advanced]")
      h.check(await visible(h, "[data-section=advanced-search]") && (await h.count("[data-section=advanced-search] [data-category]")) >= 4, "Advanced search opens with the rarely used conditions in its own tabs")
      await h.click("[data-action=adv-advanced]")
      await h.fill("[data-quick=username]", "ali00")
      await h.click("[data-action=adv-search]")
      await h.waitFor("document.querySelectorAll('[data-table=advanced-results] tbody tr').length > 3", { label: "the results", timeout: 25000 })
      const head = await heads(h)
      h.check(head.length >= 6 && !head.includes("#") && head[0] === (await h.eval("document.querySelector('[data-table=advanced-results] thead th[class*=sortable]').textContent.trim().toLowerCase()")), "the result table is compact: username first and no row-number or technical column by default", JSON.stringify(head))
      h.check(!(await h.exists("[data-field=adv-actionbar]")) && await h.exists("[data-field=adv-select-hint]"), "no action bar is shown until a customer is ticked (a one-line hint instead)")
      await h.click("[data-pick=ali001]")
      h.check(await h.exists("[data-field=adv-actionbar]") && !(await h.exists("[data-bulk=export]")), "ticking a customer brings the action bar; export is not among its main buttons")
      await h.click("[data-pick=ali001]")
      h.check(!(await h.exists("[data-action=customer-pdf]")) && !(await h.exists("[data-action=customer-xlsx]")), "no per-customer Excel or PDF button is on the search page")
      await h.shot("simple-search-results")

      // ---- quick edit from the row: the same panel as the details page, in a dialog, and it saves through the backend
      await h.click("[data-quick-edit=ali002]")
      await h.waitFor("!!document.querySelector('.modal [data-testid=customer-edit]') && !!document.querySelector('.modal [data-field=traffic-mode]')", { label: "the quick edit dialog", timeout: 12000 })
      h.check(await h.exists("[data-field=edit-isp]") && await h.exists("[data-field=edit-group]") && await h.exists("[data-field=edit-expiry]") && await h.exists("[data-field=traffic-mode]") && await h.exists("[data-field=multilogin-mode]") && await h.exists("[data-field=edit-status]") && await h.exists("[data-field=edit-password]"), "the dialog offers ISP, group, expiry, quota, Multi-Login, status and password in one compact panel")
      await h.fill("[data-field=traffic-mode]", "limited")
      await h.fill("[data-field=traffic-amount]", "7")
      await h.click("[data-action=save-account]")
      await h.waitFor("!!document.querySelector('[data-testid=edit-done]')", { label: "the saved message", timeout: 12000 })
      const quota = (await h.api("GET", "/api/customers/" + byName.ali002)).body
      h.check(quota.quota_mode === "limited" && quota.customer_quota_bytes === 7 * GB, "the quota change reached the backend (7 GB)", JSON.stringify({ m: quota.quota_mode, q: quota.customer_quota_bytes }))
      await h.click(".modal [data-action=edit-close]")
      h.check(!(await h.exists(".modal")), "the dialog closes and the search is still there")

      // ---- details: the essentials only; everything else folded
      await h.goto("/users/" + byName.ali001, { settle: 1800 })
      for (const field of ["cd-isp", "cd-group", "cd-status", "cd-expiry", "cd-traffic", "cd-concurrent", "cd-protocols", "cd-servers", "cd-password"]) h.check(await visible(h, `[data-field=${field}]`), `the essentials show ${field}`)
      h.check((await h.text("[data-field=cd-isp]")).includes("Hossein") && (await h.text("[data-field=cd-group]")).includes("VIP"), "with the customer's real ISP and group")
      h.check(await folded(h, "[data-section=technical]") && await folded(h, "[data-section=online]") && await folded(h, "[data-section=history]"), "the technical identifiers, credential-file buttons, sessions and history are folded away")
      h.check(!(await h.eval("document.querySelector('[data-view=customer-details]').innerText.includes('" + byName.ali001 + "')")), "the raw customer UUID is not on the main view")
      await h.click("[data-section=technical] > summary")
      h.check((await h.text("[data-section=technical]")).includes(byName.ali001), "it is one click away under Technical details")
      await h.shot("simple-details")
      // a protocol chip opens that service's own configuration (read only)
      await h.click("[data-service=classic_vpn]")
      await h.waitFor("!!document.querySelector('.modal')", { label: "the service configuration", timeout: 10000 })
      h.check((await h.text(".modal")).toLowerCase().includes("ali001"), "clicking a protocol opens its configuration dialog for this customer")
      await h.eval("document.querySelector('.modal [data-action=modal-close], .modal .modal-close, .modal button.quiet')?.click(); 1"); await sleep(400)

      // ---- direct edit: expiry date, status, password (a short legacy password is accepted)
      await h.goto("/users/" + byName.ali003, { settle: 1500 })
      await h.click("[data-action=user-edit]")
      await h.waitFor("!!document.querySelector('[data-field=edit-expiry]')", { label: "the edit panel" })
      await h.fill("[data-field=edit-expiry]", "2031-01-15")
      await h.click("[data-field=edit-status]")                                 // Enabled switch off
      await h.fill("[data-field=edit-password]", "4821")                        // a four-digit legacy password, saved by the same single Save
      await h.click("[data-action=save-account]")
      await h.waitFor("!!document.querySelector('[data-testid=edit-done]')", { label: "saved", timeout: 12000 })
      const edited = (await h.api("GET", "/api/customers/" + byName.ali003)).body
      h.check(edited.status === "active" && String(edited.expires_at || "").startsWith("2031-01-1"), "the expiry date and the status (this customer was disabled, the switch enables it) were saved", JSON.stringify({ s: edited.status, e: edited.expires_at }))
      h.check(!(await h.exists("[data-testid=edit-error]")), "a four-digit legacy password is accepted with no length complaint")
      const shown = (await h.api("POST", "/api/customers/credentials", { ids: [byName.ali003] })).body.items[0]
      h.check(shown && shown.available && shown.password === "4821", "and it is the password the backend now holds")

      // ---- a read-only administrator sees no edit control anywhere
      await h.signIn("viewer1", "password")
      await h.goto("/customer-search", { settle: 1500 })
      await h.fill("[data-quick=username]", "ali00"); await h.click("[data-action=adv-search]")
      await h.waitFor("document.querySelectorAll('[data-table=advanced-results] tbody tr').length > 0", { label: "the viewer's results" })
      h.check(!(await h.exists("[data-quick-edit]")), "a read-only administrator has no quick-edit button in the results")
      const visibleCustomer = (await h.api("GET", "/api/customers?q=ali001&match=exact&page_size=1")).body.items[0]
      await h.goto("/users/" + visibleCustomer.id, { settle: 1500 })
      h.check(!(await h.exists("[data-action=user-edit]")), "nor an Edit button on the details page")
    },
  },
  {
    id: "U12-admin-label-servers-empty", pkg: "U12", title: "The main role reads Admin («مدیر کل»), Server Management has no remote-operations bar, and an empty database shows clear empty screens",
    async run(h) {
      await h.setViewport(1440, 1200)
      // English: no screen the Owner uses says "Owner" as a role any more
      await h.signIn(...OWNER, { locale: "en" })
      let leaked = []
      for (const path of ["/", "/resellers", "/groups", "/servers", "/settings", "/import", "/backups", "/telegram", "/application"]) {
        await h.goto(path, { settle: 1300 })
        if (/\bOwner\b/.test(await h.text("main, .page, #app"))) leaked.push(path)
      }
      h.check(leaked.length === 0, "no page shows the word Owner as a role", leaked.join(", "))
      await h.goto("/resellers", { settle: 1300 })
      await h.click("[data-view=tree]")
      await sleep(900)
      h.check(/\bAdmin\b/.test(await h.text("main, .page")), "the top of the ISP chart is labelled Admin")
      await h.signIn(...OWNER, { locale: "fa" })
      await h.goto("/resellers", { settle: 1300 })
      await h.click("[data-view=tree]")
      await sleep(900)
      h.check((await h.text("main, .page")).includes("مدیر کل"), "in Persian the same row says مدیر کل")

      // ---- Server Management: no remote bar, and the switch is only in Settings -> Advanced, folded
      await h.signIn(...OWNER, { locale: "en" })
      for (const path of ["/servers", "/tunnels", "/shahan", "/sanaei"]) {
        await h.goto(path, { settle: 1200 })
        h.check(!(await h.exists(".remote-bar")) && !(await h.exists("[data-remote]")), `${path}: no remote-operations banner or toggle`)
      }
      await h.goto("/settings", { settle: 1300 })
      h.check(!(await h.exists(".remote-bar[data-remote]")) && !(await h.exists("[data-tab=advanced]")), "Settings has no remote-operations switch and no Advanced tab")
      h.check(!/remote operations are off/i.test(await h.text("body")), "the old warning sentence is nowhere on the page")

      // ---- an empty AccountingPlus: clear screens, no error (the lists answer empty, as on a freshly reset database)
      const empty = { items: [], total: 0, page: 1, page_size: 50 }
      await h.intercept([
        { path: /\/api\/customers\/advanced\/search$/, method: "POST", json: empty },
        { path: /\/api\/groups$/, method: "GET", json: { items: [] } },
        { path: /\/api\/resellers$/, method: "GET", json: { items: [] } },
        { path: /\/api\/tunnels\/servers$/, method: "GET", json: { items: [] } },
        { path: /\/api\/ras$/, method: "GET", json: { items: [], endpoints: [] } },
        { path: /\/api\/nas$/, method: "GET", json: { items: [] } },
      ])
      try {
        await h.goto("/customer-search", { settle: 1500 })
        await h.click("[data-action=adv-clear]")                                    // the page restores this administrator's previous search: begin from an empty form
        await h.click("[data-action=adv-search]")
        await h.waitFor("!!document.querySelector('[data-field=adv-show-all]')", { label: "the show-all question" })
        await h.click("[data-action=adv-show-all-yes]")
        await h.waitFor("!!document.querySelector('[data-table=advanced-results]')", { label: "the empty result table" })
        h.check(/no customers yet/i.test(await h.text("[data-field=adv-empty]")) && await h.exists("[data-action=empty-create]") && await h.exists("[data-action=empty-import]"), "an empty database says there are no customers yet and offers to create one or import from IBSng", await h.text("[data-field=adv-empty]"))
        h.check(await h.exists("[data-quick=username]"), "and the search form is still usable")
        for (const [path, label] of [["/groups", "Groups"], ["/resellers", "ISPs"], ["/servers", "Servers"], ["/ras", "RAS"], ["/import", "the IBSng import"]]) {
          await h.goto(path, { settle: 1600 })
          h.check((await h.text("main, .page")).trim().length > 30 && h.pageErrors.length === 0, `${label}: the page opens clean on an empty database`, String(h.pageErrors[0] || ""))
        }
        h.check(await h.exists("input[type=file], [data-action=import-upload], [data-field=import-file]"), "the IBSng import page offers its upload on an empty database")
      } finally { await h.clearIntercept() }
    },
  },
]
