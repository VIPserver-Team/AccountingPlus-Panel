// The acceptance scenarios. Each one drives the real built panel in a real (headless) browser against the disposable lab and asserts what a person would see AND what the
// backend then holds. A scenario never reports success from what the screen says alone: where it matters it asks the API.
const GB = 1024 ** 3
const OWNER = ["owner", "owner-password"]

// every real page of the panel (redirects and the customer's token-carrying personal page are listed elsewhere)
export const ROUTES = ["/", "/users", "/customer-search", "/groups", "/resellers", "/wallet", "/pricing", "/accounting", "/online", "/connections", "/reports", "/wireguard", "/ras", "/servers",
  "/sanaei", "/shahan", "/tunnels", "/nas", "/application", "/audit", "/backups", "/import", "/telegram", "/settings"]

const loadingWords = /\bLoading\b|در حال بارگذاری|در حال بارگیری/
const overflow = (h) => h.eval("document.documentElement.scrollWidth - window.innerWidth")
const find = async (h, username) => (await h.api("POST", "/api/customers/advanced/search", { conditions: [{ field: "username", op: "eq", value: username }] })).body.items[0]
const spy = (h) => h.eval(`(() => { if (window.__spy) return 1; window.__spy = []; const real = window.fetch; window.fetch = async (url, init = {}) => { if (init.method && init.method !== 'GET') window.__spy.push({ method: init.method, url: String(url), body: init.body ? String(init.body) : '' }); return real(url, init) }; return 1 })()`)
const spied = (h) => h.eval("window.__spy || []")

export const scenarios = [
  {
    id: "U02-login", pkg: "U02", title: "Sign-in page: brand, credit, wrong password, RTL/LTR",
    async run(h) {
      await h.setViewport(1440, 900)
      for (const [locale, dir] of [["en", "ltr"], ["fa", "rtl"]]) {
        await h.goto("/login", { settle: 300 }); await h.signOut(); await h.prefs(locale); await h.goto("/login", { settle: 600 })
        const text = await h.text()
        h.check(text.includes("ISP Accounting"), `${locale}: subtitle "ISP Accounting" is shown`)
        h.check(text.includes("Created by VIPServerTeam"), `${locale}: the credit reads exactly "Created by VIPServerTeam"`, text.slice(-120))
        h.check((await h.eval("document.documentElement.dir")) === dir, `${locale}: document direction is ${dir}`)
        h.check((await h.eval("(document.querySelector('.login-credit,.creator-credit,[class*=credit]')||{}).dir || getComputedStyle(document.querySelector('[class*=credit]')).direction")) === "ltr", `${locale}: the credit is always left-to-right`)
        await h.shot(`login-${locale}`)
      }
      await h.goto("/login", { settle: 300 }); await h.prefs("en"); await h.goto("/login", { settle: 500 })
      await h.fill("#login-user", "owner"); await h.fill("#login-pass", "definitely-wrong"); await h.click("form button.primary[type=submit]")
      await h.waitFor("!!document.querySelector('.error[role=alert]')", { label: "an error message" })
      h.check(await h.exists(".login form"), "a wrong password keeps the sign-in form and says why")
      h.check(!(await h.eval("localStorage.getItem('ng-token')")), "no session token was stored for a wrong password")
      h.check(await h.signIn(...OWNER), "the Owner signs in")
      h.check((await h.eval("location.pathname")) === "/", "after sign-in the panel opens on the dashboard")
    },
  },
  {
    id: "U02-nav-sweep", pkg: "U02", title: "Every page opens for the Owner: no exception, no server error, nothing stuck loading, no sideways scroll",
    async run(h) {
      await h.setViewport(1440, 900)
      await h.signIn(...OWNER)
      for (const route of ROUTES) {
        h.mark()
        await h.goto(route, { settle: 1200 })
        // "still loading" is either the word or a skeleton placeholder that never goes away
        const stuck = await h.waitFor("!/\\bLoading\\b|در حال بارگذاری/.test((document.querySelector('main, .page, #app')||document.body).innerText) && !document.querySelector('main .skeleton, .page .skeleton')", { timeout: 8000 }).then(() => false, () => true)
        h.check(!stuck, `${route}: finishes loading`)
        h.check(h.pageErrors.length === 0, `${route}: no uncaught script error`, JSON.stringify(h.pageErrors.slice(0, 2)))
        h.check(!h.httpErrors.some((e) => e.status >= 500), `${route}: no server error`, JSON.stringify(h.httpErrors.filter((e) => e.status >= 500).slice(0, 3)))
        h.check((await h.eval("(document.querySelector('main, .page')||document.body).innerText.trim().length")) > 20, `${route}: shows content`)
        h.check((await overflow(h)) <= 1, `${route}: no horizontal overflow at 1440`, String(await overflow(h)))
      }
    },
  },
  {
    id: "U02-responsive", pkg: "U02", title: "Phone and tablet widths, English and Persian: no sideways scroll on any page",
    async run(h) {
      await h.signIn(...OWNER)
      for (const locale of ["en", "fa"]) {
        await h.prefs(locale)
        for (const width of [375, 768]) {
          await h.setViewport(width, 900)
          const bad = []
          for (const route of ROUTES) {
            await h.goto(route, { settle: 900 })
            if ((await overflow(h)) > 1) bad.push(route)
          }
          h.check(bad.length === 0, `${locale} ${width}px: no page scrolls sideways`, bad.join(", "))
        }
      }
      await h.setViewport(1440, 900); await h.prefs("en")
    },
  },
  {
    id: "U03-create-minimal", pkg: "U03", title: "Creating a customer needs only username, password, ISP and group (a short legacy password is accepted)",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      await h.goto("/users?focus=create", { settle: 1000 })
      const fields = await h.eval(`[...document.querySelectorAll('[data-form=create-customer] input, [data-form=create-customer] select, [data-form=create-customer] textarea')].filter((e) => e.type !== 'hidden').length`)
      h.check(fields === 4, "the create form has exactly four fields", String(fields))
      h.check(await h.eval(`[...document.querySelectorAll('[data-form=create-customer] input')].every((e) => !e.minLength || e.minLength <= 0)`), "no input imposes a minimum length (short legacy passwords stay possible)")
      await h.fill("[data-form=create-customer] input[autocomplete=off]", "e2e-short1")
      await h.fill("[data-form=create-customer] input[autocomplete=new-password]", "ab1")
      await h.pick("[data-field=isp]", "Hossein")
      await h.waitFor("document.querySelector('[data-field=group]').options.length > 1", { label: "groups of the ISP" })
      await h.pick("[data-field=group]", "VIP")
      await h.waitFor("!!document.querySelector('[data-step=group-summary]')", { label: "the group's defaults summary" })
      h.check((await h.text("[data-step=group-summary]")).includes("4"), "the group's Multi-Login default is shown before saving")
      await h.shot("customer-create")
      h.mark()
      await h.click("[data-action=create]")
      await h.waitFor("window.location.pathname !== '/users' || !!document.querySelector('[role=status],.toast,.notice')", { label: "creation to finish", timeout: 10000 }).catch(() => {})
      await new Promise((r) => setTimeout(r, 800))
      const made = await find(h, "e2e-short1")
      h.check(!!made, "the server now holds the customer")
      if (made) {
        h.check(made.group === "VIP" && made.isp === "Hossein", "with the chosen ISP and group", JSON.stringify(made))
        const record = (await h.api("GET", "/api/customers/" + made.id)).body
        h.check(record.session_cap_override == null && record.quota_mode === "inherit", "nothing is overridden: policy comes from the group")
      }
      h.check(h.calls("POST", /^\/api\/customers$/).some((r) => r.status === 200), "creation went through POST /api/customers and the server accepted it")
    },
  },
  {
    id: "U03-override-reversible", pkg: "U03", title: "Per-customer quota and Multi-Login overrides: editable, effective values correct, reversible, only changes are sent",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      const ali = await find(h, "ali002")
      await h.goto(`/users/${ali.id}?tab=edit`, { settle: 1200 })
      await h.waitFor("!!document.querySelector('[data-field=multilogin-mode]') && !!document.querySelector('[data-field=traffic-mode]') && (document.querySelector('[data-field=traffic-mode]').innerText || '').includes('100')", { label: "the edit form with the group's values", timeout: 15000 })
      await new Promise((resolve) => setTimeout(resolve, 800))        // the page finishes loading the customer's services after the form appears; editing before that is a race of the test, not a use of the page
      await spy(h)
      const before = (await h.api("GET", "/api/customers/" + ali.id)).body
      h.check(before.session_cap_override == null && before.quota_mode === "inherit", "starts inheriting from the group")
      h.check(await h.exists("[data-field=multilogin-mode]"), "the Edit tab offers a Multi-Login override")
      h.check((await h.text("[data-field=multilogin-mode]")).includes("(4)"), "its 'inherit' option shows the group's value (4)", await h.text("[data-field=multilogin-mode]"))
      h.check((await h.text("[data-field=traffic-mode]")).includes("100"), "the quota 'inherit' option shows the group's quota", await h.text("[data-field=traffic-mode]"))
      h.check(await h.eval("document.querySelector('[data-action=save-account]').disabled"), "Save is disabled until something changes")
      // override both
      await h.fill("[data-field=traffic-mode]", "limited")
      await h.fill("[data-field=traffic-amount]", "5")
      await h.fill("[data-field=multilogin-mode]", "custom")
      await h.fill("[data-field=multilogin-value]", "2")
      h.check(!(await h.eval("document.querySelector('[data-action=save-account]').disabled")), "Save is enabled after a change")
      await h.shot("customer-override")
      await h.click("[data-action=save-account]")
      await h.waitFor("document.querySelector('[data-action=save-account]')?.disabled === true", { label: "saved and clean again", timeout: 8000 })
      const sent = (await spied(h)).filter((c) => /\/api\/customers\/[^/]+$/.test(c.url))
      const body = sent.length ? JSON.parse(sent[sent.length - 1].body) : {}
      h.check(!("status" in body) && !("group_id" in body), "only the changed fields were sent (not status or group)", JSON.stringify(body))
      h.check(body.session_cap_override === 2 && body.traffic_quota_bytes === 5 * GB, "the amounts are sent as 5 GB and 2 connections, not raw bytes", JSON.stringify(body))
      const over = (await h.api("GET", "/api/customers/" + ali.id)).body
      h.check(over.session_cap_override === 2 && over.customer_quota_bytes === 5 * GB && over.quota_mode === "limited", "the server stored both overrides", JSON.stringify({ c: over.session_cap_override, q: over.customer_quota_bytes, m: over.quota_mode }))
      h.check(over.admission.session_cap === 2 && over.effective_quota_bytes === 5 * GB, "and the effective values changed accordingly (2 connections, 5 GB)")
      await h.goto(`/users/${ali.id}`, { settle: 1200 })
      h.check((await h.text("[data-field=multilogin]")).includes("2"), "the Main tab shows 2")
      h.check(await h.eval("/custom|override|سفارشی/i.test(document.querySelector('[data-field=multilogin-source]')?.innerText || '')"), "and marks Multi-Login as an override", await h.text("[data-field=multilogin-source]"))
      await h.shot("customer-override-main")
      // and back
      await h.goto(`/users/${ali.id}?tab=edit`, { settle: 1200 })
      h.check((await h.eval("document.querySelector('[data-field=multilogin-value]')?.value")) === "2", "re-opening the editor shows the stored override (2)")
      h.check((await h.eval("document.querySelector('[data-field=traffic-amount]')?.value")) === "5", "and the stored quota in GB (5), not bytes")
      await h.fill("[data-field=traffic-mode]", "inherit")
      await h.fill("[data-field=multilogin-mode]", "inherit")
      await h.click("[data-action=save-account]")
      await h.waitFor("document.querySelector('[data-action=save-account]')?.disabled === true", { label: "reverted", timeout: 8000 })
      const back = (await h.api("GET", "/api/customers/" + ali.id)).body
      h.check(back.session_cap_override == null && back.quota_mode === "inherit" && back.admission.session_cap === 4 && back.effective_quota_bytes === 100 * GB, "inheriting again restores the group's values (4 connections, 100 GB)", JSON.stringify({ c: back.session_cap_override, m: back.quota_mode, cap: back.admission.session_cap }))
    },
  },
  {
    id: "U16-role-isolation", pkg: "U16", title: "Roles: ISP administrator sees only its branch; a viewer cannot write; the server refuses what the screen hides",
    async run(h) {
      await h.setViewport(1440, 900)
      // --- the ISP administrator of Hossein
      h.check(await h.signIn("deskhos", "password"), "an ISP administrator signs in")
      const probe = await h.api("POST", "/api/customers/advanced/search", { conditions: [{ field: "username", op: "in", value: ["ali001", "deep001", "sara001", "zed001"] }], page_size: 100 })
      const seen = (probe.body.items || []).map((r) => r.username).sort()
      h.check(JSON.stringify(seen) === JSON.stringify(["ali001", "deep001"]), "customer search returns only its own branch (Hossein and Deep), never Sina's or Alien's", JSON.stringify(seen))
      const sara = await h.api("POST", "/api/customers/advanced/search", { conditions: [{ field: "username", op: "eq", value: "sara001" }] })
      h.check((sara.body.items || []).length === 0, "another ISP's customer cannot even be found by exact name")
      await h.goto("/groups", { settle: 1200 })
      h.check((await h.text("main, .page")).trim().length > 20 && !(await h.exists("[data-action=group-edit]")), "the Groups page opens for a reader without edit controls", String(await h.count("[data-action=group-edit]")))
      const groups = await h.api("GET", "/api/groups")
      h.check(groups.status === 200, "it can read groups")
      const gid = groups.body.items[0].id
      const edit = await h.api("POST", "/api/groups/" + gid, { name: "hacked" })
      h.check(edit.status === 403, "the server refuses a group edit without groups.edit", String(edit.status))
      const isp = await h.api("POST", "/api/resellers", { name: "sneaky" })
      h.check([401, 403].includes(isp.status), "the server refuses creating an ISP", String(isp.status))
      const nav = await h.eval("[...document.querySelectorAll('.rail a[href]')].map((a) => a.getAttribute('href'))")
      for (const hidden of ["/import", "/servers", "/wireguard", "/backups", "/telegram", "/application"]) h.check(!nav.includes(hidden), `the menu does not offer ${hidden}`)
      for (const route of ["/backups", "/import", "/telegram"]) {
        await h.goto(route, { settle: 1000 })
        const text = await h.text("main, .page, #app")
        h.check(text.trim().length > 10 && !h.pageErrors.length, `${route}: opening it by address shows a clear answer, not a blank or broken page`, text.slice(0, 120))
      }
      // --- the read-only operator
      h.check(await h.signIn("viewer1", "password"), "a read-only operator signs in")
      await h.goto("/users?focus=create", { settle: 1000 })
      const offered = await h.eval("[...document.querySelectorAll('[role=tab]')].map((e) => e.innerText.trim())")
      h.check(!(await h.exists("[data-form=create-customer]")), "the create form is not offered", JSON.stringify(offered))
      const create = await h.api("POST", "/api/customers", { reseller_id: "x", group_id: "y", username: "nope1", password: "nope" })
      h.check([401, 403].includes(create.status), "the server refuses customer creation", String(create.status))
      const ali = await find(h, "ali001")
      const status = await h.api("POST", "/api/customers/" + ali.id, { status: "disabled" })
      h.check([401, 403].includes(status.status), "the server refuses a status change", String(status.status))
      const disconnect = await h.api("POST", "/api/sessions/q1-ali001/disconnect", {})
      h.check([401, 403].includes(disconnect.status), "the server refuses Disconnect without sessions.disconnect", String(disconnect.status))
      await h.goto("/online", { settle: 1500 })
      const hasDisconnect = await h.count("[data-action=disconnect]")
      h.check(hasDisconnect === 0, "Online Users does not show Disconnect buttons to a viewer", `${hasDisconnect} shown`)
      await h.shot("viewer-online")
      await h.signOut()
    },
  },
  {
    id: "U04-search-bulk", pkg: "U04", title: "Customer Search: username range with a missing-names report, selection, bulk group change with a preview and a partial refusal",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      await h.goto("/customer-search", { settle: 1200 })
      await h.fill("[data-field=op]", "pattern")
      await h.fill("[data-field=value]", "ali{001-020}")
      await h.waitFor("(document.querySelector('[data-field=pattern-info]')?.innerText || '').includes('20')", { label: "the expansion hint", timeout: 5000 }).catch(() => {})
      h.check((await h.text("[data-field=pattern-info]")).includes("20"), "typing ali{001-020} shows that it expands to 20 usernames", await h.text("[data-field=pattern-info]"))
      await h.click("[data-action=adv-search]")
      await h.waitFor("!!document.querySelector('[data-field=pattern-report]')", { label: "the range report" })
      const report = await h.text("[data-field=pattern-report]")
      h.check(/14 of 20/.test(report) && /ali015/.test(report), "the range report says 14 of 20 exist and names the first missing ones", report)
      h.check((await h.text("[data-field=adv-count]")).includes("14"), "the count says 14 matching customers")
      h.check((await h.count("[data-table=advanced-results] tbody tr")) === 14, "the table lists exactly those 14")
      const api = await h.api("POST", "/api/customers/advanced/search", { conditions: [{ field: "username", op: "pattern", value: "ali{001-020}" }] })
      h.check(api.body.total === 14, "and the server agrees on the total", String(api.body.total))
      await h.shot("search-range")
      // a selection that spans two ISPs: one move is allowed, one is refused
      await h.goto("/customer-search", { settle: 1000 })
      await h.fill("[data-field=op]", "in"); await h.fill("[data-field=value]", "ali001 deep001")
      await h.click("[data-action=adv-search]")
      await h.waitFor("document.querySelectorAll('[data-table=advanced-results] tbody tr').length === 2", { label: "two rows" })
      await h.click("[data-action=select-page]")
      h.check((await h.text("[data-field=adv-selection]")).includes("2"), "two customers are selected")
      await h.clickText("Change group", "button")
      await h.pick("[data-field=bulk-group]", "Private")
      await h.click("[data-action=bulk-preview]")
      await h.waitFor("!!document.querySelector('[data-field=bulk-plan]')", { label: "the preview" })
      h.check((await h.text("[data-field=bulk-will-change]")).includes("1"), "the preview says one customer will change")
      const problems = await h.text("[data-field=bulk-problems]")
      h.check(/not available to the customer's ISP/.test(problems) || problems.trim().length > 0, "and says why the other cannot be done", problems)
      h.check(await h.eval("document.querySelector('[data-action=bulk-run]').disabled"), "Run stays disabled until the preview is acknowledged")
      await h.shot("bulk-preview")
      await h.click("[data-field=bulk-confirm]")
      await h.click("[data-action=bulk-run]")
      await h.waitFor("!document.querySelector('[data-action=bulk-run]') || document.querySelector('[data-action=bulk-run]').disabled", { label: "the run to finish", timeout: 15000 })
      await new Promise((r) => setTimeout(r, 1200))
      const ali = await find(h, "ali001"), deep = await find(h, "deep001")
      h.check(ali.group === "Private", "the server moved ali001 to Private", ali.group)
      h.check(deep.group === "VIP", "and left deep001 in VIP (the refused one is untouched)", deep.group)
      const open = (await h.api("GET", "/api/sessions?state=open&page_size=200")).body
      const names = (open.items || []).map((r) => r.username)
      h.check(names.includes("ali001") && names.includes("deep001"), "nobody was disconnected by the change (both sessions are still open)", JSON.stringify(names.slice(0, 12)))
      await h.shot("bulk-done")
      // put the lab back
      await h.api("POST", "/api/customers/" + ali.id, { group_id: (await h.api("GET", "/api/customers/" + deep.id)).body.group_id })
    },
  },
  {
    id: "U05-groups-isps", pkg: "U05", title: "Group defaults and ISP structure: the screens show the backend's values, and a group change reaches inheriting customers",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      const api = (await h.api("GET", "/api/groups")).body.items
      await h.goto("/groups", { settle: 1200 })
      h.check((await h.count("[data-table=group-list] tbody tr")) === api.length, `the Groups table lists all ${api.length} groups`, String(await h.count("[data-table=group-list] tbody tr")))
      for (const g of api) {
        const row = await h.eval(`[...document.querySelectorAll('[data-table=group-list] tbody tr')].find((tr) => tr.innerText.includes(${JSON.stringify(g.name)}))?.innerText || ''`)
        h.check(row.includes(String(g.session_cap)), `group ${g.name}: the row shows its Multi-Login default (${g.session_cap})`, row.replace(/\s+/g, " "))
      }
      // a group default reaches the customers who inherit it
      const vip = api.find((g) => g.name === "VIP")
      const ali = await find(h, "ali002")
      await h.eval(`[...document.querySelectorAll('[data-table=group-list] tbody tr')].find((tr) => tr.innerText.includes('VIP')).querySelector('[data-action=group-edit]').click()`)
      await h.waitFor("!!document.querySelector('[data-panel=group-editor]')", { label: "the editor" })
      await h.fill("[data-field=group-multilogin]", "5")
      await h.click("[data-panel=group-editor] button[type=submit]")
      await new Promise((r) => setTimeout(r, 1500))
      const changed = (await h.api("GET", "/api/groups")).body.items.find((g) => g.name === "VIP")
      h.check(changed.session_cap === 5, "saving the group stores Multi-Login 5", String(changed.session_cap))
      const inherits = (await h.api("GET", "/api/customers/" + ali.id)).body
      h.check(inherits.admission.session_cap === 5 && inherits.session_cap_override == null, "an inheriting customer's effective Multi-Login became 5 at once", String(inherits.admission.session_cap))
      await h.goto(`/users/${ali.id}`, { settle: 1200 })
      h.check((await h.text("[data-field=multilogin]")).includes("5"), "and the customer page shows 5")
      await h.api("POST", "/api/groups/" + vip.id, { session_cap: vip.session_cap })
      h.check((await h.api("GET", "/api/customers/" + ali.id)).body.admission.session_cap === vip.session_cap, "restoring the group restores the customer's effective value")
      // the ISP page mirrors the hierarchy
      const isps = (await h.api("GET", "/api/resellers")).body.items
      await h.goto("/resellers", { settle: 1200 })
      h.check((await h.count("[data-table=isp-list] tbody tr")) === isps.length, `the ISP table lists all ${isps.length} ISPs`, String(await h.count("[data-table=isp-list] tbody tr")))
      h.check(await h.eval(`['Root', 'Hossein', 'Sina', 'Deep', 'Alien'].every((n) => document.querySelector('[data-table=isp-list]').innerText.includes(n))`), "with every name present")
      await h.shot("isps")
    },
  },
  {
    id: "U06-online-users", pkg: "U06", title: "Online Users: counts, combined ISP/router/protocol filters, honest Disconnect (cancel sends nothing; failure is shown as failure)",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      await h.goto("/online", { settle: 1500 })
      h.check((await h.text("[data-field=online-count]")).includes("10"), "the header says 10 online", await h.text("[data-field=online-count]"))
      h.check((await h.count("[data-table=online-sessions] tbody tr")) === 10, "and ten rows are listed")
      h.check(await h.eval(`['MIK-Ho3in', 'MIK-Tehran', 'MIK-Shiraz'].every((n) => document.querySelector('[data-filter=ras]').innerText.includes(n))`), "the router grid offers all three routers")
      await h.pick("[data-filter=isp]", "Hossein")
      await h.waitFor("document.querySelectorAll('[data-table=online-sessions] tbody tr').length === 4", { label: "ISP filter", timeout: 6000 }).catch(() => {})
      const ispRows = await h.count("[data-table=online-sessions] tbody tr")
      h.check(ispRows === 4, "ISP = Hossein keeps its four sessions (ali001, ali002, ali004, ali005)", String(ispRows))
      await h.fill("[data-filter=protocol]", "sstp")
      await new Promise((r) => setTimeout(r, 900))
      h.check((await h.count("[data-table=online-sessions] tbody tr")) === 2, "adding protocol = SSTP leaves ali001 and ali005")
      await h.eval(`[...document.querySelectorAll('[data-filter=ras] label')].find((l) => l.innerText.includes('MIK-Ho3in')).querySelector('input').click()`)
      await new Promise((r) => setTimeout(r, 900))
      h.check((await h.count("[data-table=online-sessions] tbody tr")) === 1, "ticking only MIK-Ho3in leaves ali001", String(await h.count("[data-table=online-sessions] tbody tr")))
      await h.eval(`[...document.querySelectorAll('[data-filter=ras] label')].find((l) => l.innerText.includes('MIK-Tehran')).querySelector('input').click()`)
      await new Promise((r) => setTimeout(r, 900))
      h.check((await h.count("[data-table=online-sessions] tbody tr")) === 2, "ticking MIK-Tehran too gives ali001 and ali005 (several routers combine)")
      await h.shot("online-filtered")
      await h.click("[data-action=clear-filter]")
      await new Promise((r) => setTimeout(r, 900))
      // Disconnect: ask first, send nothing on Cancel
      await h.goto("/online", { settle: 1500 })
      h.mark()
      await h.click("[data-table=online-sessions] tbody tr [data-action=disconnect]")
      h.check(await h.exists("[role=alertdialog]"), "Disconnect asks for confirmation naming the session")
      h.check(await h.eval("document.activeElement?.dataset?.action === 'cancel'"), "the keyboard starts on Cancel, so a stray Enter cannot confirm")
      await h.press("Escape")
      await new Promise((r) => setTimeout(r, 400))
      h.check(!(await h.exists("[role=alertdialog]")) && h.calls("POST", /disconnect$/).length === 0, "Escape cancels and nothing was sent to the server")
      // confirm: the lab's router (TEST-NET) cannot answer, so the page must say it was NOT disconnected
      await h.click("[data-table=online-sessions] tbody tr [data-action=disconnect]")
      await h.click("[role=alertdialog] [data-action=confirm]")
      await h.waitFor("!!document.querySelector('[data-block=disconnect-error], [data-block=disconnect-notice]')", { label: "an outcome", timeout: 30000 })
      const sent = h.calls("POST", /disconnect$/)
      h.check(sent.length === 1, "exactly one disconnect request was made", JSON.stringify(sent))
      const failedText = await h.exists("[data-block=disconnect-error]") ? await h.text("[data-block=disconnect-error]") : ""
      const okText = await h.exists("[data-block=disconnect-notice]") ? await h.text("[data-block=disconnect-notice]") : ""
      h.check(!!failedText && !okText, "an unanswered request is shown as a failure, never as success", `error="${failedText}" notice="${okText}"`)
      h.check((await h.count("[data-table=online-sessions] tbody tr")) >= 10, "and the session is still listed")
      await h.shot("online-disconnect-failed")
    },
  },
  {
    id: "U08-finance", pkg: "U08", title: "Finance: everything in Toman, wallet writes and automatic charging OFF, no money controls without permission",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      for (const route of ["/pricing", "/wallet", "/accounting"]) {
        await h.goto(route, { settle: 1400 })
        const text = await h.text("main, .page")
        h.check(/Toman/.test(text), `${route}: amounts are labelled in Toman`)
        h.check(!/\bIRR\b|\bRial\b|\bUSD\b|\$|€/.test(text), `${route}: no other currency appears`, (text.match(/\bIRR\b|\bRial\b|\bUSD\b|\$|€/) || [""])[0])
        h.check(!/\(\s*\)/.test(text), `${route}: no empty unit "()" in a heading`, (text.match(/.{20}\(\s*\).{5}/) || [""])[0])
      }
      await h.goto("/wallet", { settle: 1200 })
      const settings = (await h.api("GET", "/api/money/settings")).body
      h.check(settings.writes_enabled === false && !settings.charging_enabled, "the server reports financial writes and automatic charging OFF", JSON.stringify(settings))
      const ownerIsp = (await h.api("GET", "/api/resellers")).body.items[0].id
      const adjust = await h.api("POST", "/api/wallet/adjust", { reseller_id: ownerIsp, amount: 1000, reason: "e2e", key: "e2e-probe-0" })
      h.check([400, 403, 409, 422].includes(adjust.status), "a wallet adjustment is refused by the server while writes are OFF", String(adjust.status) + " " + JSON.stringify(adjust.body))
      await h.goto("/users?focus=create", { settle: 1200 })
      await h.pick("[data-field=isp]", "Hossein")
      await h.waitFor("document.querySelector('[data-field=group]').options.length > 1")
      await h.pick("[data-field=group]", "VIP")
      await new Promise((r) => setTimeout(r, 900))
      h.check(!/will be charged|debited/i.test(await h.text("[data-form=create-customer]")), "creating a customer does not announce a charge while charging is OFF")
      // an ISP administrator without wallet permission
      await h.signIn("deskhos", "password")
      const own = (await h.api("GET", "/api/resellers")).body.items[0].id
      for (const [method, path, body] of [["GET", "/api/wallet/accounts"], ["POST", "/api/money/settings", { writes_enabled: true }], ["POST", "/api/wallet/adjust", { reseller_id: own, amount: 1000, reason: "e2e", key: "e2e-probe-1" }]]) {
        const r = await h.api(method, path, body)
        h.check([401, 403].includes(r.status), `an ISP administrator without wallet permission is refused ${method} ${path}`, String(r.status))
      }
    },
  },
  {
    id: "U09-telegram", pkg: "U09", title: "Telegram: telegram.read/write/use are respected in the UI and by the server; the bot token is write-only",
    async run(h) {
      await h.setViewport(1440, 1000)
      // the Owner registers a bot for the ISP administrator tgwrite
      await h.signIn(...OWNER)
      const admins = (await h.api("GET", "/api/admins")).body.items
      const tgwrite = admins.find((a) => a.username === "tgwrite"), tgread = admins.find((a) => a.username === "tgread")
      await h.goto("/telegram", { settle: 1400 })
      h.check((await h.text("main, .page")).trim().length > 40, "the Telegram page opens for the Owner")
      const made = await h.api("POST", "/api/telegram/bots", { owner_admin_id: tgwrite.id, name: "e2e bot" })
      h.check(made.status === 200, "a bot can be registered for an ISP login", String(made.status) + JSON.stringify(made.body).slice(0, 120))
      const botId = made.body && made.body.id
      // a real-looking token is stored; it must never be readable again
      const SECRET = "1234567890:E2Etokenthatmustneverappear_abcdefghijk"
      if (botId) {
        const saved = await h.api("POST", `/api/telegram/bots/${botId}/token`, { token: SECRET })
        h.check(saved.status === 200, "the token is accepted for storage (no Telegram call is made)", String(saved.status))
        for (const path of ["/api/telegram/bots", `/api/telegram/bots/${botId}`, `/api/telegram/bots/${botId}/events`]) {
          const r = await h.api("GET", path)
          h.check(!JSON.stringify(r.body).includes("E2Etokenthatmustneverappear"), `the token is not in GET ${path.replace(botId, ":id")}`)
        }
      }
      // tgwrite: manages its own bot
      await h.signIn("tgwrite", "password")
      await h.goto("/telegram", { settle: 1500 })
      h.check((await h.text("main, .page")).includes("e2e bot") || (await h.text("main, .page")).trim().length > 40, "the ISP login with telegram.write opens the page")
      h.check(!(await h.eval("document.documentElement.outerHTML")).includes("E2Etokenthatmustneverappear"), "the token string is nowhere in the page")
      await h.clickText("Manage", "button")
      await h.waitFor("!!document.querySelector('.tg-dialog')", { label: "bot dialog" })
      h.check(await h.eval("document.querySelector('.tg-dialog input[type=password]')?.value === ''"), "the token field is empty and masked (write-only)")
      h.check(!(await h.eval("document.documentElement.outerHTML")).includes("E2Etokenthatmustneverappear"), "opening the bot still reveals no token")
      await h.shot("telegram-write")
      // tgread: sees the page, has no write controls, and the server agrees
      await h.signIn("tgread", "password")
      await h.goto("/telegram", { settle: 1500 })
      h.check(!(await h.text("main, .page")).includes("Register a bot"), "telegram.read alone: no Register a bot form")
      const w = await h.api("POST", "/api/telegram/bots", { owner_admin_id: tgread.id, name: "x" })
      h.check([401, 403].includes(w.status), "and the server refuses registration", String(w.status))
      const other = await h.api("GET", "/api/telegram/bots")
      h.check(!JSON.stringify(other.body).includes("e2e bot"), "an ISP login never sees another ISP's bot")
      // an operator without any telegram permission
      await h.signIn("viewer1", "password")
      const nav = await h.eval("[...document.querySelectorAll('.rail a[href]')].map((a) => a.getAttribute('href'))")
      h.check(!nav.includes("/telegram"), "without telegram.read the menu has no Telegram entry")
      const r = await h.api("GET", "/api/telegram/bots")
      h.check([401, 403].includes(r.status), "and the server refuses the list", String(r.status))
      await h.goto("/telegram", { settle: 1200 })
      h.check((await h.text("main, .page, #app")).trim().length > 10 && !h.pageErrors.length, "opening the address shows a refusal, not a broken page", (await h.text("main, .page")).slice(0, 100))
    },
  },
  {
    id: "U15-security", pkg: "U15", title: "Security and quality: HTML in names is inert, nothing secret in browser storage, accessible names, keyboard",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      // 1. hostile text in an ISP and a group name must be shown as text and never run
      const root = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Root").id
      const bad1 = `<img src=x onerror="window.__xss=1">E2E`, bad2 = `"><svg onload="window.__xss=2">G`
      const isp = await h.api("POST", "/api/resellers", { name: bad1, parent_id: root, max_session_cap: 12, allowed_protocols: ["sstp"] })
      const grp = await h.api("POST", "/api/groups", { reseller_id: root, name: bad2, session_cap: 1, traffic_quota_bytes: null, relative_seconds: 86400, protocols: ["sstp"] })
      h.check(isp.status === 200 && grp.status === 200, "hostile names can be stored (the server only stores text)", `${isp.status} ${grp.status}`)
      for (const route of ["/resellers", "/groups", "/customer-search", "/wallet", "/pricing", "/accounting", "/online", "/users?focus=create"]) {
        await h.goto(route, { settle: 1100 })
        h.check((await h.eval("window.__xss")) === undefined, `${route}: no injected script ran`)
        h.check(await h.eval("!document.querySelector('img[src=x], svg[onload]')"), `${route}: no injected element exists in the DOM`)
      }
      await h.goto("/resellers", { settle: 1200 })
      h.check((await h.text("[data-table=isp-list]")).includes("<img src=x"), "the hostile name is displayed literally, as text")
      if (isp.body?.id) await h.api("DELETE", "/api/resellers/" + isp.body.id)
      if (grp.body?.id) await h.api("DELETE", "/api/groups/" + grp.body.id)
      // 2. browser storage and cookies
      const store = await h.eval(`({ ls: Object.fromEntries(Object.entries(localStorage)), ss: Object.fromEntries(Object.entries(sessionStorage)), cookie: document.cookie })`)
      const flat = JSON.stringify(store)
      h.check(!/owner-password|"password"|secret/i.test(flat), "no password or secret is kept in browser storage", Object.keys(store.ls).join(","))
      h.check(store.cookie === "", "no cookie is set by the panel", store.cookie)
      const credentialLike = Object.entries(store.ls).filter(([k, v]) => /token|key|secret|pass/i.test(k) && k !== "ng-token")
      h.check(credentialLike.length === 0, "the only credential in storage is the session token", JSON.stringify(credentialLike.map(([k]) => k)))
      // 3. every form control has an accessible name
      const pages = ["/login", "/customer-search", "/users?focus=create", "/groups", "/resellers", "/online", "/pricing", "/telegram", "/settings"]
      for (const route of pages) {
        if (route === "/login") { await h.signOut() } else if (!(await h.eval("!!localStorage.getItem('ng-token')"))) await h.signIn(...OWNER)
        await h.goto(route, { settle: 1300 })
        const unnamed = await h.eval(`[...document.querySelectorAll('input:not([type=hidden]), select, textarea')].filter((el) => {
          if (el.getBoundingClientRect().width === 0) return false
          const named = (el.labels && el.labels.length) || el.getAttribute('aria-label') || el.getAttribute('aria-labelledby') || el.getAttribute('title') || el.closest('label')
          return !named && !(el.type === 'checkbox' && el.closest('label'))
        }).map((el) => el.tagName.toLowerCase() + (el.type ? '[' + el.type + ']' : '') + (el.dataset.field ? '#' + el.dataset.field : '')).slice(0, 6)`)
        h.check(unnamed.length === 0, `${route}: every visible input has an accessible name`, unnamed.join(", "))
        const buttons = await h.eval(`[...document.querySelectorAll('button, [role=button]')].filter((el) => el.getBoundingClientRect().width > 0 && !(el.textContent || '').trim() && !el.getAttribute('aria-label') && !el.getAttribute('title') && !el.getAttribute('aria-labelledby')).length`)
        h.check(buttons === 0, `${route}: every visible button has a name`, `${buttons} unnamed`)
        h.check(await h.eval("!!document.documentElement.lang"), `${route}: the page declares its language`)
      }
      // 4. keyboard: Tab reaches the primary controls and a dialog keeps the focus
      await h.signIn(...OWNER)
      await h.goto("/online", { settle: 1400 })
      let reached = false
      for (let i = 0; i < 60 && !reached; i++) { await h.press("Tab"); reached = await h.eval("document.activeElement?.dataset?.action === 'disconnect'") }
      h.check(reached, "Tab reaches a Disconnect button on Online Users by keyboard alone")
      await h.press("Enter")
      await new Promise((r) => setTimeout(r, 400))
      h.check(await h.exists("[role=alertdialog]"), "Enter opens the confirmation")
      for (let i = 0; i < 8; i++) await h.press("Tab")
      h.check(await h.eval("!!document.activeElement?.closest('[role=alertdialog]')"), "Tab cannot leave the dialog")
      await h.press("Escape")
      await new Promise((r) => setTimeout(r, 400))
      h.check(!(await h.exists("[role=alertdialog]")) && (await h.eval("document.activeElement?.dataset?.action === 'disconnect'")), "Escape closes it and focus returns to the button that opened it")
    },
  },
  {
    id: "U02-states", pkg: "U02", title: "Loading, empty and error states: a failing, empty or slow server never leaves a blank or broken page",
    async run(h) {
      await h.setViewport(1440, 900)
      await h.signIn(...OWNER)
      const pages = [["/groups", /^\/api\/groups$/], ["/resellers", /^\/api\/business\/tree$/], ["/online", /^\/api\/sessions/], ["/wallet", /^\/api\/wallet\/accounts/], ["/pricing", /^\/api\/pricing/], ["/telegram", /^\/api\/telegram\/bots$/], ["/reports", /^\/api\/overview$/], ["/audit", /^\/api\/audit/]]
      const junk = /\bundefined\b|\bNaN\b|\[object Object\]/
      for (const [route, path] of pages) {
        // 1. the server fails
        await h.intercept([{ path, status: 500, json: { detail: "boom" } }])
        h.mark()
        await h.goto(route, { settle: 1500 })
        const failed = await h.text("main, .page, #app")
        h.check(failed.trim().length > 20, `${route}: a server error still leaves a page with content`)
        h.check(await h.exists("[role=alert], .error, .notice, .alert"), `${route}: and says that something went wrong`, failed.slice(0, 100).replace(/\n/g, " "))
        h.check(!h.pageErrors.length, `${route}: without an uncaught script error`, JSON.stringify(h.pageErrors.slice(0, 1)))
        h.check(!junk.test(failed), `${route}: and without 'undefined' or 'NaN' on screen`, (failed.match(junk) || [""])[0])
        // 2. the server answers with nothing
        await h.intercept([{ path, json: { items: [], total: 0, accounts: [], rows: [], bots: [] } }])
        h.mark()
        await h.goto(route, { settle: 1500 })
        const empty = await h.text("main, .page, #app")
        h.check(empty.trim().length > 20 && !h.pageErrors.length, `${route}: an empty answer renders a page`, JSON.stringify(h.pageErrors.slice(0, 1)))
        h.check(!junk.test(empty), `${route}: an empty answer shows no 'undefined' or 'NaN'`, (empty.match(junk) || [""])[0])
        // 3. the server is slow: something tells the person to wait
        await h.intercept([{ path, delay: 2500, passThrough: true }])
        await h.send("Page.navigate", { url: "about:blank" }); await new Promise((r) => setTimeout(r, 150))
        await h.send("Page.navigate", { url: h.base + route })
        await new Promise((r) => setTimeout(r, 1100))
        const waiting = await h.text("main, .page, #app")
        h.check(/Loading|…|\.\.\.|در حال/.test(waiting) || (await h.exists("[aria-busy=true], .skeleton, .spinner, .loading")), `${route}: while it waits there is a loading indication`, waiting.slice(0, 80).replace(/\n/g, " "))
        await new Promise((r) => setTimeout(r, 2500))
      }
      await h.clearIntercept()
      // a 401 (the session ended) returns the person to sign-in instead of leaving a broken page
      await h.intercept([{ path: /^\/api\/me$/, status: 401, json: { detail: "unauthorized" } }])
      await h.goto("/groups", { settle: 1800 })
      h.check((await h.eval("location.pathname")) === "/login" || (await h.exists(".login form")), "an expired session sends the person back to the sign-in page")
      await h.clearIntercept()
    },
  },
  {
    id: "U16-customer-portal", pkg: "U16", title: "Customer: the personal page opens from the link alone, protects itself with a code, shows usage and expiry, and offers no administration",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      const ali = await find(h, "ali001")
      const issued = (await h.api("POST", `/api/customers/${ali.id}/portal-link`, { expires_days: 7, show_password: false, require_code: true, regenerate: true })).body
      h.check(!!issued && /^\/c#.{20,}/.test(issued.path || ""), "the administrator can issue a personal link with a one-time code", JSON.stringify(Object.keys(issued || {})))
      const path = issued.path, code = issued.code
      await h.signOut()
      for (const locale of ["en", "fa"]) {
        await h.prefs(locale)
        await h.goto(path, { settle: 1500 })          // one open per language: the portal rate-limits a link that is opened again and again (and says so)
        h.check(await h.exists("[data-step=code]"), `${locale}: the page asks for the code first`)
        h.check(!(await h.exists(".rail")), `${locale}: and shows no administration menu`)
        await h.fill("[data-field=code]", "000000")
        await h.eval("document.querySelector('[data-step=code] form')?.requestSubmit()")
        await h.waitFor("!!document.querySelector('[data-step=code] .error[role=alert]')", { label: "the wrong-code message", timeout: 6000 }).catch(() => {})
        h.check(await h.exists("[data-step=code] .error[role=alert]"), `${locale}: a wrong code is refused with a message`)
        await h.fill("[data-field=code]", code)
        await h.eval("document.querySelector('[data-step=code] form')?.requestSubmit()")
        await h.waitFor("!!document.querySelector('[data-field=username]')", { label: "the page after the right code", timeout: 10000 })
        const page = await h.text("body")
        h.check(page.includes("ali001"), `${locale}: the customer's own page shows the account name`)
        h.check(await h.exists("[data-field=expires]") && await h.exists("[data-field=traffic]"), `${locale}: and its expiry and usage`)
        h.check(!/Toman|تومان|wallet|کیف پول|Administration/i.test(page), `${locale}: no money, wallet or administration is shown to a customer`)
        h.check((await overflow(h)) <= 1, `${locale}: no sideways scroll at 1440`)
        await h.setViewport(375, 800)          // the same open page, narrowed: no second open of the link
        await new Promise((r) => setTimeout(r, 500))
        h.check((await overflow(h)) <= 1, `${locale}: no sideways scroll on a phone`)
        await h.shot(`portal-${locale}-phone`)
        await h.setViewport(1440, 1000)
      }
      await h.prefs("en")
      // a made-up or revoked link says so and shows nothing
      await h.goto("/c#" + "x".repeat(43), { settle: 1500 })
      h.check(await h.exists("[data-step=invalid], [data-step=error]"), "a link that does not exist is reported as invalid")
      h.check(!(await h.text("body")).includes("ali001"), "and reveals nothing")
      await h.signIn(...OWNER)
      await h.api("POST", `/api/customers/${ali.id}/portal-link/revoke`, {})
      await h.signOut()
      await h.goto(path, { settle: 1500 })
      h.check(await h.exists("[data-step=invalid], [data-step=error]") && !(await h.exists("[data-step=code]")), "a revoked link stops working at once")
      h.check(!JSON.stringify(await h.eval("({ ...localStorage })")).includes(path.slice(3)), "the link's secret is not kept in browser storage")
    },
  },
  {
    id: "U09-ten-bots", pkg: "U09", title: "Telegram at scale: ten ISP bots are listed, each ISP login sees only its own, and the dialog fits the screen",
    async run(h) {
      await h.setViewport(1440, 900)
      await h.signIn(...OWNER)
      const root = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Root").id
      const made = []
      for (let i = 1; i <= 10; i++) {
        const n = String(i).padStart(2, "0")
        const isp = await h.api("POST", "/api/resellers", { name: "TgIsp" + n, parent_id: root, max_session_cap: 4, allowed_protocols: ["sstp"] })
        const admin = await h.api("POST", "/api/admins", { username: "tgisp" + n, password: "password", role: "reseller_admin", reseller_id: isp.body.id, grants: ["customers.read", "telegram.read", "telegram.write", "telegram.use"].map((name) => ({ name })) })
        const bot = await h.api("POST", "/api/telegram/bots", { owner_admin_id: admin.body.id, name: "Bot " + n })
        made.push(bot.status)
      }
      h.check(made.every((s) => s === 200), "ten bots can be registered, one per ISP login", JSON.stringify(made))
      await h.goto("/telegram", { settle: 1800 })
      const rows = await h.count(".card table.list tbody tr")
      h.check(rows >= 10, "the Owner's page lists all ten bots", String(rows))
      h.check((await overflow(h)) <= 1, "without sideways scroll")
      await h.shot("telegram-ten")
      await h.signIn("tgisp04", "password")
      await h.goto("/telegram", { settle: 1500 })
      const own = await h.count(".card table.list tbody tr")
      const text = await h.text("main, .page")
      h.check(own === 1 && text.includes("Bot 04") && !text.includes("Bot 05"), "an ISP login sees exactly its own bot", `${own} rows`)
      await h.clickText("Manage", "button")
      await h.waitFor("!!document.querySelector('.tg-dialog')", { label: "bot dialog" })
      h.check(await h.eval(`(() => { const r = document.querySelector('.tg-dialog').getBoundingClientRect(); return r.right <= innerWidth + 1 && r.left >= -1 })()`), "the bot dialog fits the screen width")
      await h.setViewport(375, 800)
      h.check(await h.eval(`(() => { const r = document.querySelector('.tg-dialog').getBoundingClientRect(); return r.right <= innerWidth + 1 && r.left >= -1 })()`), "and a phone's width")
      await h.setViewport(1440, 900)
      const other = await h.api("GET", "/api/telegram/bots")
      h.check((other.body.items || []).length === 1, "the server also returns only that one bot to it", String((other.body.items || []).length))
    },
  },
  {
    id: "U04-paging-columns-isp-transfer-delete", pkg: "U04", title: "Customer Search: paging, column chooser, ISP hierarchy filter, ISP transfer, and deletion that must be confirmed",
    async run(h) {
      await h.setViewport(1440, 1100)
      await h.signIn(...OWNER)
      const hossein = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Hossein").id
      const vip = (await h.api("GET", "/api/groups")).body.items.find((g) => g.name === "VIP").id
      const make = async (name) => (await h.api("POST", "/api/customers", { reseller_id: hossein, group_id: vip, username: name, password: name + "-pw" })).status
      const made = []
      for (const name of ["e2e-mv1", "e2e-mv2", "e2e-del1", "e2e-del2"]) made.push(await make(name))
      h.check(made.every((x) => x === 200), "four throw-away customers exist for the move and delete checks", JSON.stringify(made))
      const search = async (op, value, extra = async () => {}) => {
        await h.goto("/customer-search", { settle: 1000 })
        await h.click("[data-action=adv-clear]")                                    // the page restores the previous search: begin from an empty form
        await h.fill("[data-field=op]", op); await h.fill("[data-field=value]", value)
        await extra()
        await h.click("[data-action=adv-search]")
        await new Promise((r) => setTimeout(r, 1500))
      }
      // --- paging
      const total = (await h.api("POST", "/api/customers/advanced/search", { conditions: [{ field: "username", op: "contains", value: "0" }], page_size: 10 })).body.total
      await search("contains", "0")
      await h.fill("[data-field=adv-page-size]", "10"); await new Promise((r) => setTimeout(r, 1500))          // the page size sits under the results now and repeats the search
      const pages = Math.ceil(total / 10)
      h.check((await h.text("[data-field=adv-count]")).includes(String(total)) && (await h.count("[data-table=advanced-results] tbody tr")) === 10, `the first page shows 10 of ${total}`)
      h.check(new RegExp(`1\\s*(of|از)\\s*${pages}`).test(await h.text("main, .page")), `the pager says page 1 of ${pages}`)
      h.check(await h.eval("document.querySelector('[data-action=adv-prev]').disabled") && !(await h.eval("document.querySelector('[data-action=adv-next]').disabled")), "Previous is disabled on the first page, Next is not")
      const firstName = () => h.eval("document.querySelector('[data-table=advanced-results] tbody tr [data-row-open]')?.innerText.trim()")
      const onPage1 = await firstName()
      await h.click("[data-action=adv-next]"); await new Promise((r) => setTimeout(r, 1200))
      h.check(!!(await firstName()) && (await firstName()) !== onPage1 && new RegExp(`2\\s*(of|از)\\s*${pages}`).test(await h.text("main, .page")), "page 2 starts with a different customer than page 1 and the pager says page 2")
      for (let i = 2; i < pages; i++) { await h.click("[data-action=adv-next]"); await new Promise((r) => setTimeout(r, 900)) }
      h.check(await h.eval("document.querySelector('[data-action=adv-next]').disabled") && (await h.count("[data-table=advanced-results] tbody tr")) === total - 10 * (pages - 1), `the last page holds the remaining ${total - 10 * (pages - 1)} and Next is disabled`)
      // --- columns
      await search("contains", "ali00")
      const heads = () => h.eval("[...document.querySelectorAll('[data-table=advanced-results] thead th')].map((th) => th.textContent.trim().toLowerCase())")
      h.check(!(await heads()).includes("multi-login"), "Multi-Login is not a default column")
      await h.click("[data-action=adv-columns]")
      await h.eval(`[...document.querySelectorAll('.adv-colmenu label')].find((l) => l.innerText.trim() === 'Multi-Login').querySelector('input').click()`)
      await h.eval(`[...document.querySelectorAll('.adv-colmenu label')].find((l) => l.innerText.trim() === 'Expires').querySelector('input').click()`)
      await new Promise((r) => setTimeout(r, 2200))          // the picker applies at once and saves for this administrator a moment later, then refreshes the table
      const changed = await heads()
      h.check(changed.includes("multi-login") && !changed.includes("expires"), "ticking Multi-Login and unticking Expires changes the table's columns", JSON.stringify(changed))
      h.check((await h.eval("[...document.querySelectorAll('[data-table=advanced-results] tbody tr')].some((tr) => tr.innerText.includes('ali001') && /\\b4\\b/.test(tr.innerText))")), "and the Multi-Login cell shows the customer's real value (4)")
      const saved = (await h.api("GET", "/api/customers/advanced/columns")).body
      h.check(saved.default === false && saved.columns.includes("multi_login") && !saved.columns.includes("expires_at"), "the choice is saved for this administrator on the server (it survives a refresh and another sign-in)", JSON.stringify(saved))
      await h.shot("search-columns-changed")
      await h.goto("/customer-search", { settle: 1200 })
      await h.fill("[data-quick=username]", "ali00"); await h.click("[data-action=adv-search]"); await new Promise((r) => setTimeout(r, 1500))
      h.check((await heads()).includes("multi-login"), "after reloading the page the chosen columns are still the table's columns")
      await h.click("[data-action=adv-columns]")
      await h.click("[data-action=columns-reset]")
      await new Promise((r) => setTimeout(r, 2200))
      h.check(!(await heads()).includes("multi-login") && (await heads()).includes("expires"), "Restore defaults brings the compact standard table back")
      // --- ISP hierarchy
      const ispRows = async () => h.eval("[...document.querySelectorAll('[data-table=advanced-results] tbody tr')].map((tr) => tr.innerText.replace(/\\s+/g, ' '))")
      await search("contains", "0", async () => {
        await h.click("[data-quick=isp] button")
        await h.eval(`[...document.querySelectorAll('[data-quick=isp] label')].find((l) => l.innerText.trim() === 'Hossein').querySelector('input').click()`)
      })
      await h.fill("[data-field=adv-page-size]", "50"); await new Promise((r) => setTimeout(r, 1500))
      const own = await ispRows()
      h.check(own.length >= 14 && own.every((r) => r.includes("Hossein")), `ISP = Hossein alone lists only Hossein's customers (${own.length})`, own.filter((r) => !r.includes("Hossein")).slice(0, 2).join(" | "))
      await search("contains", "0", async () => {
        await h.click("[data-quick=isp] button")
        await h.eval(`[...document.querySelectorAll('[data-quick=isp] label')].find((l) => l.innerText.trim() === 'Hossein').querySelector('input').click()`)
        await h.eval(`document.querySelector('[data-condition=isp] .adv-desc input').click()`)
      })
      await h.fill("[data-field=adv-page-size]", "50"); await new Promise((r) => setTimeout(r, 1500))
      const tree = await ispRows()
      h.check(tree.some((r) => r.includes("Deep")) && tree.every((r) => r.includes("Hossein") || r.includes("Deep")) && tree.length > own.length, "adding 'include all authorized descendants' brings in the child ISP (Deep) and nobody else", `${tree.length} rows`)
      // --- transfer to another ISP
      await search("in", "e2e-mv1 e2e-mv2")
      await h.click("[data-action=select-page]")
      await h.clickText("Transfer to another ISP", "button")
      await h.pick("[data-field=bulk-isp]", "Sina")
      await h.click("[data-action=bulk-preview]")
      await h.waitFor("!!document.querySelector('[data-field=bulk-plan]')", { label: "the transfer preview" })
      h.check((await h.text("[data-field=bulk-will-change]")).includes("2"), "the transfer preview says two customers will move")
      await h.click("[data-field=bulk-confirm]"); await h.click("[data-action=bulk-run]")
      await h.waitFor("!!document.querySelector('[data-field=bulk-ok]') && document.querySelector('[data-field=bulk-ok]').innerText.trim() === '2'", { label: "the transfer to finish", timeout: 20000 })
      const moved = [await find(h, "e2e-mv1"), await find(h, "e2e-mv2")]
      h.check(moved.every((c) => c.isp === "Sina"), "the server now holds both customers under Sina", JSON.stringify(moved.map((c) => c.isp)))
      // --- deletion must be confirmed
      const exists = async (name) => !!(await find(h, name))
      await search("in", "e2e-del1 e2e-del2")
      await h.click("[data-action=select-page]")
      await h.click("[data-action=bulk-menu]")
      await h.eval(`document.querySelector('[data-bulk=delete]').click()`)
      await h.waitFor("!!document.querySelector('[data-field=bulk-plan]')", { label: "the delete preview" })
      h.check(await h.exists("[data-field=bulk-irreversible]"), "the delete preview says it cannot be undone")
      h.check(await h.eval("document.querySelector('[data-action=bulk-run]').disabled"), "Run is disabled until the preview is acknowledged")
      await h.click("[data-field=bulk-confirm]")
      const phrased = await h.exists("[data-field=bulk-phrase]")
      h.check(!phrased || (await h.eval("document.querySelector('[data-action=bulk-run]').disabled")), "and, where a phrase is demanded, until it is typed")
      await h.shot("delete-confirm")
      await h.clickText("Cancel", "button")
      await new Promise((r) => setTimeout(r, 800))
      h.check((await exists("e2e-del1")) && (await exists("e2e-del2")), "Cancel deletes nothing")
      await h.click("[data-action=bulk-menu]")
      await h.eval(`document.querySelector('[data-bulk=delete]').click()`)
      await h.waitFor("!!document.querySelector('[data-field=bulk-plan]')", { label: "the delete preview again" })
      await h.click("[data-field=bulk-confirm]")
      if (await h.exists("[data-field=bulk-phrase]")) await h.fill("[data-field=bulk-phrase]", await h.eval("document.querySelector('[data-field=bulk-phrase]').closest('label').querySelector('code').innerText.trim()"))
      await h.click("[data-action=bulk-run]")
      await h.waitFor("!!document.querySelector('[data-form=fresh-password]')", { label: "the password prompt", timeout: 8000 })
      h.check((await exists("e2e-del1")) && (await exists("e2e-del2")), "before the password is given nothing has been deleted")
      await h.fill("[data-field=fresh-password]", "wrong-password"); await h.click("[data-action=fresh-confirm]")
      await h.waitFor("!!document.querySelector('[data-field=fresh-error]')", { label: "the refusal of a wrong password", timeout: 8000 })
      h.check((await exists("e2e-del1")) && (await exists("e2e-del2")), "a wrong password is refused with a message and deletes nothing")
      await h.fill("[data-field=fresh-password]", OWNER[1]); await h.click("[data-action=fresh-confirm]")          // the lab's own synthetic Owner password
      await h.waitFor("!!document.querySelector('[data-field=bulk-ok]') && document.querySelector('[data-field=bulk-ok]').innerText.trim() === '2'", { label: "the deletion to finish", timeout: 30000 })
      await new Promise((r) => setTimeout(r, 1500))
      h.check(!(await exists("e2e-del1")) && !(await exists("e2e-del2")), "after confirming, both customers are gone from the server's search")
      await h.shot("delete-done")
    },
  },
  {
    id: "U07-provisioning-forms", pkg: "U07", title: "Provisioning forms (servers, tunnels, WireGuard MikroTik, RAS Classic/WireGuard/Proxy with Sanaei or Shahan, Sanaei panel): validated before sending, honest about failure, usable on a phone",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      const writes = () => h.requests.filter((r) => r.method !== "GET")
      const closeWithEscape = async () => { await h.press("Escape"); await new Promise((r) => setTimeout(r, 500)) }
      const dialogs = [["/servers", "add-server"], ["/tunnels", "add-tunnel"], ["/wireguard", "wg-add-server"]]
      for (const [route, action] of dialogs) {
        await h.goto(route, { settle: 1300 })
        h.mark()
        await h.click(`[data-action=${action}]`)
        await h.waitFor("!!document.querySelector('[role=dialog], .modal')", { label: route + " dialog" })
        const form = await h.eval(`(() => { const box = document.querySelector('[role=dialog], .modal'); const f = [...box.querySelectorAll('input, select, textarea')].filter((e) => e.type !== 'hidden'); return { fields: f.length, required: f.filter((e) => e.required).length } })()`)
        h.check(form.required >= 3, `${route}: the form marks its essential fields as required`, JSON.stringify(form))
        const hasForm = await h.exists("[role=dialog] form, .modal form")
        // a dialog built as a <form> is submitted as a form; one built from fields and buttons is driven by its own primary button (if it is enabled at all)
        await h.eval(`(() => { const box = document.querySelector('[role=dialog], .modal'); const f = box.querySelector('form'); if (f) f.requestSubmit(); else { const b = [...box.querySelectorAll('button.primary')].find((x) => !x.disabled); if (b) b.click() } return 1 })()`)
        await new Promise((r) => setTimeout(r, 600))
        h.check(writes().length === 0, `${route}: submitting an empty form sends nothing to the server`, JSON.stringify(writes()))
        h.check(hasForm ? await h.eval(`!document.querySelector('[role=dialog] form, .modal form').checkValidity()`) : (await h.eval(`[...document.querySelectorAll('[role=dialog] [required], .modal [required]')].some((e) => !e.value)`)), `${route}: and what is missing is still missing (nothing was accepted)`)
        await h.setViewport(375, 800); await new Promise((r) => setTimeout(r, 400))
        h.check((await overflow(h)) <= 1 && (await h.eval(`(() => { const r = document.querySelector('[role=dialog], .modal').getBoundingClientRect(); return r.left >= -1 && r.right <= innerWidth + 1 })()`)), `${route}: the open form fits a phone`)
        await h.setViewport(1440, 1000)
        await closeWithEscape()
        h.check(!(await h.exists("[role=dialog], .modal")), `${route}: Escape closes it`)
      }
      // a server that cannot be reached is reported as such: no success, nothing created
      await h.goto("/servers", { settle: 1300 })
      const before = (await h.api("GET", "/api/tunnels/servers")).body.items.length
      await h.intercept([{ path: /^\/api\/tunnels\/servers\/probe$/, method: "POST", status: 502, json: { detail: "ssh_unreachable" } }])
      h.mark()
      await h.click("[data-action=add-server]")
      await h.waitFor("!!document.querySelector('[role=dialog], .modal')")
      await h.eval(`(() => { const set = (el, v) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })) }
        const ins = [...document.querySelectorAll('[role=dialog] input, .modal input')].filter((e) => ['text', 'password', 'number', ''].includes(e.type)); const vals = ['e2e-down', '192.0.2.50', '22', 'root', 'e2e-not-a-real-password']
        ins.slice(0, 5).forEach((el, i) => set(el, vals[i])); return ins.length })()`)
      await h.click("[data-action=test-connection]")                                       // the real user action: Test connection
      await new Promise((r) => setTimeout(r, 1500))
      h.check(!!(await h.exists("[role=dialog] [role=alert], [role=dialog] .error, .modal [role=alert], .modal .error")), "an unreachable server is reported inside the form")
      h.check(await h.exists("[role=dialog], .modal"), "and the form stays open for a correction")
      h.check(await h.eval("document.querySelector('[data-action=save-server]').disabled"), "Save stays disabled until a connection test succeeds")
      await h.eval(`document.querySelector('[role=dialog] form, .modal form').requestSubmit()`)         // and a form submitted around the button must not save either
      await new Promise((r) => setTimeout(r, 800))
      h.check(!h.calls("POST", /^\/api\/tunnels\/servers$/).length, "no server record was created")
      await h.clearIntercept()
      h.check((await h.api("GET", "/api/tunnels/servers")).body.items.length === before, "the server list is unchanged")
      await h.shot("servers-unreachable")
      await closeWithEscape()
      // RAS: three families, and the proxy family names its backend (Sanaei or Shahan)
      await h.goto("/ras", { settle: 1300 })
      h.mark()
      await h.click("[data-action=add]")
      await h.clickText("Proxy", "[role=tab], button")
      await h.waitFor("!!document.querySelector('[data-field=backend]')", { label: "the backend selector" })
      h.check((await h.eval("[...document.querySelector('[data-field=backend]').options].map((o) => o.textContent.trim()).join('|')")).includes("Sanaei") && (await h.eval("[...document.querySelector('[data-field=backend]').options].map((o) => o.textContent.trim()).join('|')")).includes("Shahan"), "the Proxy family offers Sanaei / 3x-ui and Shahan")
      const labelsOf = () => h.eval("[...document.querySelectorAll('.page label')].map((l) => l.innerText.trim().split('\\n')[0]).join('|')")
      const sanaeiLabels = await labelsOf()
      await h.fill("[data-field=backend]", "shahan")
      await new Promise((r) => setTimeout(r, 600))
      h.check((await h.eval("document.querySelector('[data-field=backend]').value")) === "shahan" && (await labelsOf()).length > 20, "choosing Shahan keeps the form in place with its fields (Shahan stays marked unverified in Settings)", await labelsOf())
      await h.eval(`(() => { const f = document.querySelector('[data-field=backend]').closest('form'); if (f) f.requestSubmit(); return 1 })()`)
      await new Promise((r) => setTimeout(r, 600))
      h.check(writes().length === 0, "submitting the empty proxy form sends nothing")
      await h.shot("ras-proxy-shahan")
      // the existing Sanaei panel form
      await h.goto("/sanaei", { settle: 1300 })
      h.mark()
      await h.click("[data-action=add-existing-panel]")
      await h.waitFor("!!document.querySelector('[data-form=connect]')", { label: "the connect form" })
      await h.eval(`document.querySelector('[data-form=connect] form').requestSubmit()`)
      await new Promise((r) => setTimeout(r, 700))
      h.check(writes().length === 0, "submitting the empty Sanaei connect form sends nothing")
      await h.setViewport(375, 800); await new Promise((r) => setTimeout(r, 400))
      h.check((await overflow(h)) <= 1, "the Sanaei connect form fits a phone")
      await h.setViewport(1440, 1000)
    },
  },
]
