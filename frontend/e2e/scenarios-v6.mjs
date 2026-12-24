// Scenarios for the second simplification round (2026-11-26): the service-family labels and their popups, the password column, zebra rows, and the compact edit dialog with ONE Save.
// Same disposable lab as the others. Where the lab has no Proxy / WireGuard customer, the search answer and the two read-only service-detail answers are replaced with SYNTHETIC ones
// (clearly marked, never a real key or link); everything else (passwords, edits, entitlements, permissions) is the real application code and the real lab backend.
const OWNER = ["owner", "owner-password"]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const GB = 1024 ** 3
const PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
const folded = (h, selector) => h.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); return !!el && el.tagName === "DETAILS" && !el.open })()`)
const cols = (h) => h.eval("[...document.querySelectorAll('[data-table=advanced-results] thead th')].map((th) => th.dataset.col).filter(Boolean)")
const fams = (h, user) => h.eval(`[...document.querySelectorAll('[data-row=${user}] [data-family]')].map((b) => b.textContent.trim())`)
const bg = (h, user) => h.eval(`getComputedStyle(document.querySelector('[data-row=${user}] td[data-col=username]')).backgroundColor`)
const lum = (css) => { const [r, g, b] = css.match(/\d+/g).map(Number); return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 }

async function search(h, term) {
  await h.goto("/customer-search", { settle: 1500 })
  if (await h.exists("[data-action=adv-clear]")) await h.click("[data-action=adv-clear]")
  await h.fill("[data-quick=username]", term)
  await h.click("[data-action=adv-search]")
  await h.waitFor("document.querySelectorAll('[data-table=advanced-results] tbody tr').length > 0", { label: "the results", timeout: 25000 })
}

export const scenarios = [
  {
    id: "U14-narrow-final", pkg: "U14", title: "Persian phone viewport keeps pages and controls within the desktop shell",
    async run(h) {
      await h.setViewport(375, 850)
      await h.signIn(...OWNER, { locale: "fa" })
      const fits = () => h.eval("document.documentElement.dir === 'rtl' && document.documentElement.scrollWidth <= innerWidth + 1")
      for (const route of ["/customer-search", "/users", "/groups", "/resellers", "/ras", "/nas", "/servers", "/sanaei", "/shahan", "/wireguard", "/telegram", "/reports", "/settings"]) {
        await h.goto(route, { settle: 800 })
        h.check(await fits(), route + " fits the viewport")
      }
      await search(h, "ali00")
      const selector = "[data-field=family-select]"
      h.check(await h.eval("document.querySelector('[data-field=family-select]').getBoundingClientRect().width > 0"), "the narrow search uses a compact family selector")
      await h.fill(selector, "classic_vpn")
      await h.waitFor("!!document.querySelector('.modal')", { label: "the Classic VPN popup" })
      h.check(await fits() && await h.exists("[data-action=modal-close]"), "the popup fits and can be closed")
      await h.click("[data-action=modal-close]")
      await h.goto("/ras", { settle: 800 })
      h.check(await h.eval("getComputedStyle(document.querySelector('[data-block=ras-list]')).overflowX === 'auto' && getComputedStyle(document.querySelector('.ras-table tr')).display === 'table-row'"), "RAS retains compact rows in a scrollable table")
      await h.setViewport(1440, 1000)
      await h.signIn("adminpw", "password")
      await h.goto("/settings?tab=account", { settle: 900 })
      await h.fill("[data-form=admin-password] input", "7")
      await h.click("[data-form=admin-password] button[type=submit]")
      await h.waitFor("!!document.querySelector('[data-form=admin-password] [role=status]')", { label: "the Admin password saved" })
      h.check(!(await h.signIn("adminpw", "password")), "the disposable administrator's old password is rejected")
      h.check(await h.signIn("adminpw", "7"), "the disposable administrator signs in with a one-digit password")
    },
  },
  {
    id: "U13-families-passwords-zebra", pkg: "U13", title: "Customer Search: the password column (direct, permission-scoped, memory only), three service-family labels with compact popups, and zebra rows",
    async run(h) {
      await h.setViewport(1440, 1100)
      await h.signIn(...OWNER)
      // the lab has only Classic customers: three rows get a different family set in the search answer, the two read-only service answers are synthetic
      const base = (await h.api("POST", "/api/customers/advanced/search", { conditions: [{ field: "username", op: "contains", value: "ali00" }], page_size: 10, columns: ["username", "isp", "group", "expires_at", "used_bytes", "protocols", "status", "password"] })).body
      const rows = base.items.map((row) => ({ ...row }))
      rows[0].protocols = ["sstp", "vless", "wireguard"]; rows[1].protocols = ["vless"]; rows[2].protocols = []
      const [one, two, three] = rows.map((row) => row.username)
      rows[2].password = null
      rows[2].password_state = "unavailable"
      const customer = { username: one, isp: "Hossein", group: "VIP" }
      let credCalls = 0, classicDetail = 0, reveals = 0
      const rules = (ttl) => [
        { path: /\/api\/customers\/advanced\/search$/, method: "POST", json: (request) => {
          const wanted = JSON.parse(request.postData).columns.includes("password")
          if (wanted) reveals++
          return { ...base, password_ttl_seconds: wanted ? ttl : undefined, items: wanted ? rows : rows.map(({ password, password_state, ...row }) => row) }
        } },
        { path: { test: (path) => /\/api\/customers\/credentials$/.test(path) && ++credCalls > 0 && false }, method: "POST" },
        { path: { test: (path) => /service-details\/classic_vpn$/.test(path) && ++classicDetail > 0 && false } },
        { path: /service-details\/proxy$/, json: { customer, username: one, items: [{ assignment_id: "as1", panel: "panel-1", protocol: "vless", link: "vless://SYNTHETIC-TEST-LINK#" + one, qr_png_base64: PNG, state: "ready", sync: "", reason: "" }], subscription_path: "/sub/SYNTHETIC-TEST", can: { download: true, password: false }, status: "ok" } },
        { path: /service-details\/wireguard$/, json: { customer, username: one, items: [{ peer_id: "pe1", group: "wg-lab", address: "10.200.0.9", enabled: true, status: "ok", reason: "", profiles: [{ name: "wg-1", state: "enabled", endpoint: "wg.lab.test:51820", config: "[Interface]\nAddress = 10.200.0.9/32\nPrivateKey = SYNTHETIC-NOT-A-KEY\n", qr_png_base64: PNG }] }], can: { download: true, password: false }, status: "ok" } },
      ]
      await h.intercept(rules(120))
      await search(h, "ali00")
      await h.waitFor("document.querySelectorAll('[data-pw=shown]').length > 3", { label: "the passwords in the table", timeout: 15000 })

      // ---- column order, right to left in Persian, left to right in English: username, password, ISP, group, expiry, traffic, service families, status
      h.check(JSON.stringify(await cols(h)) === JSON.stringify(["username", "password", "isp", "group", "expires_at", "used_bytes", "protocols", "status"]), "the default order is username, password, ISP, group, expiry, traffic usage, service families, status", JSON.stringify(await cols(h)))
      // ---- passwords straight in the table, no click per row; one request for the page; an unreadable one is "unavailable"
      h.check((await h.text(`[data-row=${one}] [data-pw=shown]`)).trim() === `${one}-pw`, "the password is shown directly in its column, unchanged")
      h.check(await h.exists(`[data-row=${three}] [data-pw=unavailable]`) && !(await h.exists(`[data-row=${three}] [data-pw=shown]`)), "a customer whose password cannot be read back shows Unavailable, nothing is invented")
      h.check(reveals === 1 && credCalls === 0, "one search response served the page without a credentials request or a prefetch")
      const stored = await h.eval("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage), location.href])")
      h.check(!stored.includes(`${one}-pw`), "no password is written to localStorage, sessionStorage or the address")
      // ---- three family labels, only the ones the customer has, never an engine name
      h.check(JSON.stringify(await fams(h, one)) === JSON.stringify(["Classic VPN", "Proxy", "WireGuard"]) && JSON.stringify(await fams(h, two)) === JSON.stringify(["Proxy"]) && !(await fams(h, three)).length, "each row shows only its own families: Classic VPN, Proxy, WireGuard")
      h.check(!(await h.eval("/SSTP|L2TP|OpenVPN|IKEv2|VLESS|VMess|Trojan|Shadowsocks/i.test([...document.querySelectorAll('[data-col=protocols]')].map((td) => td.innerText).join(' '))")), "no long protocol list is printed in the results")
      // ---- zebra: two quiet dark shades in turn, a clearly lighter hover row
      const a = await bg(h, one), b = await bg(h, two)
      h.check(a !== b && lum(a) < 0.12 && lum(b) < 0.12, "alternating rows use two different dark navy shades", `${a} / ${b}`)
      h.check(await h.eval("[...document.styleSheets].some((sheet) => { try { return [...sheet.cssRules].some((r) => r.selectorText && r.selectorText.includes('zebra') && r.selectorText.includes(':hover')) } catch { return false } })"), "a hovered row has its own, clearly lighter colour")
      await h.shot("families-passwords-zebra")

      // ---- Classic VPN popup: username and password only; no server request is made for it
      await h.click(`[data-row=${one}] [data-family=classic_vpn]`)
      await h.waitFor("!!document.querySelector('[data-dialog=family-classic]')", { label: "the Classic VPN popup" })
      await h.waitFor("!!document.querySelector('[data-field=fam-password]')", { label: "the password in the popup" })
      const classic = await h.text(".modal")
      h.check(classic.includes(one) && classic.includes(`${one}-pw`), "the Classic VPN popup shows the username and the password")
      h.check(!(await h.exists("[data-table=classic-servers]")) && !/server|port|host|route|\d+\.\d+\.\d+\.\d+/i.test(classic.replace(/Use this account to sign in to the Classic VPN\./, "")), "and no server address, host, port or routing detail", classic.slice(0, 200))
      h.check(classicDetail === 0, "the popup read no server list from the backend")
      await h.shot("family-classic-popup")
      await h.click(".modal [data-action=modal-close]")
      // ---- Proxy and WireGuard popups: the existing link, subscription, configuration, QR and copy / download actions
      await h.click(`[data-row=${one}] [data-family=proxy]`)
      await h.waitFor("!!document.querySelector('.modal [data-section=subscription]')", { label: "the Proxy popup" })
      h.check((await h.eval("document.querySelector('.modal [data-field=subscription]').value")).endsWith("/sub/SYNTHETIC-TEST") && (await h.eval("document.querySelector('.modal [data-field=link]').value")) === `vless://SYNTHETIC-TEST-LINK#${one}`, "the Proxy popup shows the subscription and the existing link")
      h.check(await h.exists(".modal [data-action=copy-link]") && await h.exists(".modal [data-action=copy-subscription]") && await h.exists(".modal [data-action=toggle-qr]") && !(await h.exists(".modal [data-step=popup-customer]")), "with copy and QR actions, in a compact popup")
      await h.click(".modal [data-action=modal-close]")
      await h.click(`[data-row=${one}] [data-family=wireguard]`)
      await h.waitFor("!!document.querySelector('.modal [data-field=config]')", { label: "the WireGuard popup" })
      h.check((await h.eval("document.querySelector('.modal [data-field=config]').value")).includes("[Interface]") && await h.exists(".modal [data-action=copy-config]") && await h.exists(".modal [data-action=download-conf]"), "the WireGuard popup shows the existing configuration with copy and download")
      await h.click(".modal [data-action=modal-close]")

      // ---- the column belongs to the administrator: hide it, it stays hidden after a reload; Restore defaults brings it back
      await h.click("[data-action=adv-columns]")
      h.check(await h.eval("document.querySelector('[data-column=password]').checked"), "the columns list offers Password, ticked by default")
      const before = credCalls
      await h.click("[data-column=password]")
      await h.waitFor("!document.querySelector('[data-col=password]')", { label: "the password column hidden" })
      h.check(!(await h.exists("[data-pw]")) && credCalls === before && (await h.eval("localStorage.getItem('ng-adv-pw:owner')")) === "off", "hiding it removes the passwords from the screen, asks the server for nothing, and remembers only the choice")
      await h.goto("/customer-search", { settle: 1500 })
      h.check(!(await h.exists("[data-col=password]")), "the choice survives a reload")
      await h.click("[data-action=adv-search]")
      await h.waitFor("document.querySelectorAll('[data-table=advanced-results] tbody tr').length > 0", { label: "the results again" })
      await h.click("[data-action=adv-columns]")
      await h.click("[data-action=columns-reset]")
      await h.waitFor("document.querySelectorAll('[data-pw=shown]').length > 3", { label: "the password column restored", timeout: 15000 })
      h.check(JSON.stringify(await cols(h)) === JSON.stringify(["username", "password", "isp", "group", "expires_at", "used_bytes", "protocols", "status"]), "Restore defaults returns to the documented order, with the password column")

      // ---- passwords are forgotten again: Hide, then Show; and the server's own time limit
      await h.click("[data-action=adv-hide-passwords]")
      h.check(!(await h.exists("[data-pw=shown]")) && (await h.count("[data-pw=hidden]")) > 3 && await h.exists("[data-action=adv-show-passwords]"), "Hide masks every password and offers Show again")
      await h.clearIntercept(); await h.intercept(rules(2))
      await h.click("[data-action=adv-show-passwords]")
      await h.waitFor("document.querySelectorAll('[data-pw=shown]').length > 3", { label: "shown again" })
      await h.waitFor("document.querySelectorAll('[data-pw=shown]').length === 0 && !!document.querySelector('[data-field=adv-pw-note]')", { label: "hidden again by the time limit", timeout: 9000 })
      h.check(await h.exists("[data-action=adv-show-passwords]") && /2 seconds/.test(await h.text("[data-field=adv-pw-note]")), "after the server's time limit the passwords are masked again and the page says so")
      await h.clearIntercept()

      // ---- RTL: the username column is to the right of the password column
      await h.signIn(...OWNER, { locale: "fa" })
      await search(h, "ali00")
      await h.waitFor("document.querySelectorAll('[data-pw=shown]').length > 3", { label: "the Persian table", timeout: 15000 })
      h.check(await h.eval("document.documentElement.dir === 'rtl' && document.querySelector('th[data-col=username]').getBoundingClientRect().left > document.querySelector('th[data-col=password]').getBoundingClientRect().left && document.querySelector('th[data-col=password]').getBoundingClientRect().left > document.querySelector('th[data-col=isp]').getBoundingClientRect().left"), "in Persian the order runs from the right: username, password, ISP")
      h.check(await h.eval("[...document.querySelectorAll('[data-family]')].every((b) => ['VPN کلاسیک', 'پروکسی', 'WireGuard'].includes(b.textContent.trim()))"), "the family labels read VPN کلاسیک, پروکسی, WireGuard")
      await h.shot("families-passwords-rtl")

      // ---- an administrator without the permission: the column is masked, nothing is requested, the backend refuses on its own
      let asked = 0
      await h.signIn("deskhos", "password")
      await h.intercept([{ path: { test: (path) => /\/api\/customers\/credentials$/.test(path) && ++asked > 0 && false }, method: "POST" }])
      await search(h, "ali00")
      h.check((await h.count("[data-pw=masked]")) > 0 && !(await h.exists("[data-pw=shown]")) && !(await h.eval("document.body.innerText.includes('-pw')")), "without the permission the password column is masked and shows nothing")
      h.check(asked === 0, "and the page never asks the server for passwords")
      await h.clearIntercept()
      const target = (await h.api("GET", "/api/customers?q=ali001&match=exact&page_size=1")).body.items[0]
      h.check((await h.api("POST", "/api/customers/credentials", { ids: [target.id] })).status === 403, "the backend itself refuses that administrator")
    },
  },
  {
    id: "U13-compact-edit-single-save", pkg: "U13", title: "The edit dialog is one compact form with ONE Save: password, ISP, group, expiry, quota, Multi-Login, three service switches and Enabled; Advanced is folded; a failed part never loses what was typed",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      await search(h, "ali004")
      // every write the page makes from now on is recorded (a non-GET fetch), so "nothing is written until Save" is measured, not assumed
      await h.eval("window.__writes = []; const f = window.fetch; window.fetch = (url, opts) => { if (((opts && opts.method) || 'GET') !== 'GET') window.__writes.push(String(url)); return f(url, opts) }; 1")
      await h.click("[data-quick-edit=ali004]")
      await h.waitFor("!!document.querySelector('.modal [data-field=traffic-mode]') && !!document.querySelector('.modal [data-family-toggle=classic_vpn]')", { label: "the compact edit dialog", timeout: 15000 })
      for (const field of ["edit-username", "edit-password", "edit-isp", "edit-group", "edit-expiry", "traffic-mode", "multilogin-mode", "edit-status"]) h.check(await h.exists(`.modal [data-field=${field}]`), `the main view has ${field}`)
      h.check((await h.count(".modal [data-family-toggle]")) === 3 && (await h.eval("document.querySelector('.modal [data-field=edit-username]').value")).trim() === "ali004", "the username and exactly the three service switches are shown")
      h.check((await h.count(".modal button.primary")) === 1 && (await h.count(".modal [data-action=save-account]")) === 1, "there is one primary Save, not several")
      h.check(await folded(h, ".modal [data-section=advanced]") && await h.eval("!!document.querySelector('.modal [data-section=advanced] [data-section=renew]') && !!document.querySelector('.modal [data-section=advanced] [data-section=protocols]')"), "renewal and the technical protocol details are inside a folded Advanced section")
      // the lab is shared with earlier scenarios (one of them lets this ISP offer every family), so the switches are compared with what the server says about THIS customer right now
      const truth = (await h.api("GET", `/api/business/customers/${(await h.api("GET", "/api/customers?q=ali004&match=exact&page_size=1")).body.items[0].id}/entitlements`)).body
      const shown = await h.eval("Object.fromEntries([...document.querySelectorAll('.modal [data-family-toggle]')].map((el) => [el.dataset.familyToggle, { on: el.checked, locked: el.disabled }]))")
      const want = Object.fromEntries(truth.services.filter((row) => ["classic_vpn", "proxy", "wireguard"].includes(row.id)).map((row) => [row.id, { on: !!row.entitled, locked: !truth.can_edit || (!row.entitled && !row.can_enable) }]))
      h.check(JSON.stringify(shown) === JSON.stringify(want) && shown.classic_vpn.on, "each switch shows the customer's real state; a family the server will not allow for this customer is locked", JSON.stringify({ shown, want }))
      await h.click(".modal [data-family-toggle=classic_vpn]")
      await h.click(".modal [data-family-toggle=classic_vpn]")
      const written = await h.eval("window.__writes.filter((url) => !/advanced\\/search|credentials$/.test(url))")
      h.check(written.length === 0, "opening the dialog and touching a switch writes nothing until Save", written.join(","))
      await h.shot("compact-edit")

      // ---- one Save for three kinds of change
      const id = (await h.api("GET", "/api/customers?q=ali004&match=exact&page_size=1")).body.items[0].id
      await h.fill(".modal [data-field=traffic-mode]", "limited")
      await h.fill(".modal [data-field=traffic-amount]", "5")
      await h.click(".modal [data-field=edit-status]")
      await h.fill(".modal [data-field=edit-password]", "7391")
      await h.click(".modal [data-action=save-account]")
      await h.waitFor("!!document.querySelector('.modal [data-testid=edit-done]')", { label: "the single Save", timeout: 15000 })
      const saved = (await h.api("GET", "/api/customers/" + id)).body
      const pass = (await h.api("POST", "/api/customers/credentials", { ids: [id] })).body.items[0]
      h.check(saved.quota_mode === "limited" && saved.customer_quota_bytes === 5 * GB && saved.status === "disabled" && pass.password === "7391", "quota, status and a four-digit password were all saved by the one Save", JSON.stringify({ q: saved.customer_quota_bytes, s: saved.status, p: pass.password }))
      h.check((await h.eval("document.querySelector('.modal [data-field=edit-password]').value")) === "", "the typed password is cleared from the form after it was saved")

      // ---- a part that fails keeps what was typed, the parts that worked are kept, and the page does not pretend to be atomic
      await h.clearIntercept()
      await h.intercept([{ path: /\/api\/customers\/[^/]+\/password$/, method: "POST", status: 400, json: { detail: "password_refused_by_test" } }])
      await h.fill(".modal [data-field=traffic-amount]", "6")
      await h.fill(".modal [data-field=edit-password]", "8842")
      await h.click(".modal [data-action=save-account]")
      await h.waitFor("!!document.querySelector('.modal [data-testid=edit-error]')", { label: "the partial result", timeout: 15000 })
      const message = await h.text(".modal [data-testid=edit-error]")
      h.check(/Saved: account details/.test(message) && /Not saved: password/.test(message) && /one by one/.test(message) && !(await h.exists(".modal [data-testid=edit-done]")), "the dialog says what was saved, what was not, and that the parts are saved one by one", message.slice(0, 220))
      h.check((await h.eval("document.querySelector('.modal [data-field=edit-password]').value")) === "8842", "the password that failed is still in the form")
      h.check((await h.api("GET", "/api/customers/" + id)).body.customer_quota_bytes === 6 * GB, "the quota part that worked is on the server")
      await h.clearIntercept()
      await h.click(".modal [data-action=save-account]")
      await h.waitFor("!!document.querySelector('.modal [data-testid=edit-done]')", { label: "the retry", timeout: 15000 })
      h.check((await h.api("POST", "/api/customers/credentials", { ids: [id] })).body.items[0].password === "8842", "saving again completes the part that failed")

      // ---- a service switch is an explicit change, applied only on Save, and reversible
      const override = async () => (await h.api("GET", `/api/business/customers/${id}/entitlements`)).body.services.find((s) => s.id === "classic_vpn").override
      h.check(await override() === "inherit", "before: Classic VPN follows the group")
      await h.click(".modal [data-family-toggle=classic_vpn]")
      h.check(await h.exists(".modal [data-testid=family-note]") && await override() === "inherit", "turning it off changes nothing on the server and explains what Save will do")
      await h.click(".modal [data-action=save-account]")
      await h.waitFor("!!document.querySelector('.modal [data-testid=edit-done]')", { label: "services saved", timeout: 15000 })
      h.check(await override() === "disabled" && !(await h.eval("document.querySelector('.modal [data-family-toggle=classic_vpn]').checked")), "after Save Classic VPN is off for this customer only")
      await h.click(".modal [data-family-toggle=classic_vpn]")
      await h.click(".modal [data-action=save-account]")
      await h.waitFor("!!document.querySelector('.modal [data-testid=edit-done]')", { label: "services restored", timeout: 15000 })
      h.check(await override() === "inherit", "switching it back returns the customer to the group's own setting")

      // ---- Advanced holds the rest
      await h.click(".modal [data-section=advanced] > summary")
      await h.waitFor("!!document.querySelector('.modal [data-table=vpn-services]')", { label: "the protocol details" })
      h.check(await h.exists(".modal [data-field=edit-renew-days]"), "Advanced offers renewal and the per-protocol table")
      await h.shot("compact-edit-advanced")
    },
  },
]
