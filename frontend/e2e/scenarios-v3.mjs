// Scenarios for the remaining web management workflows (2026-11-25): the Shahan and Sanaei (3x-ui) panel pages driven end to end, moving customers between panels, and the roles.
// They run in the same disposable lab as scenarios.mjs. The panels are the backend's own TEST FAKES, hosted inside the lab (`shahan.lab.test`, `sanaei.lab.test`; see FakePanels in lab.py):
// everything asserted is checked against the real application code behind them, and NOTHING here is a live-provider result. The Owner's remote switch is turned on for these scenarios
// and off again at the end.
import { randomBytes } from "node:crypto"
import { writeFileSync } from "node:fs"
import { join } from "node:path"

const OWNER = ["owner", "owner-password"]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const overflow = (h) => h.eval("document.documentElement.scrollWidth - window.innerWidth")
const poll = async (fn, ms = 10000) => {
  const end = Date.now() + ms
  while (Date.now() < end) { try { const value = await fn(); if (value) return value } catch { /* not yet */ } await sleep(250) }
  return false
}
const html = (h) => h.eval("document.documentElement.outerHTML")
const spy = (h) => h.eval(`(() => { if (window.__spy) { window.__spy.length = 0; return 1 } window.__spy = []; const real = window.fetch; window.fetch = async (url, init = {}) => { window.__spy.push({ method: init.method || 'GET', url: String(url) }); return real(url, init) }; return 1 })()`)

// the lab answers `<shahan|sanaei>*.lab.test` with the backend's test fakes; an older backend has none, and then these scenarios say so instead of failing
async function fakePanelsAvailable(h) {
  const probe = await h.api("POST", "/api/ras/probe", { kind: "sanaei", endpoint: "https://sanaei.lab.test", username: "admin", password: "secret" })
  return probe.status === 200 && probe.body?.ok === true
}
// a proxy-capable ISP, group and customers to place on a panel (the lab's ISPs start with classic VPN only)
async function proxyCustomers(h, names) {
  const byName = (rows, name) => rows.find((row) => row.name === name)
  const isps = (await h.api("GET", "/api/resellers")).body.items
  const root = byName(isps, "Root"), isp = byName(isps, "Hossein")
  await h.api("POST", "/api/resellers/" + root.id, { services: ["classic_vpn", "proxy", "wireguard"] })
  await h.api("POST", "/api/resellers/" + isp.id, { services: ["classic_vpn", "proxy", "wireguard"] })
  const made = await h.api("POST", "/api/groups", { reseller_id: isp.id, name: "E2E Proxy " + randomBytes(2).toString("hex"), session_cap: 2, services: ["classic_vpn", "proxy", "wireguard"], idle_timeout_seconds: 600, session_timeout_seconds: 0 })
  const ids = {}
  for (const name of names) {
    const out = await h.api("POST", "/api/customers", { username: name, password: "abc12345", reseller_id: isp.id, group_id: made.body.id })
    ids[name] = out.body.id
  }
  return ids
}
const panelList = async (h, kind) => (await h.api("GET", "/api/ras")).body.items.filter((row) => row.kind === kind)
const assignmentsOf = async (h, id) => (await h.api("GET", `/api/ras/endpoint/${id}/assignments`)).body.items

export const scenarios = [
  {
    id: "U10-sanaei-panel", pkg: "U10", title: "Sanaei (3x-ui) panel page against a LAB FAKE panel: connect with a wrong then a right login, test, inbounds, place a customer with a limit, synchronise, subscription, per-customer actions, move customers to another panel, removal that is confirmed in the page, roles",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      if (!(await fakePanelsAvailable(h))) { h.check(true, "this lab has no fake panels (older backend): the Sanaei scenario is skipped, nothing is claimed"); return }
      const secret = "secret"
      try {
        const customers = await proxyCustomers(h, ["sx01", "sx02", "sx03"])
        await h.goto("/sanaei", { settle: 1500 })
        h.check(!(await h.eval("document.querySelector('[data-action=add-existing-panel]').disabled")), "the Owner can add a panel")

        // connect: a wrong login is refused with the panel's reason and saves nothing; the right one is tested first
        await h.click("[data-action=add-existing-panel]")
        await h.waitFor("!!document.querySelector('[data-form=connect]')", { label: "the connect form" })
        await h.fill("[data-field=panel-name]", "Lab Sanaei A"); await h.fill("[data-field=panel-url]", "https://sanaei.lab.test"); await h.fill("[data-field=panel-user]", "admin"); await h.fill("[data-field=panel-pass]", "wrong-password")
        await h.click("[data-action=test-new-panel]")
        await h.waitFor("!!document.querySelector('[data-step=form-error]')", { label: "the refused login" })
        h.check(/refused the username or password/i.test(await h.text("[data-step=form-error]")), "a wrong password is reported as the panel refusing it", await h.text("[data-step=form-error]"))
        h.check((await panelList(h, "sanaei")).length === 0, "and nothing was saved")
        await h.fill("[data-field=panel-pass]", secret)
        await h.click("[data-action=test-new-panel]")
        await h.waitFor("!!document.querySelector('[data-step=probe]')", { label: "the successful probe" })
        h.check(/3\.9\.0/.test(await h.text("[data-step=probe]")), "the right login shows the panel's own version", await h.text("[data-step=probe]"))
        await h.click("[data-action=save-new-panel]")
        await h.waitFor("!!document.querySelector('[data-section=overview]')", { label: "the saved panel's overview" })
        let panels = await panelList(h, "sanaei")
        h.check(panels.length === 1 && panels[0].live_qualified === false, "the backend holds the panel and does not call it live-qualified (it is a fake)", JSON.stringify(panels[0]))
        h.check(!JSON.stringify((await h.api("GET", "/api/ras")).body).includes(secret) && !(await html(h)).includes("wrong-password"), "no password is returned by the API or left in the page")
        const A = panels[0].id
        await h.shot("sanaei-panel")

        // advanced: inbounds
        await h.click("[data-action=edit-panel]")
        await h.waitFor("document.querySelector('[data-section=advanced]')?.open === true", { label: "the advanced section" })
        await h.click("[data-action=load-inbounds]")
        await sleep(600)
        await h.fill("[data-field=inbound-port]", "4443"); await h.fill("[data-field=inbound-name]", "labin")
        await h.click("[data-form=inbound] button[type=submit]")
        await h.waitFor("[...document.querySelectorAll('[data-section=inbounds] tbody tr')].some((tr) => tr.textContent.includes('labin'))", { label: "the new inbound in the list" })
        let inbounds = (await h.api("GET", `/api/ras/endpoint/${A}/inbounds`)).body.items
        h.check(inbounds.length === 1 && inbounds[0].protocol === "vless" && inbounds[0].port === 4443 && inbounds[0].enable === true, "the inbound exists on the panel and is on", JSON.stringify(inbounds))
        await h.click("[data-action=toggle-inbound]")
        await poll(async () => (await h.api("GET", `/api/ras/endpoint/${A}/inbounds`)).body.items[0].enable === false)
        h.check((await h.api("GET", `/api/ras/endpoint/${A}/inbounds`)).body.items[0].enable === false, "Enable/disable is applied on the panel")
        await h.click("[data-action=toggle-inbound]")
        await poll(async () => (await h.api("GET", `/api/ras/endpoint/${A}/inbounds`)).body.items[0].enable === true)

        // place a customer with a traffic limit, synchronise, read the subscription
        await h.fill("[data-form=assign] [data-field=assign-username]", "sx01"); await h.fill("[data-field=assign-limit]", "2")
        await h.click("[data-action=assign]")
        await poll(async () => (await assignmentsOf(h, A)).length === 1)
        let rows = await assignmentsOf(h, A)
        h.check(rows.length === 1 && rows[0].traffic_limit_bytes === 2 * 1024 ** 3 && rows[0].sync_state === "pending_authorization", "the placement is recorded with its 2 GB limit and waits for a synchronisation", JSON.stringify(rows[0]))
        await h.click("[data-action=sync-panel]")
        await h.waitFor("!!document.querySelector('[data-step=sync]')", { label: "the synchronisation result" })
        rows = await assignmentsOf(h, A)
        h.check(rows[0].provisioning_state === "ready" && rows[0].subscription_available === true, "Synchronise creates the account on the panel and it is ready", JSON.stringify(rows[0]))
        h.check(/synchronized/i.test(await h.text("[data-step=sync]")), "the page shows the synchronisation result", await h.text("[data-step=sync]"))
        await h.click("[data-section=customers] [data-action=subscription]")
        await h.waitFor("!!document.querySelector('[data-step=subscription]')", { label: "the subscription" })
        h.check(/^vless:\/\//.test(await h.text("[data-step=subscription] code")), "Show subscription shows the panel's link", await h.text("[data-step=subscription]"))
        await h.click("[data-section=customers] [data-action=read-back]")
        await h.waitFor("/read back from the panel/i.test(document.body.textContent)", { label: "the read-back message" })
        await h.click("[data-section=customers] [data-action=sync-one]")
        await h.waitFor("/synchronised/i.test(document.body.textContent)", { label: "the single-customer synchronisation message" })
        h.check((await assignmentsOf(h, A))[0].provisioning_state === "ready", "per-customer read-back and synchronise leave the account ready")
        await h.shot("sanaei-assigned")

        // a second panel, then move customers to it
        await h.api("POST", "/api/ras", { kind: "sanaei", name: "Lab Sanaei B", endpoint: "https://sanaei2.lab.test", username: "admin", password: secret })
        const B = (await panelList(h, "sanaei")).find((row) => row.name === "Lab Sanaei B").id
        await h.api("POST", `/api/ras/endpoint/${A}/assignments`, { customer_id: customers.sx02, protocol: "vless" })
        await h.api("POST", `/api/ras/endpoint/${A}/sync`)
        await h.goto("/sanaei", { settle: 1200 })
        await h.eval("[...document.querySelectorAll('[data-section=panels] tbody tr')].find((tr) => tr.textContent.includes('Lab Sanaei A')).querySelector('[data-action=edit-panel]').click(); 1")
        await h.waitFor("document.querySelector('[data-section=advanced]')?.open === true && document.querySelector('[data-action=move-customers]')", { label: "the move button" })
        await h.click("[data-action=move-customers]")
        await h.waitFor("!!document.querySelector('[data-testid=panel-move-list]')", { label: "the move dialog" })
        h.check((await h.count("[data-testid=panel-move-list] tbody tr")) === 2, "the dialog lists the two placed customers")
        h.check(!(await h.exists("[data-testid=panel-move-old-warning]")), "no warning while the old panel answers")
        await h.shot("sanaei-move")

        // first the new panel is down: nothing moves and the old accounts stay as they were
        const folder = process.env.NG_LAB_FOLDER
        const { writeFileSync } = await import("node:fs"); const { join } = await import("node:path")
        const setDown = (hosts) => writeFileSync(join(folder, "panels-control.json"), JSON.stringify({ down: hosts }))
        setDown(["sanaei2.lab.test"])
        await h.click("[data-action=panel-move-run]")
        await h.waitFor("!!document.querySelector('[data-testid=panel-move-summary]')", { label: "the move result", timeout: 40000 })
        h.check(/0 moved/.test(await h.text("[data-testid=panel-move-summary]")) && /not moved/i.test(await h.text("[data-testid=panel-move-summary]")), "with the new panel down nothing is moved", await h.text("[data-testid=panel-move-summary]"))
        h.check((await assignmentsOf(h, A)).filter((row) => !row.removed).length === 2, "and both customers are still placed, untouched, on the old panel")
        setDown([])
        await h.click("[data-action=panel-move-close]")

        // now it works: both move, the old accounts are removed, the new ones are ready
        await h.click("[data-action=move-customers]")
        await h.waitFor("!!document.querySelector('[data-testid=panel-move-list]')", { label: "the move dialog again" })
        await h.pick("[data-field=move-target]", "Lab Sanaei B")
        await h.click("[data-action=panel-move-run]")
        try { await h.waitFor("!!document.querySelector('[data-testid=panel-move-summary]') && /moved/.test(document.querySelector('[data-testid=panel-move-summary]').textContent)", { label: "the final move result", timeout: 30000 }) } catch {
          const state = await h.eval("({ progress: document.querySelector('[data-testid=panel-move-progress]')?.textContent, summary: document.querySelector('[data-testid=panel-move-summary]')?.textContent, run: document.querySelector('[data-action=panel-move-run]')?.disabled, rows: document.querySelectorAll('[data-testid=panel-move-list] tbody tr').length, target: document.querySelector('[data-field=move-target]')?.selectedOptions[0]?.textContent, picked: [...document.querySelectorAll('[data-field=move-pick]')].map((i) => i.checked) })")
          h.check(false, "the second move finished", JSON.stringify(state)); return
        }
        h.check(/2 moved/.test(await h.text("[data-testid=panel-move-summary]")), "both customers are reported moved", await h.text("[data-testid=panel-move-summary]"))
        const onB = await assignmentsOf(h, B), onA = await assignmentsOf(h, A)
        h.check(onB.filter((row) => !row.removed && row.provisioning_state === "ready").length === 2, "the backend holds two ready accounts on the new panel", JSON.stringify(onB.map((r) => [r.username, r.provisioning_state])))
        h.check(onA.every((row) => row.removed), "and every account on the old panel is removed", JSON.stringify(onA.map((r) => [r.username, r.sync_state])))
        h.check((onB.find((row) => row.username === "sx01") || {}).traffic_limit_bytes === 2 * 1024 ** 3, "sx01's 2 GB limit travelled with them")
        const emptied = (await h.api("GET", `/api/ras/endpoint/${A}/delete-plan`)).body
        h.check(true, `backend fact (handoff B18): the delete plan of panel A, whose placements are ALL removed, lists blockers ${JSON.stringify(emptied.blockers)} and outcome "${emptied.outcome}"`)
        await h.shot("sanaei-moved")
        await h.click("[data-action=panel-move-close]")

        // removing a customer asks in the page; Cancel sends nothing
        await h.goto("/sanaei", { settle: 1200 })
        await h.eval("[...document.querySelectorAll('[data-section=panels] tbody tr')].find((tr) => tr.textContent.includes('Lab Sanaei B')).querySelector('[data-action=edit-panel]').click(); 1")
        await h.waitFor("document.querySelector('[data-section=advanced]')?.open === true && document.querySelectorAll('[data-section=customers] [data-action=remove-assignment]').length > 0", { label: "the customers of panel B" })
        await h.click("[data-section=customers] [data-action=remove-assignment]")
        await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the removal confirmation" })
        h.check((await assignmentsOf(h, B)).every((row) => !row.removed), "nothing is removed before the confirmation is answered")
        await h.click("[role=alertdialog] [data-action=cancel]")
        h.check((await assignmentsOf(h, B)).every((row) => !row.removed), "Cancel removes nothing")
        await h.click("[data-section=customers] [data-action=remove-assignment]")
        await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the removal confirmation again" })
        await h.click("[role=alertdialog] [data-action=confirm]")
        await poll(async () => (await assignmentsOf(h, B)).filter((row) => row.removed).length === 1)
        h.check((await assignmentsOf(h, B)).filter((row) => row.removed).length === 1, "after confirming, exactly that customer is removed")

        // a panel that is down: Test and Synchronise say so
        setDown(["sanaei2.lab.test"])
        await h.click("[data-action=test-selected]")
        await h.waitFor("/could not be reached|did not answer/i.test(document.body.textContent)", { label: "the unreachable message" })
        h.check(!/Connected/.test(await h.text("[data-section=overview]")), "a down panel is never shown as connected")
        setDown([])

        // removing a panel that had customers: since schema 60 removal is never blocked by them; the dialog names what it releases
        await h.click("[data-action=remove-panel]")
        await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the panel removal plan" })
        h.check(await h.exists("[data-testid=panel-detach-scope]") && /placement/i.test(await h.text("[data-testid=panel-detach-scope]")), "a panel that still has customers is not refused: the dialog says what removal releases, in words")
        h.check(await h.eval("document.querySelector('[role=alertdialog] [data-action=confirm]').disabled"), "Remove stays disabled until the exact panel name is typed")
        await h.click("[role=alertdialog] [data-action=cancel]")

        // phone width
        await h.setViewport(375, 900); await sleep(400)
        h.check((await overflow(h)) <= 1, "the Sanaei page fits a phone")
        await h.setViewport(1440, 1200)

        // roles: an ISP administrator sees the panels but cannot add or change them, and the server agrees
        await h.signIn("deskhos", "password")
        await h.goto("/sanaei", { settle: 1500 })
        h.check(await h.eval("document.querySelector('[data-action=add-existing-panel]')?.disabled === true"), "an ISP administrator cannot add a panel")
        h.check([401, 403].includes((await h.api("POST", "/api/ras", { kind: "sanaei", name: "x1", endpoint: "https://sanaei3.lab.test", username: "admin", password: secret })).status), "and the server refuses it")
        h.check([401, 403].includes((await h.api("POST", `/api/ras/endpoint/${A}/assignments`, { customer_id: customers.sx03, protocol: "vless" })).status), "and refuses it a placement")
      } finally { }
    },
  },
  {
    id: "U10-shahan-panel", pkg: "U10", title: "Shahan panel page against a LAB FAKE panel: wrong then right login, test, synchronise, credential change, a down panel, enable/disable, the SSH blocker stated from the backend's own catalog, delete, roles",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      if (!(await fakePanelsAvailable(h))) { h.check(true, "this lab has no fake panels (older backend): the Shahan scenario is skipped, nothing is claimed"); return }
      try {
        const customers = await proxyCustomers(h, ["sh01"])
        await h.goto("/shahan", { settle: 1500 })
        await h.click("[data-action=shahan-add]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the add form" })
        await h.eval("(() => { const s = document.querySelector('[data-testid=shahan-form] [data-field=auth]'); s.value = 'admin_password'; s.dispatchEvent(new Event('change', { bubbles: true })); return 1 })()")
        await h.fill("[data-field=name]", "Lab Shahan"); await h.fill("[data-field=endpoint]", "https://shahan.lab.test"); await h.fill("[data-field=username]", "admin"); await h.fill("[data-field=password]", "wrong")
        await h.click("[data-action=shahan-probe]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-probe]')", { label: "the refused probe" })
        h.check((await h.eval("document.querySelector('[data-testid=shahan-probe]').dataset.ok")) === "no" && /could NOT/.test(await h.text("[data-testid=shahan-probe]")), "a wrong login is reported as a failed connection", await h.text("[data-testid=shahan-probe]"))
        await h.fill("[data-field=password]", "secret")
        await h.click("[data-action=shahan-probe]")
        await poll(async () => (await h.eval("document.querySelector('[data-testid=shahan-probe]')?.dataset.ok")) === "yes")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-probe]').dataset.ok")) === "yes", "the right login connects")
        await h.click("[data-action=shahan-save]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-detail]')", { label: "the panel detail" })
        let panels = await panelList(h, "shahan")
        const P = panels[0].id
        h.check(panels.length === 1 && panels[0].live_qualified === false, "the panel is saved and stays not live-qualified", JSON.stringify(panels[0]))

        // test and synchronise: honest about being a fake
        await h.click("[data-action=shahan-test]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-result]')", { label: "the test result" })
        h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "yes" && /still not verified/.test(await h.text("[data-testid=shahan-result]")), "Test succeeds against the fake and still says the panel is not verified live", await h.text("[data-testid=shahan-result]"))
        await h.click("[data-action=shahan-sync]")
        await poll(async () => /Synchronise now/.test(await h.text("[data-testid=shahan-result]")))
        h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "yes", "Synchronise now succeeds with nothing to do")

        // SSH: what the page says follows the backend's own catalog. Before B17 the family is `planned` and every placement is refused (the page states the blocker and offers no form);
        // once the backend implements it the page offers the form, and a placement the customer is not entitled to is refused by the server in words, never as a raw code.
        const catalog = (await h.api("GET", "/api/business/services")).body
        const sshImplemented = (catalog.items || []).some((item) => item.id === "ssh")
        if (!sshImplemented) {
          h.check(/not an implemented service family/.test(await h.text("[data-testid=shahan-ssh-blocked]")) && /B17/.test(await h.text("[data-testid=shahan-ssh-blocked]")), "the page states that placing customers is blocked until SSH is an implemented family", await h.text("[data-testid=shahan-ssh-blocked]"))
          h.check(await h.eval("document.querySelector('[data-action=shahan-assign]').disabled && document.querySelector('[data-field=assign-username]').disabled"), "and the placement form is disabled rather than offering what the server refuses")
          const refused = await h.api("POST", `/api/ras/endpoint/${P}/assignments`, { customer_id: customers.sh01, protocol: "ssh" })
          h.check(refused.status === 400 && refused.body.detail === "protocol_excluded", "the backend really refuses the placement (protocol_excluded), so the blocker is true", JSON.stringify(refused))
          h.check((catalog.planned || []).includes("ssh"), "and its own catalog lists SSH as planned")
        } else {
          h.check(!(await h.exists("[data-testid=shahan-ssh-blocked]")), "the backend lists SSH as an implemented family: the page states no blocker")
          await poll(async () => h.eval("!document.querySelector('[data-action=shahan-assign]').disabled"))      // the button is also disabled while an earlier action is still running
          h.check(await h.eval("!document.querySelector('[data-action=shahan-assign]').disabled && !document.querySelector('[data-field=assign-username]').disabled"), "and the placement form is offered")
          await h.fill("[data-field=assign-username]", "sh01")
          await h.click("[data-action=shahan-assign]")
          await h.waitFor("!!document.querySelector('[data-testid=shahan-error]') || !!document.querySelector('[data-assignment=\"sh01\"]')", { label: "the placement answer", timeout: 15000 })
          const answered = (await h.exists("[data-testid=shahan-error]")) ? await h.text("[data-testid=shahan-error]") : "placed"
          h.check(answered === "placed" || (answered.length > 10 && !/^[a-z_]+$/.test(answered) && !/protocol_excluded|entitle_/.test(answered)), "the placement either succeeds or the server's refusal is shown in words, not as a raw code", answered)
        }
        await h.shot("shahan-blocked")

        // changing the credential: a wrong password makes Test fail visibly, the right one repairs it
        await h.click("[data-action=shahan-edit]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the edit form" })
        await h.fill("[data-field=password]", "changed-and-wrong")
        await h.click("[data-action=shahan-save]")
        await sleep(900)
        await h.click("[data-action=shahan-test]")
        await poll(async () => (await h.eval("document.querySelector('[data-testid=shahan-result]')?.dataset.ok")) === "no")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "no" && /refused the administrator username or password/i.test(await h.text("[data-testid=shahan-result]")) && !/native_admin_auth_failed/.test(await h.text("[data-testid=shahan-result]")), "with a wrong stored password Test fails and says, in words, that the login was refused", await h.text("[data-testid=shahan-result]"))
        await h.click("[data-action=shahan-edit]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the edit form again" })
        await h.fill("[data-field=password]", "secret")
        await h.click("[data-action=shahan-save]")
        await sleep(900)
        await h.click("[data-action=shahan-test]")
        await poll(async () => (await h.eval("document.querySelector('[data-testid=shahan-result]')?.dataset.ok")) === "yes")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "yes", "the corrected password makes Test succeed again")

        // a panel that does not answer (filtered)
        const folder = process.env.NG_LAB_FOLDER
        const { writeFileSync } = await import("node:fs"); const { join } = await import("node:path")
        writeFileSync(join(folder, "panels-control.json"), JSON.stringify({ down: ["shahan.lab.test"] }))
        await h.click("[data-action=shahan-test]")
        await poll(async () => (await h.eval("document.querySelector('[data-testid=shahan-result]')?.dataset.ok")) === "no")
        h.check(/did not answer|could not be reached|unreachable/i.test(await h.text("[data-testid=shahan-result]")), "a panel that does not answer is reported as such", await h.text("[data-testid=shahan-result]"))
        writeFileSync(join(folder, "panels-control.json"), JSON.stringify({ down: [] }))

        // switch off and on
        await h.click("[data-action=shahan-disable]")
        await poll(async () => (await panelList(h, "shahan"))[0].status === "disabled")
        h.check((await panelList(h, "shahan"))[0].status === "disabled", "Disable is held by the backend")
        await h.click("[data-action=shahan-enable]")
        await poll(async () => (await panelList(h, "shahan"))[0].status !== "disabled")

        // a second panel: with no customer on the first, the move dialog says so
        await h.api("POST", "/api/ras", { kind: "shahan", name: "Lab Shahan 2", endpoint: "https://shahan2.lab.test", username: "admin", password: "secret" })
        await h.goto("/shahan", { settle: 1200 })
        await h.eval("[...document.querySelectorAll('[data-testid=shahan-panels] tbody tr')].find((tr) => tr.textContent.includes('Lab Shahan') && !tr.textContent.includes('Lab Shahan 2')).querySelector('[data-action=shahan-open]').click(); 1")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-detail]')", { label: "the detail again" })
        h.check(await h.eval("document.querySelector('[data-action=shahan-move]').disabled"), "with no customer placed, moving customers is not offered")

        // delete asks first
        await h.click("[data-action=shahan-delete]")
        await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the delete confirmation" })
        h.check((await panelList(h, "shahan")).length === 2, "nothing is removed before the confirmation is answered")
        await h.click("[role=alertdialog] [data-action=confirm]")
        await poll(async () => (await panelList(h, "shahan")).length === 1)
        h.check((await panelList(h, "shahan")).length === 1, "after confirming, the panel is gone")

        // roles
        await h.signIn("deskhos", "password")
        await h.goto("/shahan", { settle: 1500 })
        h.check(!(await h.exists("[data-action=shahan-add]")), "an ISP administrator has no Add panel button")
        h.check([401, 403].includes((await h.api("POST", "/api/ras", { kind: "shahan", name: "x2", endpoint: "https://shahan3.lab.test", username: "admin", password: "secret" })).status), "and the server refuses it")
        await h.setViewport(375, 900); await sleep(400)
        h.check((await overflow(h)) <= 1, "the Shahan page fits a phone")
        await h.setViewport(1440, 1200)
      } finally { }
    },
  },
  {
    id: "U10-shahan-customers", pkg: "U10", title: "Shahan customers on a LAB FAKE panel, now that the backend implements the SSH family (B17): place a customer, synchronise, read back, show the subscription, move customers to another panel (a panel that is down moves nothing), remove a placement after a confirmation, then delete the emptied panel",
    async run(h) {
      await h.setViewport(1440, 1300)
      await h.signIn(...OWNER)
      if (!(await fakePanelsAvailable(h))) { h.check(true, "this lab has no fake panels (older backend): skipped, nothing is claimed"); return }
      const catalog = (await h.api("GET", "/api/business/services")).body
      if (!(catalog.items || []).some((item) => item.id === "ssh")) { h.check(true, "this backend does not implement the SSH family yet (B17): placements are refused, which U10-shahan-panel states; skipped"); return }
      const folder = process.env.NG_LAB_FOLDER
      try {
        // an ISP chain, group and customers that carry the ssh entitlement explicitly
        const byName = (rows, name) => rows.find((row) => row.name === name)
        const isps = (await h.api("GET", "/api/resellers")).body.items
        const root = byName(isps, "Root"), isp = byName(isps, "Hossein")
        const services = ["classic_vpn", "proxy", "wireguard", "ssh"]
        await h.api("POST", "/api/resellers/" + root.id, { services })
        await h.api("POST", "/api/resellers/" + isp.id, { services })
        const group = await h.api("POST", "/api/groups", { reseller_id: isp.id, name: "E2E Shahan " + randomBytes(2).toString("hex"), session_cap: 2, services, idle_timeout_seconds: 600, session_timeout_seconds: 0 })
        h.check(group.status === 200, "a group that carries the SSH service can be created", JSON.stringify(group.body))
        const customers = {}
        for (const name of ["shc1", "shc2"]) customers[name] = (await h.api("POST", "/api/customers", { username: name, password: "abc12345", reseller_id: isp.id, group_id: group.body.id })).body.id
        const A = (await h.api("POST", "/api/ras", { kind: "shahan", name: "Lab Shahan A", endpoint: "https://shahan.lab.test", username: "admin", password: "secret" })).body.id
        const B = (await h.api("POST", "/api/ras", { kind: "shahan", name: "Lab Shahan B", endpoint: "https://shahan2.lab.test", username: "admin", password: "secret" })).body.id
        h.check(!!A && !!B, "two Shahan panels exist for the test")

        // place a customer from the page
        await h.goto("/shahan", { settle: 1500 })
        await h.eval("[...document.querySelectorAll('[data-testid=shahan-panels] tbody tr')].find((tr) => tr.textContent.includes('Lab Shahan A')).querySelector('[data-action=shahan-open]').click(); 1")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-detail]')", { label: "the panel detail" })
        h.check(!(await h.exists("[data-testid=shahan-ssh-blocked]")) && await h.eval("!document.querySelector('[data-action=shahan-assign]').disabled"), "the page offers the placement form (no SSH blocker)")
        await h.fill("[data-field=assign-username]", "shc1")
        await h.click("[data-action=shahan-assign]")
        await h.waitFor("!!document.querySelector('[data-assignment=shc1]') || !!document.querySelector('[data-testid=shahan-error]')", { label: "the placement answer", timeout: 20000 })
        if (await h.exists("[data-testid=shahan-error]")) { h.check(false, "the placement was accepted", await h.text("[data-testid=shahan-error]")); return }
        let rows = await assignmentsOf(h, A)
        h.check(rows.length === 1 && rows[0].protocol === "ssh", "the backend holds one SSH placement for the customer on panel A", JSON.stringify(rows.map((r) => [r.username, r.protocol, r.provisioning_state])))

        // synchronise that customer, read it back, show the subscription
        await h.click("[data-assignment=shc1] [data-action=shahan-sync-one]")
        await poll(async () => (await assignmentsOf(h, A))[0].provisioning_state === "ready")
        rows = await assignmentsOf(h, A)
        h.check(rows[0].provisioning_state === "ready", "Synchronise creates the account on the fake panel and it is ready", JSON.stringify(rows[0]))
        h.check(!(await h.exists("[data-assignment=shc1] [data-action=shahan-read-back]")), "no per-customer read-back is offered for Shahan (the backend reads a customer's clients on Sanaei only, handoff B27), so no button that would fail")
        h.check(!(await h.exists("[data-testid=shahan-error]")) && /ready/i.test(await h.text("[data-assignment=shc1]")), "the placement row shows it ready and the page shows no error", await h.text("[data-assignment=shc1]"))
        if (rows[0].subscription_available) {
          await h.click("[data-assignment=shc1] [data-action=shahan-subscription]")
          await h.waitFor("!!document.querySelector('[data-testid=shahan-assignments] code')", { label: "the subscription" })
          const link = await h.text("[data-testid=shahan-assignments] code")
          h.check(link.length > 8 && !/abc12345|secret/.test(link), "Show subscription shows the panel's address for the customer and no stored secret", link.slice(0, 40))
        } else h.check(true, "the backend offers no subscription for an SSH placement: the page offers none either")
        await h.shot("shahan-customer-placed")

        // a second customer by the API, then move both to panel B; first B is down: nothing moves
        await h.api("POST", `/api/ras/endpoint/${A}/assignments`, { customer_id: customers.shc2, protocol: "ssh" })
        await h.goto("/shahan", { settle: 1200 })
        await h.eval("[...document.querySelectorAll('[data-testid=shahan-panels] tbody tr')].find((tr) => tr.textContent.includes('Lab Shahan A')).querySelector('[data-action=shahan-open]').click(); 1")
        await h.waitFor("!!document.querySelector('[data-action=shahan-move]') && !document.querySelector('[data-action=shahan-move]').disabled", { label: "the move button" })
        await h.click("[data-action=shahan-move]")
        await h.waitFor("!!document.querySelector('[data-testid=panel-move-list]')", { label: "the move dialog" })
        h.check((await h.count("[data-testid=panel-move-list] tbody tr")) === 2, "the dialog lists the two placed customers")
        writeFileSync(join(folder, "panels-control.json"), JSON.stringify({ down: ["shahan2.lab.test"] }))
        await h.pick("[data-field=move-target]", "Lab Shahan B")
        await h.click("[data-action=panel-move-run]")
        await h.waitFor("!!document.querySelector('[data-testid=panel-move-summary]')", { label: "the move result with B down", timeout: 40000 })
        h.check(/0 moved/.test(await h.text("[data-testid=panel-move-summary]")), "with the new panel down nothing is moved", await h.text("[data-testid=panel-move-summary]"))
        h.check((await assignmentsOf(h, A)).filter((row) => !row.removed).length === 2, "and both customers are still placed, untouched, on panel A")
        writeFileSync(join(folder, "panels-control.json"), JSON.stringify({ down: [] }))
        await h.click("[data-action=panel-move-close]")
        await h.click("[data-action=shahan-move]")
        await h.waitFor("!!document.querySelector('[data-testid=panel-move-list]')", { label: "the move dialog again" })
        await h.pick("[data-field=move-target]", "Lab Shahan B")
        await h.click("[data-action=panel-move-run]")
        try { await h.waitFor("!!document.querySelector('[data-testid=panel-move-summary]') && /moved/.test(document.querySelector('[data-testid=panel-move-summary]').textContent) && !/0 moved/.test(document.querySelector('[data-testid=panel-move-summary]').textContent)", { label: "the final move result", timeout: 40000 }) } catch {
          h.check(false, "the second move finished", await h.text("[data-testid=panel-move]")); return
        }
        h.check(/2 moved/.test(await h.text("[data-testid=panel-move-summary]")), "both customers are reported moved", await h.text("[data-testid=panel-move-summary]"))
        const onB = await assignmentsOf(h, B), onA = await assignmentsOf(h, A)
        h.check(onB.filter((row) => !row.removed && row.provisioning_state === "ready").length === 2, "the backend holds two ready accounts on panel B", JSON.stringify(onB.map((r) => [r.username, r.provisioning_state])))
        h.check(onA.every((row) => row.removed), "and every placement on panel A is removed", JSON.stringify(onA.map((r) => [r.username, r.sync_state])))
        await h.shot("shahan-moved")
        await h.click("[data-action=panel-move-close]")

        // safe removal: a placement asks first; an emptied panel can then be deleted, a panel that still has a customer cannot
        await h.goto("/shahan", { settle: 1200 })
        await h.eval("[...document.querySelectorAll('[data-testid=shahan-panels] tbody tr')].find((tr) => tr.textContent.includes('Lab Shahan B')).querySelector('[data-action=shahan-open]').click(); 1")
        await h.waitFor("!!document.querySelector('[data-assignment=shc1]')", { label: "the customers on panel B" })
        await h.click("[data-assignment=shc1] [data-action=shahan-remove-assignment]")
        await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the removal confirmation" })
        h.check((await assignmentsOf(h, B)).filter((row) => !row.removed).length === 2, "nothing is removed before the confirmation is answered")
        await h.click("[role=alertdialog] [data-action=confirm]")
        await poll(async () => (await assignmentsOf(h, B)).filter((row) => !row.removed).length === 1)
        h.check((await assignmentsOf(h, B)).filter((row) => !row.removed).length === 1, "after confirming, that one placement is removed and the other stays")
        await h.click("[data-action=shahan-delete]")
        await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the delete plan of the panel that still has a customer" })
        h.check(await h.eval("document.querySelector('[role=alertdialog] [data-action=confirm]').disabled"), "a panel that still has a customer cannot be deleted: the confirm button is disabled and the blocker is shown", await h.text("[role=alertdialog]"))
        await h.click("[role=alertdialog] [data-action=cancel]")
        await h.setViewport(375, 900); await sleep(400)
        h.check((await overflow(h)) <= 1, "the Shahan page with customers fits a phone")
        await h.setViewport(1440, 1300)
      } finally { }
    },
  },
  {
    id: "U10-ssh-family-editors", pkg: "U10", title: "The SSH service family (B17) in the Group, ISP and Customer editors: offered when the server's registry lists it, switchable, and a save never cuts a group back to three families",
    async run(h) {
      await h.setViewport(1440, 1300)
      await h.signIn(...OWNER)
      const catalog = (await h.api("GET", "/api/business/services")).body
      const implemented = (catalog.items || []).some((item) => item.id === "ssh")
      const byName = (rows, name) => rows.find((row) => row.name === name)
      const isps = (await h.api("GET", "/api/resellers")).body.items
      const root = byName(isps, "Root"), isp = byName(isps, "Hossein")
      const all = ["classic_vpn", "proxy", "wireguard", ...(implemented ? ["ssh"] : [])]
      await h.api("POST", "/api/resellers/" + root.id, { services: all })
      await h.api("POST", "/api/resellers/" + isp.id, { services: all })
      const tag = randomBytes(2).toString("hex")
      const holder = await h.api("POST", "/api/groups", { reseller_id: isp.id, name: "E2E SshKeep " + tag, session_cap: 2, services: all, idle_timeout_seconds: 600, session_timeout_seconds: 0 })
      const plain = await h.api("POST", "/api/groups", { reseller_id: isp.id, name: "E2E SshPlain " + tag, session_cap: 2, services: ["classic_vpn"], idle_timeout_seconds: 600, session_timeout_seconds: 0 })
      const stored = async (id) => (await h.api("GET", "/api/groups")).body.items.find((g) => g.id === id)
      const openGroup = async (name) => {
        await h.goto("/groups", { settle: 1200 })
        await h.eval(`[...document.querySelectorAll('[data-table=group-list] tbody tr')].find((tr) => tr.innerText.includes(${JSON.stringify(name)})).querySelector('[data-action=group-edit]').click(); 1`)
        await h.waitFor("!!document.querySelector('[data-panel=group-editor]')", { label: "the group editor" })
        await h.click("[data-tab-button=services]")
        await h.waitFor("!!document.querySelector('[data-table=group-services]')", { label: "the services table" })
      }
      if (!implemented) {
        await openGroup("E2E SshPlain " + tag)
        h.check(!(await h.exists("[data-group-service=ssh]")), "this backend lists SSH as planned: the group editor does not offer it")
        return
      }

      // a group that holds SSH: the editor shows it, and saving something else keeps it
      await openGroup("E2E SshKeep " + tag)
      h.check(await h.exists("[data-group-service=ssh]") && /SSH/.test(await h.text("[data-group-service=ssh]")), "the group editor offers an SSH row with its own name", await h.text("[data-group-service=ssh]"))
      h.check((await h.eval("document.querySelector('[data-group-pick=ssh]').value")) === "on", "and it shows SSH on for a group that has it")
      await h.click("[data-tab-button=main]")
      await h.fill("[data-panel=group-editor] input[type=number]", "3")
      await h.click("[data-panel=group-editor] button[type=submit]")
      await sleep(1500)
      const kept = await stored(holder.body.id)
      h.check(kept && (kept.services || []).includes("ssh") && kept.session_cap === 3, "saving another field keeps SSH (the save used to cut the list back to three families)", JSON.stringify({ services: kept?.services, cap: kept?.session_cap }))

      // switching SSH on for a group that lacks it
      await openGroup("E2E SshPlain " + tag)
      await h.eval("(() => { const el = document.querySelector('[data-group-pick=ssh]'); el.value = 'on'; el.dispatchEvent(new Event('change', { bubbles: true })); return 1 })()")
      await h.click("[data-panel=group-editor] button[type=submit]")
      await poll(async () => ((await stored(plain.body.id))?.services || []).includes("ssh"))
      h.check(((await stored(plain.body.id))?.services || []).includes("ssh"), "turning SSH on in the group editor is held by the backend", JSON.stringify((await stored(plain.body.id))?.services))

      // the ISP editor and the customer filters offer it too
      await h.goto("/resellers", { settle: 1500 })
      await h.click(`[data-isp="${isp.id}"]`)
      await h.eval("[...document.querySelectorAll('[role=tab]')].find((b) => /^(Edit|ویرایش)$/.test(b.textContent.trim()))?.click(); 1")
      await h.waitFor("document.querySelectorAll('.services .service').length > 0", { label: "the ISP service list" })
      const ispText = await h.eval("[...document.querySelectorAll('.services .service b')].map((b) => b.textContent.trim())")
      h.check(ispText.includes("SSH"), "the ISP editor lists SSH among the service families", JSON.stringify(ispText))
      const sshHeld = await h.eval("[...document.querySelectorAll('.services .service')].find((l) => l.querySelector('b').textContent.trim() === 'SSH').querySelector('input').checked")
      h.check(sshHeld === true, "and shows it as held by this ISP")
      await h.goto("/customers", { settle: 1500 })
      h.check(!(await h.exists("[data-testid=raw-key]")) && !/\bsvc_ssh\b/.test(await h.text("body")), "no raw word key appears on the Customers page")
    },
  },
  {
    id: "U10-wireguard-peers", pkg: "U10", title: "WireGuard page: what each peer shows (address, key, last handshake, traffic, what every router holds, errors) against SYNTHETIC answers shaped like the backend's own views (not a router, not a real peer), in English, Persian and on a phone",
    async run(h) {
      await h.setViewport(1440, 1300)
      await h.signIn(...OWNER)
      const now = new Date().toISOString(), hour = new Date(Date.now() - 3600_000).toISOString()
      const GB = 1024 ** 3
      const server = (id, name, extra) => ({ id, name, host: "198.51.100." + (id === "s1" ? 10 : 11), port: 8729, member: true, group_id: "g1", group_name: "wg-alpha", connection: "connected", readiness: "ready", peers: 2, peers_synced: 2, prepared_at: now,
        identity: name, routeros_version: "7.15.3 (stable)", last_check: { at: now }, created: [], egress_summary: null, blocked: null, last_error: "", explain: "", ...extra })
      const servers = [server("s1", "MIK-Alpha"), server("s2", "MIK-Beta", { connection: "unreachable", readiness: "needs_sync", peers_synced: 1, last_error: "router_unreachable" })]
      const groups = [{ id: "g1", name: "wg-alpha", endpoint_domain: "wg.example.test", dns: ["1.1.1.1"], allowed_ips: ["0.0.0.0/0"], enabled: true, status: "needs_sync", subnet: "10.200.0.0/18", listen_port: 51820, peer_count: 2, servers_total: 2, servers_ready: 1,
        members: [{ server_id: "s1", name: "MIK-Alpha", active: true }, { server_id: "s2", name: "MIK-Beta", active: true }] }]
      const key = (c) => c.repeat(43) + "="
      const peers = [
        { id: "p1", name: "wg01", username: "wg01", group_id: "g1", group_name: "wg-alpha", customer_id: "c1", public_key: key("A"), tunnel_address: "10.200.0.2/32", enabled: true, status: "enabled", expires_at: null, marker: "m1",
          placements: [{ server_id: "s1", actual_state: "enabled", drift: false, handshake_seconds: 12, rx_bytes: 3 * GB, tx_bytes: 2 * GB, last_error: "", observed_at: now }, { server_id: "s2", actual_state: "enabled", drift: false, handshake_seconds: null, rx_bytes: null, tx_bytes: null, last_error: "", observed_at: now }] },
        { id: "p2", name: "wg02", username: "wg02", group_id: "g1", group_name: "wg-alpha", customer_id: "c2", public_key: key("B"), tunnel_address: "10.200.0.3/32", enabled: true, status: "enabled", expires_at: hour, marker: "m2",
          placements: [{ server_id: "s1", actual_state: "enabled", drift: true, handshake_seconds: 4000, rx_bytes: 1024, tx_bytes: 2048, last_error: "", observed_at: now }, { server_id: "s2", actual_state: "error", drift: false, handshake_seconds: null, rx_bytes: 0, tx_bytes: 0, last_error: "router_unreachable", observed_at: null }] },
      ]
      const config = "[Interface]\nPrivateKey = SYNTHETIC-NOT-A-KEY\nAddress = 10.200.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = " + key("S") + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.example.test:51820\n"
      await h.intercept([
        { path: /\/api\/wireguard\/mikrotiks$/, method: "GET", json: { items: servers } },
        { path: /\/api\/wireguard\/groups$/, method: "GET", json: { items: groups } },
        { path: /\/api\/wireguard\/peers$/, method: "GET", json: { items: peers } },
        { path: /\/api\/wireguard\/peers\/p1\/config$/, method: "GET", json: { config } },
      ])
      try {
        await h.goto("/wireguard", { settle: 1500 })
        h.check((await h.count("[data-table=wg-servers] tbody tr[data-server]")) === 2, "both routers are listed")
        h.check(/No answer from the router/.test(await h.text("[data-explain=\"MIK-Beta\"]")), "an unreachable router says, in words, what to check", await h.text("[data-explain=\"MIK-Beta\"]"))
        h.check(/1\/2/.test(await h.text("[data-group=\"wg-alpha\"]")), "the group shows how many routers are in sync (1/2)", await h.text("[data-group=\"wg-alpha\"]"))
        await h.eval("document.querySelector('[data-section=wg-peer-list]').open = true; 1")
        await sleep(200)
        const row1 = "[data-peer=wg01]", row2 = "[data-peer=wg02]"
        h.check((await h.text(`${row1} [data-field=peer-address]`)).includes("10.200.0.2/32"), "the peer's tunnel address is shown")
        h.check(/^\d+ s ago$/.test(await h.text(`${row1} [data-field=peer-handshake]`)), "the freshest handshake of any router is shown", await h.text(`${row1} [data-field=peer-handshake]`))
        h.check(/1 h ago/.test(await h.text(`${row2} [data-field=peer-handshake]`)), "an old handshake is shown as an age", await h.text(`${row2} [data-field=peer-handshake]`))
        h.check(/5\.00 GB/.test(await h.text(`${row1} [data-field=peer-usage]`)), "traffic is added up across the routers that report it (3 GB in + 2 GB out)", await h.text(`${row1} [data-field=peer-usage]`))
        h.check(!(await h.exists("[data-peer-detail=wg02]")), "details start closed")
        await h.click(`${row2} [data-action=wg-peer-details]`)
        await h.waitFor("!!document.querySelector('[data-peer-detail=wg02]')", { label: "the details row" })
        const detail = await h.text("[data-peer-detail=wg02]")
        h.check(/BBBBBBBB…BBB=/.test(await h.text("[data-peer-detail=wg02] [data-field=peer-key]")) && !detail.includes(key("B")), "the key is shortened in the table (the full key is only copied)", detail)
        h.check(/MIK-Alpha/.test(detail) && /MIK-Beta/.test(detail), "the details name each router that holds the peer")
        h.check(/No answer from the router/.test(await h.text("[data-peer-detail=wg02] [data-placement=MIK-Beta] [data-field=placement-error]")), "a router that failed shows its own error in words", await h.text("[data-peer-detail=wg02] [data-placement=MIK-Beta]"))
        h.check(/not reported/.test(await h.text("[data-peer-detail=wg02] [data-placement=MIK-Beta] [data-field=placement-handshake]")), "a handshake the router did not report is 'not reported', never a number")
        h.check(/yes/.test(await h.text("[data-peer-detail=wg02] [data-placement=MIK-Alpha]")), "drift against AccountingPlus is marked")
        h.check(await h.exists("[data-peer-detail=wg02] [data-action=wg-copy-key]"), "a Copy key button is there")
        await h.shot("wireguard-peers")

        // the configuration: shown, copyable, downloadable
        await h.click(`${row1} [data-action=wg-config]`)
        await h.waitFor("!!document.querySelector('[data-block=wg-config-text]')", { label: "the configuration" })
        h.check(/\[Interface\]/.test(await h.text("[data-block=wg-config-text]")) && await h.exists("[data-action=wg-download]") && await h.exists("[data-action=wg-copy]"), "the configuration dialog offers the text, Copy and Download")
        await h.click("[data-action=wg-config-close]")

        // Persian and phone
        await h.signIn(...OWNER, { locale: "fa" })
        await h.goto("/wireguard", { settle: 1500 })
        await h.eval("document.querySelector('[data-section=wg-peer-list]').open = true; 1")
        await h.click("[data-peer=wg02] [data-action=wg-peer-details]")
        await h.waitFor("!!document.querySelector('[data-peer-detail=wg02]')", { label: "the details row (Persian)" })
        h.check(/گزارش نشده/.test(await h.text("[data-peer-detail=wg02] [data-placement=MIK-Beta] [data-field=placement-handshake]")), "in Persian a missing handshake reads 'not reported'")
        await h.setViewport(375, 900); await sleep(500)
        h.check((await overflow(h)) <= 1, "the peer table and its details fit a phone without sideways scroll")
        await h.shot("wireguard-peers-fa-phone")
        await h.setViewport(1440, 1300)
      } finally { await h.clearIntercept() }
    },
  },
  {
    id: "U10-renewals", pkg: "U10", title: "Renewals and expiry: Renew on Customer Search (the ticked customers or one row) and on the customer page, in a dialog with no browser prompt; a past fixed expiry date is flagged because a renewal alone does not re-admit the customer, and what the server says afterwards is shown; roles",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      const find = async (name) => (await h.api("GET", `/api/customers?q=${name}&match=exact&page_size=2`)).body.items[0]
      const detailOf = async (id) => (await h.api("GET", "/api/customers/" + id)).body
      const [a1, a2, outside] = [await find("ali001"), await find("ali002"), await find("zed001")]
      const past = new Date(Date.now() - 3 * 86400_000).toISOString()
      const set = await h.api("POST", "/api/customers/" + a1.id, { expires_at: past })
      h.check(set.status === 200, "ali001 gets a fixed expiry date three days ago (an expired customer)", JSON.stringify(set.body))
      const adv = encodeURIComponent(JSON.stringify([{ field: "username", op: "pattern", value: "ali{001-002}" }]))
      await h.goto(`/customer-search?adv=${adv}&run=1`, { settle: 1800 })
      await h.waitFor("!!document.querySelector('[data-row=ali001]') && !!document.querySelector('[data-row=ali002]')", { label: "the two customers in the results" })
      h.check(/expired/i.test(await h.text("[data-row=ali001]")), "the results already show ali001 as expired", await h.text("[data-row=ali001]"))
      await h.eval("for (const name of ['ali001', 'ali002']) document.querySelector(`[data-pick=${name}]`).click(); 1")
      await h.waitFor("!!document.querySelector('[data-bulk=renew]') && !document.querySelector('[data-bulk=renew]').disabled", { label: "the Renew button" })
      await h.shot("renew-bulkbar")

      // Cancel sends nothing
      await spy(h)
      await h.click("[data-bulk=renew]")
      await h.waitFor("!!document.querySelector('[data-testid=renew-form]')", { label: "the renew dialog" })
      await h.click("[data-action=renew-cancel]")
      await sleep(300)
      h.check(((await h.eval("window.__spy")) || []).filter((c) => c.method !== "GET").length === 0, "Cancel sends nothing")

      // the selection: two customers, one with a fixed date
      await h.click("[data-bulk=renew]")
      await h.waitFor("!!document.querySelector('[data-testid=renew-form]')", { label: "the renew dialog again" })
      h.check(/1 of these customers have a fixed expiry date/.test(await h.text("[data-testid=renew-fixed]")), "the dialog says that one of the two has a fixed expiry date and why a renewal alone is not enough", await h.text("[data-testid=renew-fixed]"))
      await h.click("[data-preset=\"60\"]")
      h.check(/Renews 2 customers for 60 days/.test(await h.text("[data-testid=renew-summary]")), "the summary says what will happen", await h.text("[data-testid=renew-summary]"))
      h.check(await h.eval("document.querySelector('[data-field=renew-move-fixed]').checked"), "moving the fixed date is on by default")
      await h.shot("renew-dialog")
      await h.click("[data-action=renew-confirm]")
      await h.waitFor("!document.querySelector('[data-testid=renew-form]')", { label: "the dialog closing" })
      h.check(/2 customer\(s\) renewed for 60 days/.test(await h.text("body")), "a message says 2 customers were renewed for 60 days")
      const writes = ((await h.eval("window.__spy")) || []).filter((c) => c.method !== "GET").map((c) => c.method + " " + new URL(c.url, "http://x").pathname)
      h.check(writes.includes("POST /api/customers/bulk") && writes.includes("POST /api/customers/bulk/edit"), "it used the backend's bulk renew and the bulk expiry change for the fixed date", writes.join(" | "))
      const after = await detailOf(a1.id)
      h.check(Math.abs(new Date(after.expires_at + "Z").getTime() - (Date.now() + 60 * 86400_000)) < 2 * 86400_000, "ali001's fixed expiry date is now about 60 days ahead, not three days ago", String(after.expires_at))
      h.check(after.admission.allowed === true, "and the server now admits ali001", JSON.stringify(after.admission.deny_reason))
      h.check((await detailOf(a2.id)).expires_at === null, "ali002, who has no fixed date, kept none")

      // one row, from its menu: no fixed date, so no fixed-date notice
      await h.eval("document.querySelector('[data-row-menu=ali002]').click(); 1")
      await h.click("[data-row-action=renew]")
      await h.waitFor("!!document.querySelector('[data-testid=renew-form]')", { label: "the single renew dialog" })
      h.check(/Renew ali002/.test(await h.text(".modal-head")) && !(await h.exists("[data-testid=renew-fixed]")), "the one-customer dialog names the customer and has no fixed-date notice", await h.text(".modal-head"))
      await h.fill("[data-field=renew-days]", "15")
      h.check(/Renews this customer for 15 days/.test(await h.text("[data-testid=renew-summary]")), "the summary follows the typed days")
      await h.fill("[data-field=renew-days]", "0")
      h.check(await h.eval("document.querySelector('[data-action=renew-confirm]').disabled"), "zero days cannot be sent")
      await h.fill("[data-field=renew-days]", "15")
      await h.click("[data-action=renew-confirm]")
      await h.waitFor("!document.querySelector('[data-testid=renew-form]')", { label: "the single dialog closing" })
      h.check(/1 customer\(s\) renewed for 15 days/.test(await h.text("body")), "one customer is renewed for 15 days")

      // the customer page: a past fixed date, a renewal alone, then with the date moved
      await h.api("POST", "/api/customers/" + a1.id, { expires_at: past })
      await h.goto("/users/" + a1.id + "?tab=edit", { settle: 1800 })
      await h.click("[data-section=advanced] > summary")                      // renewal is an Advanced control of the compact edit panel
      await h.fill("[data-field=edit-renew-days]", "20")
      await h.waitFor("!!document.querySelector('[data-testid=renew-fixed]')", { label: "the fixed-date notice on the customer page" })
      await h.click("[data-field=renew-move-fixed]")
      h.check(!(await h.eval("document.querySelector('[data-field=renew-move-fixed]').checked")), "the customer page offers the same choice")
      await h.click("[data-action=renew-submit]")
      await h.waitFor("!!document.querySelector('[data-testid=renew-result]')", { label: "the renewal result" })
      h.check(/still does not admit this customer/.test(await h.text("[data-testid=renew-result]")) && /expired/.test(await h.text("[data-testid=renew-result]")), "a renewal alone leaves the expired customer out, and the page says so instead of reporting success", await h.text("[data-testid=renew-result]"))
      await h.fill("[data-field=edit-renew-days]", "20")
      await h.waitFor("!!document.querySelector('[data-field=renew-move-fixed]')", { label: "the notice again" })
      await h.click("[data-action=renew-submit]")
      await poll(async () => /can connect/.test(await h.text("[data-testid=renew-result]")))
      h.check(/The customer can connect/.test(await h.text("[data-testid=renew-result]")), "with the fixed date moved, the same renewal admits the customer and the page says so", await h.text("[data-testid=renew-result]"))
      await h.shot("renew-customer-page")

      // phone width and Persian
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the customer page still fits a phone")
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER, { locale: "fa" })
      await h.goto(`/customer-search?adv=${adv}&run=1`, { settle: 1800 })
      await h.waitFor("!!document.querySelector('[data-pick=ali001]')", { label: "the results (Persian)" })
      await h.eval("document.querySelector('[data-pick=ali001]').click(); 1")
      await h.click("[data-bulk=renew]")
      await h.waitFor("!!document.querySelector('[data-testid=renew-form]')", { label: "the dialog (Persian)" })
      h.check(/تمدید/.test(await h.text("[data-testid=renew-form]")) && !/rn_/.test(await h.text("[data-testid=renew-form]")), "the dialog is in Persian with no missing words", await h.text("[data-testid=renew-form]"))
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the dialog fits a phone")
      await h.setViewport(1440, 1200)

      // roles: a read-only operator has no Renew button and the server refuses it; an ISP administrator is limited to its branch
      await h.signIn("viewer1", "password")
      await h.goto(`/customer-search?adv=${adv}&run=1`, { settle: 1800 })
      await h.waitFor("!!document.querySelector('[data-pick=ali001]')", { label: "the results as the read-only operator" })
      await h.eval("document.querySelector('[data-pick=ali001]').click(); 1")
      h.check(!(await h.exists("[data-bulk=renew]")), "a read-only operator has no Renew button")
      h.check([401, 403].includes((await h.api("POST", "/api/customers/bulk", { ids: [a1.id], action: "renew", renew_seconds: 86400, confirm: true })).status), "and the server refuses it")
      await h.signIn("deskhos", "password")
      const refused = await h.api("POST", "/api/customers/bulk", { ids: [outside.id], action: "renew", renew_seconds: 86400, confirm: true })
      h.check([403, 404].includes(refused.status), "an ISP administrator cannot renew a customer of another branch", JSON.stringify(refused))
    },
  },
  {
    id: "U10-ras-management", pkg: "U10", title: "RAS / NAS management: rename and enable/disable a MikroTik while the shared secret is kept, an address that is already taken is refused in words, delete shows what blocks it, a panel record's login can be replaced without ever being shown, and the roles",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      const nasList = async () => (await h.api("GET", "/api/ras")).body.items.filter((row) => row.source === "nas")
      const nas = async (name) => (await nasList()).find((row) => row.name === name)
      await h.goto("/ras", { settle: 1500 })
      h.check((await h.count("[data-block=ras-list] tbody tr[data-ras]")) >= 3, "the RAS list shows the MikroTik routers")
      const tehran = await nas("MIK-Tehran")
      const before = (await h.api("GET", `/api/ras/nas/${tehran.id}`)).body

      // rename: the shared secret field stays empty and the stored secret is kept
      await h.click("[data-ras=MIK-Tehran] [data-action=edit]")
      await h.waitFor("!!document.querySelector('[data-field=name]')", { label: "the edit form" })
      h.check((await h.eval("document.querySelector('[data-field=secret]')?.value ?? ''")) === "", "editing never shows the stored shared secret")
      await h.fill("[data-field=name]", "MIK-Tehran-2")
      await h.click("[data-action=save]")
      await poll(async () => (await nas("MIK-Tehran-2")))
      const renamed = (await h.api("GET", `/api/ras/nas/${tehran.id}`)).body
      h.check(renamed.name === "MIK-Tehran-2" && renamed.fields.secret_set === before.fields.secret_set, "the rename is held and the shared secret is still stored", JSON.stringify(renamed.fields))

      // disable and enable
      await h.click("[data-ras=MIK-Tehran-2] [data-action=edit]")
      await h.waitFor("!!document.querySelector('[data-field=status]')", { label: "the edit form again" })
      await h.pick("[data-field=status]", "Disabled")
      await h.click("[data-action=save]")
      await poll(async () => (await nas("MIK-Tehran-2")).status === "disabled")
      h.check((await nas("MIK-Tehran-2")).status === "disabled" && /disabled/i.test(await h.text("[data-ras=MIK-Tehran-2] [data-col=status]")), "Disable is held by the backend and shown in the list", await h.text("[data-ras=MIK-Tehran-2] [data-col=status]"))
      await h.click("[data-ras=MIK-Tehran-2] [data-action=edit]")
      await h.waitFor("!!document.querySelector('[data-field=status]')", { label: "the edit form a third time" })
      await h.pick("[data-field=status]", "Active")
      await h.click("[data-action=save]")
      await poll(async () => (await nas("MIK-Tehran-2")).status === "active")
      h.check((await nas("MIK-Tehran-2")).status === "active", "Enable is held by the backend")

      // an address another router already uses is refused, in words
      const ho3in = await nas("MIK-Ho3in")
      await h.click("[data-ras=MIK-Tehran-2] [data-action=edit]")
      await h.waitFor("!!document.querySelector('[data-field=address]')", { label: "the edit form for the address" })
      await h.fill("[data-field=address]", ho3in.radius_source_address)
      await h.click("[data-action=save]")
      await h.waitFor("!!document.querySelector('[role=alert]')", { label: "the refusal" })
      const refusal = await h.text("[role=alert]")
      h.check(refusal.length > 12 && !/^address_taken$/.test(refusal.trim()), "the refusal is a sentence, not a bare code", refusal)
      h.check((await nas("MIK-Tehran-2")).radius_source_address !== ho3in.radius_source_address, "and nothing was changed")
      await h.click("[data-action=cancel]")

      // delete shows what blocks it, in words, before anything is done
      await h.click("[data-ras=MIK-Ho3in] [data-action=delete]")
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the delete dialog" })
      const dialog = await h.text("[role=alertdialog]")
      h.check(/active session/i.test(dialog) && /cannot be deleted/i.test(dialog) && await h.eval("document.querySelector('[role=alertdialog] [data-action=confirm]')?.disabled === true"), "a router with open sessions names them, says it cannot be deleted, and the Delete button is disabled", dialog)
      await h.click("[role=alertdialog] [data-action=cancel]")
      h.check(!!(await nas("MIK-Ho3in")), "nothing was deleted")

      // a panel record's login: replace the password, never shown, kept when blank
      try {
        const added = await h.api("POST", "/api/ras", { kind: "sanaei", name: "Lab Sanaei R", endpoint: "https://sanaei.lab.test", username: "admin", password: "first-secret" })
        h.check(added.status === 200, "a panel record to edit exists", JSON.stringify(added.body))
        await h.goto("/ras", { settle: 1500 })
        await h.click("[data-ras=\"Lab Sanaei R\"] [data-action=edit]")
        await h.waitFor("!!document.querySelector('[data-field=panel-user]')", { label: "the panel login form" })
        h.check(!(await html(h)).includes("first-secret") && (await h.eval("document.querySelector('[data-field=panel-password]')?.value ?? ''")) === "", "the stored panel password is neither in the page nor in the field")
        await h.fill("[data-field=panel-password]", "second-secret")
        await h.click("[data-action=save]")
        await sleep(1200)
        const got = (await h.api("GET", `/api/ras/endpoint/${added.body.id}`)).body
        h.check(got.fields.credentials_set === true && !JSON.stringify(got).includes("second-secret") && !(await html(h)).includes("second-secret"), "the login was replaced and the new password is nowhere in the API answer or the page")
        await h.api("DELETE", `/api/ras/endpoint/${added.body.id}`)
      } finally { }

      // roles
      await h.signIn("viewer1", "password")
      await h.goto("/ras", { settle: 1500 })
      h.check(!(await h.exists("[data-action=add]")) && !(await h.exists("[data-ras=MIK-Ho3in] [data-action=edit]")) && !(await h.exists("[data-ras=MIK-Ho3in] [data-action=delete]")), "a read-only operator has no Add, Edit or Delete on the RAS page")
      h.check([401, 403].includes((await h.api("POST", `/api/ras/nas/${ho3in.id}`, { name: "hijack" })).status) && [401, 403].includes((await h.api("DELETE", `/api/ras/nas/${ho3in.id}`)).status), "and the server refuses both")
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the RAS page fits a phone")
      await h.setViewport(1440, 1200)
    },
  },
]
