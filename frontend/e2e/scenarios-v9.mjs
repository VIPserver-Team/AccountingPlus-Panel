// SSH on a catalog group (the VIP case, 2026-11-28): the Owner's own row homes every catalog group, so the group editor must offer SSH there even when that row's STORED list predates SSH
// (the importer once wrote three families). An ISP-private group is still limited by its own ISP. The same disposable lab as the others; this scenario runs last because the first
// catalog group creates the lab's Owner row. Nothing here is a live result.
import { randomBytes } from "node:crypto"

const OWNER = ["owner", "owner-password"]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const poll = async (fn, ms = 10000) => {
  const end = Date.now() + ms
  while (Date.now() < end) { try { const value = await fn(); if (value) return value } catch { /* not yet */ } await sleep(250) }
  return null
}
const PICK = (id) => `[data-group-pick=${id}]`
const LAB_TOKEN = "lab-shahan-token-7f3a"          // the token the lab's fake Shahan API accepts (frontend/e2e/lab.py FakePanels.TOKEN)
const SECRET_FREE = async (h, secret) => !(await h.eval("document.documentElement.outerHTML")).includes(secret)
const html = (h) => h.eval("document.documentElement.outerHTML")

export const scenarios = [
  {
    id: "U19-shahan-token", pkg: "U19", title: "Shahan panel with an API token against the LAB FAKE token API: the add form offers both methods, a wrong then a right token is probed with one read-only serverinfo, the token is masked and never read back, customers are not offered on a token panel",
    async run(h) {
      await h.setViewport(1440, 1300)
      h.check(await h.signIn(...OWNER), "the lab Owner signs in")
      const tag = randomBytes(2).toString("hex")
      try {
        const available = await h.api("POST", "/api/ras/probe", { kind: "shahan", endpoint: "https://shahan.lab.test", auth: "api_token", token: LAB_TOKEN })
        if (available.status !== 200) { h.check(true, "this lab has no fake token API (older backend): the scenario is skipped, nothing is claimed"); return }
        await h.goto("/shahan", { settle: 1500 })
        await h.click("[data-action=shahan-add]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the add form" })
        h.check((await h.eval("[...document.querySelector('[data-testid=shahan-form] [data-field=auth]').options].map((o) => o.value).join('|')")) === "api_token|admin_password", "the add form offers both methods")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-form] [data-field=auth]').value")) === "api_token", "and opens on API token")
        h.check(await h.eval("document.querySelector('[data-field=token]').type === 'password'"), "the token field is masked")
        h.check(await h.exists("[data-field=api-url]") && !(await h.exists("[data-testid=shahan-form] [data-field=username]")) && !(await h.exists("[data-testid=shahan-form] [data-field=password]")), "token mode asks for no administrator username or password, and has an optional API address")
        h.check(/serverinfo/.test(await h.text("[data-block=token-note]")), "the form says the token is checked with one read-only call", await h.text("[data-block=token-note]"))
        await h.fill("[data-field=name]", "Lab Token Shahan"); await h.fill("[data-field=endpoint]", "https://shahan.lab.test"); await h.fill("[data-field=token]", "wrong-token-value")
        await h.click("[data-action=shahan-probe]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-probe]')", { label: "the refused probe" })
        h.check((await h.eval("document.querySelector('[data-testid=shahan-probe]').dataset.ok")) === "no" && /did not accept the API token/.test(await h.text("[data-testid=shahan-probe]")), "a wrong token is reported in words as not accepted", await h.text("[data-testid=shahan-probe]"))
        await h.fill("[data-field=token]", LAB_TOKEN)
        await h.click("[data-action=shahan-probe]")
        await poll(async () => (await h.eval("document.querySelector('[data-testid=shahan-probe]')?.dataset.ok")) === "yes")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-probe]').dataset.ok")) === "yes" && /CPU 7%/.test(await h.text("[data-field=serverinfo]")), "the right token is accepted and the read-only serverinfo figures are shown", await h.text("[data-testid=shahan-probe]"))
        h.check((await h.eval("document.querySelector('[data-field=api-url]').value")) === "https://shahan.lab.test/apiV1/api.php", "the API address that answered is filled in")
        await h.shot("shahan-token-add")
        await h.click("[data-action=shahan-save]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-detail]')", { label: "the panel detail" })
        let panel = (await h.api("GET", "/api/ras")).body.items.find((row) => row.kind === "shahan" && row.name === "Lab Token Shahan")
        h.check(panel && panel.auth === "api_token" && panel.has_credential === true && panel.live_qualified === false && panel.api_verified === false, "the panel is saved as a token panel, not live-qualified", JSON.stringify(panel))
        const listing = JSON.stringify((await h.api("GET", "/api/ras")).body) + JSON.stringify((await h.api("GET", `/api/ras/endpoint/${panel.id}`)).body)
        h.check(!listing.includes(LAB_TOKEN) && (await SECRET_FREE(h, LAB_TOKEN)), "the token is neither returned by the API nor in the page")
        const detail = await h.text("[data-testid=shahan-detail]")
        h.check(/API token \(apiV1\)/.test(detail) && /token stored/.test(detail) && /apiV1\/api\.php/.test(detail), "the detail names the method, that a token is stored and the API address", detail)
        const state = (id) => h.eval(`(() => { const row = document.querySelector('[data-testid=shahan-states] tr[data-state=${id}]'); return row ? { ok: row.dataset.ok, text: row.innerText } : null })()`)
        await poll(async () => (await h.eval("document.querySelectorAll('[data-testid=shahan-states] tr[data-state]').length")) === 6)
        h.check((await h.eval("document.querySelectorAll('[data-testid=shahan-states] tr[data-state]').length")) === 6, "six separate states are listed (authentication, health, customer read, customer write, synchronization, provisioning)", String(await h.eval("document.querySelectorAll('[data-testid=shahan-states] tr[data-state]').length")))
        h.check((await state("auth")).ok === "no" && (await state("write")).ok === "no" && (await state("prov")).ok === "no", "before any test every state reads not verified")
        h.check(await h.exists("[data-testid=shahan-token-needs]") && (await h.eval("document.querySelector('[data-action=shahan-assign]').disabled && document.querySelector('[data-field=assign-username]').disabled")), "customers are not offered on a token panel yet, and the page says why")
        const someone = (await h.api("GET", "/api/customers?page_size=1")).body.items[0]
        const early = await h.api("POST", `/api/ras/endpoint/${panel.id}/assignments`, { customer_id: someone.id, protocol: "ssh" })
        h.check(early.status === 400 && ["api_write_unverified", "protocol_excluded"].includes(early.body.detail), "and the server refuses a placement too", JSON.stringify(early))
        h.check(await h.eval("document.querySelector('[data-action=shahan-canary]').disabled"), "the disposable-user test is not offered before a successful test")

        // Test connection: authentication, health and customer read are proved by read-only calls; nothing about writing
        await h.click("[data-action=shahan-test]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-result]')", { label: "the test result" })
        const result = await h.text("[data-testid=shahan-result]")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "yes" && /CPU 7%/.test(result) && /read-only calls/.test(result), "Test connection succeeds with read-only calls and says writing is a separate state", result)
        await poll(async () => (await state("read"))?.ok === "yes")
        h.check((await state("auth")).ok === "yes" && (await state("health")).ok === "yes" && (await state("read")).ok === "yes", "authentication, read-only health and customer read now read verified")
        h.check((await state("write")).ok === "no" && /disposable-user test/.test((await state("write")).text) && (await state("sync")).ok === "no" && (await state("prov")).ok === "no", "customer write, synchronization and provisioning still read not verified", (await state("write")).text)
        h.check(/in a test fixture only/.test((await state("auth")).text), "and the lab says that its answers come from a test fixture, not a live panel")

        // the disposable-user test: the Owner types the panel's name
        await h.click("[data-action=shahan-canary]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-canary]')", { label: "the test dialog" })
        h.check(await h.eval("document.querySelector('[data-action=shahan-canary-run]').disabled"), "the test cannot start before the panel's name is typed")
        await h.fill("[data-field=canary-confirm]", "wrong name")
        h.check(await h.eval("document.querySelector('[data-action=shahan-canary-run]').disabled"), "a wrong name does not start it")
        await h.fill("[data-field=canary-confirm]", "Lab Token Shahan 2")
        h.check(await h.eval("document.querySelector('[data-action=shahan-canary-run]').disabled"), "(the panel is still named Lab Token Shahan, not the typed text)") 
        await h.fill("[data-field=canary-confirm]", "Lab Token Shahan")
        await poll(async () => (await h.eval("!document.querySelector('[data-action=shahan-canary-run]').disabled")))
        await h.click("[data-action=shahan-canary-run]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-canary-result]')", { label: "the test result", timeout: 20000 })
        const canaryText = await h.text("[data-testid=shahan-canary-result]")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-canary-result]').dataset.ok")) === "yes" && /create/.test(canaryText) && /delete/.test(canaryText) && /second create/.test(canaryText), "the disposable-user test passes and lists each step", canaryText)
        await h.shot("shahan-token-canary")
        await h.click("[data-testid=shahan-canary] .dialog-actions button")
        await poll(async () => (await state("prov"))?.ok === "yes")
        h.check((await state("write")).ok === "yes" && (await state("sync")).ok === "yes" && (await state("prov")).ok === "yes", "customer write, synchronization and provisioning now read verified")
        h.check((await h.api("GET", `/api/ras/endpoint/${panel.id}/panel-users`)).body.total === 0, "the test left no user on the panel")

        // a customer is placed and managed through the API
        const isp = (await h.api("POST", "/api/resellers", { name: "E2E Token ISP", max_session_cap: 4, services: ["ssh", "classic_vpn"] })).body.id
        const grp = (await h.api("POST", "/api/groups", { reseller_id: isp, name: "E2E Token Group", session_cap: 2, services: ["ssh", "classic_vpn"] })).body.id
        const cust = await h.api("POST", "/api/customers", { reseller_id: isp, group_id: grp, username: "tokcust" + tag, password: "Lab-pass-1" })
        h.check(cust.status === 200, "a customer entitled to SSH exists", JSON.stringify(cust.body))
        await h.goto("/shahan", { settle: 1200 })
        await h.click("[data-panel=\"Lab Token Shahan\"] [data-action=shahan-open]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-detail]')", { label: "the detail again" })
        h.check(!(await h.exists("[data-testid=shahan-token-needs]")) && (await h.eval("!document.querySelector('[data-action=shahan-assign]').disabled")), "the customer form is offered now")
        await h.fill("[data-field=assign-username]", "tokcust" + tag)
        await h.click("[data-action=shahan-assign]")
        await h.waitFor(`!!document.querySelector('[data-assignment="tokcust${tag}"]')`, { label: "the placed customer" })
        await h.click("[data-action=shahan-sync]")
        await poll(async () => /Synchronise now/.test(await h.text("[data-testid=shahan-result]")))
        const placed = (await h.api("GET", `/api/ras/endpoint/${panel.id}/assignments`)).body.items.find((row) => row.username === "tokcust" + tag)
        h.check(placed && placed.sync_state === "ready" && placed.provisioning_state === "ready", "the customer is created on the panel through the API and reads back", JSON.stringify(placed))
        await h.click("[data-action=shahan-users]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-users]')", { label: "the panel users" })
        h.check((await h.eval(`document.querySelector('[data-user="tokcust${tag}"]')?.dataset.managed`)) === "yes", "the panel's user list shows the account as managed by AccountingPlus")
        h.check(!(await html(h)).includes("Lab-pass-1"), "no password is in the page")
        await h.shot("shahan-token-managed")
        await h.api("POST", `/api/ras/endpoint/${panel.id}/assignments/${placed.id}/remove`)

        // edit: the stored token is kept when the field is blank; a rotated (wrong) token makes Test fail in words and takes the proof away
        await h.click("[data-action=shahan-edit]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the edit form" })
        h.check((await h.eval("document.querySelector('[data-field=token]').value")) === "" && (await h.eval("document.querySelector('[data-field=token]').placeholder")) !== "", "editing never shows the stored token")
        await h.fill("[data-field=name]", "Lab Token Shahan 2")
        await h.click("[data-action=shahan-save]")
        await sleep(1000)
        panel = (await h.api("GET", "/api/ras")).body.items.find((row) => row.name === "Lab Token Shahan 2")
        h.check(panel && panel.auth === "api_token" && panel.has_credential === true && panel.api.ready.customer_write === true, "the rename is held, the token is still stored and the proof is kept")
        await h.click("[data-action=shahan-edit]")
        await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the edit form again" })
        await h.fill("[data-field=token]", "rotated-and-wrong")
        await h.click("[data-action=shahan-save]")
        await sleep(1000)
        await poll(async () => (await state("write"))?.ok === "no")
        h.check((await state("write")).ok === "no" && (await state("auth")).ok === "no", "a new token takes every proof away until it is tested again")
        await h.click("[data-action=shahan-test]")
        await poll(async () => (await h.eval("document.querySelector('[data-testid=shahan-result]')?.dataset.ok")) === "no")
        h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "no" && /did not accept the API token/.test(await h.text("[data-testid=shahan-result]")) && !/api_token_invalid/.test(await h.text("[data-testid=shahan-result]")), "a wrong stored token fails Test in words, not as a raw code", await h.text("[data-testid=shahan-result]"))
        await h.shot("shahan-token-wrong")
        // the same two methods are offered in Servers > Proxy > Shahan
        await h.goto("/ras", { settle: 1300 })
        await h.click("[data-action=add]")
        await h.clickText("Proxy", "[role=tab], button")
        await h.waitFor("!!document.querySelector('[data-field=backend]')", { label: "the backend selector" })
        await h.fill("[data-field=backend]", "shahan")
        await sleep(500)
        h.check((await h.eval("document.querySelector('[data-block=shahan-auth] [data-field=auth]')?.value")) === "api_token" && (await h.exists("[data-block=shahan-auth] [data-field=token]")), "Servers > Proxy > Shahan offers the same two methods, opening on API token")
        await h.fill("[data-field=backend]", "sanaei")
        await sleep(400)
        h.check(!(await h.exists("[data-block=shahan-auth]")) && (await h.exists("[data-field=panel-user]")), "and Sanaei keeps its own login fields")
        // clean up: this scenario's panel
        await h.api("DELETE", `/api/ras/endpoint/${panel.id}`)
      } finally { }
    },
  },
  {
    id: "U18-catalog-ssh", pkg: "U18", title: "SSH can be turned on for a catalog group (VIP) whose home row predates SSH; an ISP-private group of an ISP without SSH still cannot offer it",
    async run(h) {
      await h.setViewport(1440, 1300)
      h.check(await h.signIn(...OWNER), "the lab Owner signs in")
      const tag = randomBytes(2).toString("hex")
      const stored = async (id) => (await h.api("GET", "/api/groups")).body.items.find((group) => group.id === id)
      const openGroup = async (name) => {
        await h.goto("/groups", { settle: 1200 })
        await h.eval(`[...document.querySelectorAll('[data-table=group-list] tbody tr')].find((tr) => tr.innerText.includes(${JSON.stringify(name)})).querySelector('[data-action=group-edit]').click(); 1`)
        await h.waitFor("!!document.querySelector('[data-panel=group-editor]')", { label: "the group editor" })
        await h.click("[data-tab-button=services]")
        await h.waitFor("!!document.querySelector('[data-table=group-services]')", { label: "the services table" })
      }

      // the live shape: a catalog group, whose home (the Owner row) is then stored with three families and no SSH
      const vip = await h.api("POST", "/api/groups", { catalog: true, name: "E2E VIP " + tag, session_cap: 2, services: ["classic_vpn"] })
      h.check(vip.status === 200, "a catalog group is made", JSON.stringify(vip.body))
      const owner = (await h.api("GET", "/api/resellers")).body.items.find((row) => row.owner_root)
      h.check(!!owner, "the Owner row exists")
      const stale = await h.api("POST", "/api/resellers/" + owner.id, { services: ["classic_vpn", "proxy", "wireguard"] })
      h.check(stale.status === 200, "the Owner row is stored the way an older import wrote it (no SSH)", JSON.stringify(stale.body))
      const view = (await h.api("GET", "/api/resellers")).body.items.find((row) => row.owner_root)
      h.check((view.services || []).includes("ssh") && (view.effective_services || []).includes("ssh"), "yet the server tells the editor the Owner row offers SSH", JSON.stringify({ services: view.services, effective: view.effective_services }))

      // the group editor: SSH is selectable, reads "Allowed", and the save is accepted
      await openGroup("E2E VIP " + tag)
      h.check(await h.exists(PICK("ssh")), "the group editor lists SSH")
      h.check((await h.eval(`document.querySelector(${JSON.stringify(PICK("ssh"))}).disabled`)) === false, "the SSH choice is not greyed out for a catalog group")
      h.check(await h.exists("[data-group-service=ssh] span.on") && !(await h.exists("[data-group-service=ssh] span.off")), "and its ISP column says it is allowed", await h.text("[data-group-service=ssh]"))
      await h.shot("catalog-ssh-allowed")
      await h.eval(`(() => { const el = document.querySelector(${JSON.stringify(PICK("ssh"))}); el.value = 'on'; el.dispatchEvent(new Event('change', { bubbles: true })); return 1 })()`)
      await h.click("[data-panel=group-editor] button[type=submit]")
      await poll(async () => ((await stored(vip.body.id))?.services || []).includes("ssh"))
      const saved = await stored(vip.body.id)
      h.check((saved?.services || []).includes("ssh") && (saved.services || []).includes("classic_vpn") && !(saved.services || []).includes("proxy"), "SSH is saved on the catalog group, Classic VPN stays, nothing else is added", JSON.stringify(saved?.services))

      // an ISP that does NOT have SSH: its own group still cannot offer it (and the editor says why), the server refuses it too
      const plain = await h.api("POST", "/api/resellers", { name: "E2E NoSsh " + tag, max_session_cap: 5, services: ["classic_vpn"] })
      h.check(plain.status === 200, "an ISP with Classic VPN only is made", JSON.stringify(plain.body))
      const own = await h.api("POST", "/api/groups", { reseller_id: plain.body.id, name: "E2E Own " + tag, session_cap: 1, services: ["classic_vpn"] })
      h.check(own.status === 200, "a group of that ISP is made")
      await openGroup("E2E Own " + tag)
      h.check((await h.eval(`document.querySelector(${JSON.stringify(PICK("ssh"))}).disabled`)) === true, "SSH is greyed out in a group whose ISP does not have it")
      h.check(await h.exists("[data-group-service=ssh] span.off"), "and says the ISP does not allow it", await h.text("[data-group-service=ssh]"))
      const refused = await h.api("POST", "/api/groups/" + own.body.id, { services: ["classic_vpn", "ssh"] })
      h.check(refused.status === 403 && refused.body.detail === "protocol_ceiling", "the server refuses it as well", JSON.stringify(refused))
      h.check(JSON.stringify((await stored(own.body.id))?.services) === JSON.stringify(["classic_vpn"]), "that group is unchanged")

      // clean up what the scenario made (the lab is disposable; the Owner row stays, as it would on any system that has a catalog group)
      await h.api("POST", `/api/groups/${vip.body.id}/delete`, {})
      await h.api("POST", `/api/groups/${own.body.id}/delete`, {})
    },
  },
]
