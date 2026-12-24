// Scenarios for the management features added after the first acceptance round: Telegram emergency VPN profiles, Telegram at scale (32+ bots), the Shahan page and the Settings
// module status. They run in the same disposable lab as scenarios.mjs. Everything asserted is checked against the backend (the lab runs the real FastAPI application); where the lab
// cannot do the real thing (there is no VPN helper, no remote panel access, no WireGuard peer) the scenario asserts that the screen says exactly that.
import { randomBytes } from "node:crypto"

const OWNER = ["owner", "owner-password"]
const overflow = (h) => h.eval("document.documentElement.scrollWidth - window.innerWidth")
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const key = () => randomBytes(32).toString("base64")
const poll = async (fn, ms = 10000) => {            // wait for the backend to hold what the screen just asked for, instead of guessing a delay
  const end = Date.now() + ms
  while (Date.now() < end) { try { const value = await fn(); if (value) return value } catch { /* not yet */ } await sleep(250) }
  return false
}
const writes = (h) => h.eval("(window.__spy || []).filter((c) => c.method !== 'GET')")
const spyOn = (h) => h.eval(`(() => { if (window.__spy) return 1; window.__spy = []; const real = window.fetch; window.fetch = async (url, init = {}) => { window.__spy.push({ method: init.method || 'GET', url: String(url), body: typeof init.body === 'string' ? init.body : '' }); return real(url, init) }; return 1 })()`)
const openEgress = async (h) => {
  await h.goto("/telegram?tab=egress", { settle: 1500 })
  await h.waitFor("!!document.querySelector('[data-testid=telegram-egress]')", { label: "the emergency VPN card" })
  await sleep(500)
}
const addProfile = async (h, action) => {            // the "Add VPN profile" button opens a chooser; the tile (or the manual link) opens the form
  await h.click("[data-action=add-profile]")
  await h.waitFor("!!document.querySelector('[data-testid=egress-chooser]')", { label: "the profile chooser" })
  await h.click(`.modal [data-action=${action}]`)
}
const confirmDialog = async (h) => {
  await h.waitFor("!!document.querySelector('[role=alertdialog] [data-action=confirm]')", { label: "the confirmation" })
  await h.eval("document.querySelector('[role=alertdialog] [data-action=confirm]').click(); 1")
  await sleep(500)
}
const html = (h) => h.eval("document.documentElement.outerHTML")
// wait for an outcome on the emergency VPN screen; when it does not come, fail with what the screen and the backend say instead of only "timed out"
const outcome = async (h, expression, label, timeout = 30000) => {
  try { await h.waitFor(expression, { label, timeout }); return true } catch {
    const panel = await h.text("[data-testid=egress-result]").catch(() => "(no result panel)")
    const view = (await h.api("GET", "/api/telegram/egress")).body
    h.check(false, label, `panel: ${panel} | wireguard: ${JSON.stringify(view?.methods?.wireguard?.tunnel)} policy: ${JSON.stringify(view?.policy)} helper: ${JSON.stringify(view?.helper)}`)
    return false
  }
}

export const scenarios = [
  {
    id: "U09-emergency-vpn", pkg: "U09", title: "Telegram emergency VPN (WireGuard only): import, add, edit, connect, disconnect, test, select the mode and delete named profiles, with the backend's real answers, no secret ever shown, and no L2TP offered or shown",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      await openEgress(h)
      const hasCatalog = ![404, 405].includes((await h.api("GET", "/api/telegram/egress/profiles")).status)
      if (!hasCatalog) {            // the lab runs a backend that predates the named profiles: the honest outcome is the staged screen, and that is what is checked here
        h.check(await h.exists("[data-testid=egress-staged]"), "this backend has no named profiles: the screen says so (staged) instead of offering controls that would fail")
        h.check(!(await h.exists("[data-action=add-import]")), "and shows no profile controls")
        return
      }
      h.check(!(await h.exists("[data-testid=egress-staged]")), "a backend with named profiles shows the profile screen, not the staged notice")
      h.check((await h.text("[data-testid=egress-empty]")).length > 20, "with no profile the screen says so and pre-fills nothing")
      h.check((await h.text("[data-testid=egress-status] [data-field=outbound-ip]")).includes("not reported"), "the outbound IP is shown as not reported by the backend, never invented")
      await h.shot("emergency-vpn-empty")

      // the chooser: WireGuard only. L2TP was cancelled as a Telegram transport and is neither offered nor shown
      await spyOn(h)
      await h.click("[data-action=add-profile]")
      await h.waitFor("!!document.querySelector('[data-testid=egress-chooser]')", { label: "the profile chooser" })
      const tiles = await h.text(".modal")
      h.check(/Import WireGuard configuration/.test(tiles) && /existing|AccountingPlus/i.test(tiles), "the chooser offers an AccountingPlus WireGuard peer and a WireGuard import as the clear choices", tiles)
      h.check(!/L2TP/i.test(tiles) && !(await h.exists("[data-action=add-l2tp]")), "and no L2TP choice", tiles)
      await h.shot("emergency-vpn-chooser")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1"); await sleep(300)

      // a WireGuard configuration pasted in: a bad one is stopped by the screen, a good one is saved
      const wgPrivate = key(), wgPublic = key()
      await addProfile(h, "add-import")
      await h.waitFor("!!document.querySelector('[data-testid=egress-profile-form][data-kind=import]')", { label: "the import form" })
      await h.fill("[data-field=name]", "E2E WG import"); await h.fill("[data-field=configuration]", "not a configuration")
      h.mark(); await sleep(100)
      await h.click("[data-action=egress-save]")
      await sleep(400)
      h.check((await h.text("[data-testid=egress-profile-form]")).includes("does not look like a WireGuard configuration"), "a text that is not a WireGuard configuration is refused on screen")
      h.check((await writes(h)).filter((c) => /wireguard\/import/.test(c.url)).length === 0, "and nothing was sent to the backend for it")
      const config = `[Interface]\nPrivateKey = ${wgPrivate}\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\nMTU = 1280\n\n[Peer]\nPublicKey = ${wgPublic}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.20:51820\nPersistentKeepalive = 25\n`
      await h.fill("[data-field=configuration]", config)
      await h.click("[data-action=egress-save]")
      await h.waitFor("!!document.querySelector('[data-profile=\"E2E WG import\"]')", { label: "the imported WireGuard profile" })
      let listed = (await h.api("GET", "/api/telegram/egress/profiles")).body.items
      const wg = listed.find((item) => item.name === "E2E WG import")
      h.check(!!wg && wg.method === "wireguard" && wg.profile.endpoint_host === "203.0.113.20" && wg.profile.has_private_key === true, "the imported configuration is held as a WireGuard profile", JSON.stringify(wg))
      h.check(!JSON.stringify(listed).includes(wgPrivate) && !(await html(h)).includes(wgPrivate), "the private key is neither in the API answer nor in the page")

      // a profile made from an AccountingPlus peer: the lab has none, and the screen says so
      await addProfile(h, "add-managed")
      await h.waitFor("!!document.querySelector('[data-testid=egress-managed-none]')", { label: "the no-peer message" })
      h.check(await h.eval("document.querySelector('[data-testid=egress-profile-form] [data-action=egress-save]').disabled"), "with no enabled peer the managed form cannot be saved")
      h.check(await h.exists("[data-testid=egress-managed-none] a[href='/wireguard']"), "and points to the WireGuard page where a peer is made")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1"); await sleep(300)

      // manual WireGuard fields are the advanced choice: reachable from the chooser, with the optional ones under Advanced settings
      await addProfile(h, "add-wireguard")
      await h.waitFor("!!document.querySelector('[data-testid=egress-profile-form][data-kind=wireguard]')", { label: "the manual WireGuard form" })
      h.check(!(await h.eval("document.querySelector('[data-testid=egress-advanced]').open")) && await h.eval("!!document.querySelector('[data-testid=egress-advanced] input[type=password]')"), "the manual WireGuard form keeps the pre-shared key, allowed IPs, MTU and keepalive under collapsed Advanced settings")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1"); await sleep(300)

      // a profile the backend may still hold from the L2TP days is not shown, and nothing offers to use it
      const retired = await h.api("POST", "/api/telegram/egress/profiles/l2tp", { name: "Old L2TP", server: "203.0.113.10", username: "old", password: "x-old-secret", ipsec_auth: "psk", ipsec_psk: "x-old-psk", dns: "1.1.1.1" })
      if (retired.status === 200) {
        await openEgress(h)
        h.check(!(await h.exists("[data-profile=\"Old L2TP\"]")) && /L2TP/.test(await h.text("[data-testid=egress-retired]")), "a stored L2TP profile is hidden from the list and a note says why", await h.text("[data-testid=egress-profiles]"))
        h.check(!(await h.exists("[data-method=l2tp]")) && !(await h.eval("[...document.querySelectorAll('[data-field=preferred] option')].some((o) => o.value === 'l2tp')")), "the priority table and the mode choice have no L2TP either")
        await h.api("DELETE", `/api/telegram/egress/profiles/${(await h.api("GET", "/api/telegram/egress/profiles")).body.items.find((i) => i.name === "Old L2TP").id}`)
      } else h.check(true, "this backend no longer accepts an L2TP profile (nothing to hide)")
      await openEgress(h)

      // Connect: select and switch the method on, then wait for the helper's own answer. The lab has no helper, so the honest outcome is a failure that says so, never "connected"
      await h.click("[data-profile=\"E2E WG import\"] [data-action=connect]")
      await poll(async () => (await h.api("GET", "/api/telegram/egress")).body.policy.find((p) => p.id === "wireguard").enabled === true)
      await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.phase === 'done'", { label: "the Connect outcome", timeout: 20000 })
      let view = (await h.api("GET", "/api/telegram/egress")).body
      h.check(view.policy.find((p) => p.id === "wireguard").enabled === true, "Connect switched the WireGuard method on in the backend policy")
      h.check((await h.api("GET", "/api/telegram/egress/profiles")).body.items.find((i) => i.name === "E2E WG import").selected === true, "and made that profile the one in use")
      const outcome = await h.text("[data-testid=egress-result]")
      h.check(await h.eval("document.querySelector('[data-testid=egress-result]').dataset.outcome") === "failed" && /did not connect/.test(outcome) && /helper is not running/.test(outcome), "with no VPN helper the outcome says the profile did not connect and why", outcome)
      h.check(!/Connected:/.test(await h.text("body")), "nowhere does the screen claim a connection that was not made")
      h.check((await h.text("[data-testid=egress-helper-down]")).length > 10, "and the screen says the helper is not running")
      h.check((await h.text("[data-profile=\"E2E WG import\"]")).includes("waiting for the helper"), "the profile's state is 'waiting for the helper', not 'up'")
      await h.shot("emergency-vpn-connected")

      // Test: the backend's own failure is shown, not a success
      await h.click("[data-profile=\"E2E WG import\"] [data-action=test]")
      await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.outcome === 'test_bad'", { label: "the Test outcome", timeout: 20000 })
      h.check(/did NOT answer through/.test(await h.text("[data-testid=egress-result]")), "Test shows that Telegram did not answer (no helper in the lab), with the backend's reason", await h.text("[data-testid=egress-result]"))

      // Disconnect switches the method off, keeps the profile, and says whether the helper reports the tunnel gone
      await h.click("[data-profile=\"E2E WG import\"] [data-action=disconnect]")
      await poll(async () => (await h.api("GET", "/api/telegram/egress")).body.policy.find((p) => p.id === "wireguard").enabled === false)
      await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.outcome === 'disconnected'", { label: "the Disconnect outcome", timeout: 20000 })
      h.check((await h.api("GET", "/api/telegram/egress")).body.policy.find((p) => p.id === "wireguard").enabled === false, "Disconnect switched the method off in the backend")
      h.check((await h.api("GET", "/api/telegram/egress/profiles")).body.items.some((i) => i.name === "E2E WG import"), "and the profile is kept")

      // mode: manual with a chosen method, then automatic again
      await h.click("[data-field=mode-manual]")
      await h.pick("[data-field=preferred]", "Direct")
      await h.click("[data-action=egress-mode-save]")
      await poll(async () => (await h.api("GET", "/api/telegram/egress")).body.connection_mode.automatic === false)
      view = (await h.api("GET", "/api/telegram/egress")).body
      h.check(view.connection_mode.automatic === false && view.connection_mode.preferred === "direct", "Manual mode with Direct is held by the backend", JSON.stringify(view.connection_mode))
      h.check((await h.text("[data-field=mode-text]")).includes("Manual"), "the status shows manual mode")
      await h.click("[data-field=mode-auto]")
      await h.fill("[data-field=preferred]", "")
      await h.click("[data-action=egress-mode-save]")
      await poll(async () => (await h.api("GET", "/api/telegram/egress")).body.connection_mode.automatic === true)
      h.check((await h.api("GET", "/api/telegram/egress")).body.connection_mode.automatic === true, "Automatic mode (failover) is restored in the backend")

      // priority: move WireGuard to the top and save; whatever else the backend lists stays switched off
      await h.eval("document.querySelector('[data-testid=egress-policy] tr[data-method=wireguard] button[aria-label]').click(); 1")
      await sleep(200)
      await h.click("[data-action=egress-policy-save]")
      await poll(async () => (await h.api("GET", "/api/telegram/egress")).body.policy[0].id === "wireguard")
      view = (await h.api("GET", "/api/telegram/egress")).body
      h.check(view.policy[0].id === "wireguard", "the priority order change is held by the backend", JSON.stringify(view.policy))
      h.check(view.policy.filter((p) => p.id === "l2tp").every((p) => p.enabled === false), "and a method the backend still lists but the panel retired is saved switched off", JSON.stringify(view.policy))

      // edit: a blank private key keeps the stored one; an advanced change opens Advanced settings next time
      await h.click("[data-profile=\"E2E WG import\"] [data-action=edit]")
      await h.waitFor("!!document.querySelector('[data-testid=egress-profile-form][data-kind=wireguard]')", { label: "the edit form" })
      h.check((await h.eval("document.querySelector('[data-field=endpoint_host]').value")) === "203.0.113.20", "editing opens with the stored public fields")
      h.check((await h.eval("document.querySelector('[data-field=private_key]').value")) === "" && (await h.eval("document.querySelector('[data-field=private_key]').placeholder")).length > 5, "the private key field is empty and says that blank keeps the stored one")
      await h.fill("[data-field=name]", "E2E WG renamed")
      await h.eval("document.querySelector('[data-testid=egress-advanced]').open = true; 1")
      await h.fill("[data-testid=egress-advanced] input[min=\"1200\"]", "1400")
      await h.click("[data-action=egress-save]")
      await h.waitFor("!!document.querySelector('[data-profile=\"E2E WG renamed\"]')", { label: "the renamed profile" })
      const renamed = (await h.api("GET", "/api/telegram/egress/profiles")).body.items.find((i) => i.name === "E2E WG renamed")
      h.check(!!renamed && renamed.profile.mtu === 1400 && renamed.profile.has_private_key === true, "the rename and the advanced MTU are held and the stored key is still there", JSON.stringify(renamed))
      await h.click("[data-profile=\"E2E WG renamed\"] [data-action=edit]")
      await h.waitFor("!!document.querySelector('[data-testid=egress-profile-form][data-kind=wireguard]')", { label: "the edit form again" })
      h.check(await h.eval("document.querySelector('[data-testid=egress-advanced]').open"), "a profile with a non-default advanced value opens with Advanced settings already open")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1"); await sleep(300)

      // delete asks first, then removes
      await h.click("[data-profile=\"E2E WG renamed\"] [data-action=delete]")
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the delete confirmation" })
      h.check((await h.api("GET", "/api/telegram/egress/profiles")).body.items.some((i) => i.name === "E2E WG renamed"), "nothing is deleted before the confirmation is answered")
      await confirmDialog(h)
      await poll(async () => !(await h.api("GET", "/api/telegram/egress/profiles")).body.items.some((i) => i.name === "E2E WG renamed"))
      h.check(!(await h.api("GET", "/api/telegram/egress/profiles")).body.items.some((i) => i.name === "E2E WG renamed"), "after confirming, the backend no longer holds the profile")
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the emergency VPN screen fits a phone without sideways scroll")
      await h.setViewport(1440, 1200)

      // only the Owner: an ISP login with every Telegram permission has no such screen and the server refuses it
      await h.signIn("tgwrite", "password")
      await h.goto("/telegram", { settle: 1500 })
      h.check(!(await h.exists("[data-testid=telegram-egress]")), "an ISP login never sees the emergency VPN screen")
      h.check([401, 403].includes((await h.api("GET", "/api/telegram/egress/profiles")).status), "and the server refuses it the profile list")
      h.check([401, 403].includes((await h.api("POST", "/api/telegram/egress/profiles/wireguard/import", { name: "x", configuration: "[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b" })).status), "and refuses it a new profile")
    },
  },
  {
    id: "U09-wireguard-connect-simulated", pkg: "U09", title: "Emergency VPN Connect, Telegram reachability, Disconnect and Reconnect as the screen handles them when the helper answers the way a working WireGuard tunnel does (SIMULATED backend answers: this proves the screen's logic, not a real tunnel)",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      await openEgress(h)
      if ([404, 405].includes((await h.api("GET", "/api/telegram/egress/profiles")).status)) { h.check(await h.exists("[data-testid=egress-staged]"), "a backend without named profiles shows the staged notice (this scenario needs the named-profile backend)"); return }
      const config = `[Interface]\nPrivateKey = ${key()}\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\nMTU = 1280\n\n[Peer]\nPublicKey = ${key()}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.30:51820\nPersistentKeepalive = 25\n`
      const made = await h.api("POST", "/api/telegram/egress/profiles/wireguard/import", { name: "Simulated WG", configuration: config })
      h.check(made.status === 200, "a profile to work with is saved in the real lab backend", JSON.stringify(made.body))
      const id = (await h.api("GET", "/api/telegram/egress/profiles")).body.items.find((i) => i.name === "Simulated WG").id
      await h.api("POST", `/api/telegram/egress/profiles/${id}/select`, { enabled: false })
      const base = (await h.api("GET", "/api/telegram/egress")).body
      const at = new Date().toISOString()
      const view = (enabled, tunnel) => ({ ...base, helper: { running: true, started_at: at }, policy: base.policy.map((p) => (p.id === "wireguard" ? { ...p, enabled } : p)), methods: { ...base.methods, wireguard: { ...base.methods.wireguard, enabled, tunnel } } })
      const good = { path: "wireguard", ok: true, stage: "http", error: "", at: new Date(Date.now() + 60000).toISOString(), http_status: 302, tls: "TLSv1.3", connect_ms: 156, addresses: ["149.154.166.110"] }
      const bad = { path: "wireguard", ok: false, stage: "tls", error: "tls_failed", at: new Date(Date.now() + 120000).toISOString() }
      const rules = (get, probe, afterSelect, afterPolicy) => [
        { path: /\/api\/telegram\/egress\/profiles\/[^/]+\/select$/, method: "POST", json: afterSelect },
        { path: /\/api\/telegram\/egress\/policy$/, method: "POST", json: afterPolicy },
        { path: /\/api\/telegram\/egress\/test$/, method: "POST", json: { results: { wireguard: probe }, status: view(true, { state: "up", since: at, attempts: 0 }) } },
        { path: /\/api\/telegram\/egress$/, method: "GET", json: get },
      ]
      const starting = view(true, { state: "starting", since: at, attempts: 0 }), up = view(true, { state: "up", since: new Date(Date.now() + 1000).toISOString(), attempts: 0 })
      const stopping = view(false, { state: "up", since: at, attempts: 0 }), off = view(false, { state: "disabled" })
      await openEgress(h)
      await spyOn(h)
      const row = "[data-profile=\"Simulated WG\"]"
      try {
        // Connect: the first reply is NOT a connection; only the helper's "up" followed by Telegram's own answer is
        await h.intercept(rules(starting, good, view(true, { state: "disabled" }), off))
        await h.click(`${row} [data-action=connect]`)
        await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.phase === 'tunnel'", { label: "the waiting-for-the-tunnel state", timeout: 10000 })
        h.check(/Waiting for the helper/.test(await h.text("[data-testid=egress-result]")) && !/Connected:/.test(await h.text("body")), "while the helper reports the tunnel as starting the screen waits and claims nothing")
        h.check((await h.text(row)).includes("waiting for the helper"), "and the profile's state is 'waiting for the helper'")
        h.rules = rules(up, good, view(true, { state: "disabled" }), off)                   // the helper now reports the tunnel up
        await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.phase === 'done'", { label: "the Connect outcome", timeout: 15000 })
        const done = await h.text("[data-testid=egress-result]")
        h.check((await h.eval("document.querySelector('[data-testid=egress-result]').dataset.outcome")) === "connected" && /Telegram answered through/.test(done) && /HTTP 302/.test(done) && /TLSv1\.3/.test(done), "once the tunnel is up and Telegram answered through it, the screen says so with the evidence", done)
        h.check((await h.text(row)).includes("up") && /Last test: Telegram answered/.test(await h.text(`${row} [data-field=last-result]`)), "the profile shows 'up' and the last test result")
        const calls = await h.eval("window.__spy.map((c) => c.method + ' ' + new URL(c.url, location.href).pathname)")
        const selectAt = calls.findIndex((c) => /POST .*\/select$/.test(c)), testAt = calls.findIndex((c) => /POST .*\/egress\/test$/.test(c))
        h.check(selectAt >= 0 && testAt > selectAt && calls.slice(selectAt, testAt).some((c) => c === "GET /api/telegram/egress"), "the order was: switch on, read the helper's state, and only then test Telegram through the tunnel", calls.join(" | "))
        await h.shot("wireguard-simulated-connected")

        // Disconnect: switched off, then wait until the helper reports the tunnel gone
        h.rules = rules(stopping, good, view(true, { state: "disabled" }), stopping)
        await h.click(`${row} [data-action=disconnect]`)
        await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.phase === 'off'", { label: "the switching-off state", timeout: 10000 })
        h.check(!/Disconnected:/.test(await h.text("body")), "while the helper still reports the tunnel up, the screen does not say it is disconnected")
        h.rules = rules(off, good, view(true, { state: "disabled" }), off)
        await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.outcome === 'disconnected'", { label: "the Disconnect outcome", timeout: 15000 })
        h.check(/helper reports its tunnel gone/.test(await h.text("[data-testid=egress-result]")), "and says so once the helper reports the tunnel gone")

        // Reconnect, this time Telegram does not answer through the tunnel: reported as such, not as a connection
        h.rules = rules(up, bad, view(true, { state: "disabled" }), off)
        await h.click(`${row} [data-action=connect]`)
        await h.waitFor("document.querySelector('[data-testid=egress-result]')?.dataset.phase === 'done'", { label: "the Reconnect outcome", timeout: 20000 })
        const unreachable = await h.text("[data-testid=egress-result]")
        h.check((await h.eval("document.querySelector('[data-testid=egress-result]').dataset.outcome")) === "unreachable" && /is up, but Telegram did NOT answer through it/.test(unreachable) && !/Connected:/.test(await h.text("[data-testid=egress-result]")), "a tunnel that is up but through which Telegram does not answer is reported as that", unreachable)
      } finally { await h.clearIntercept(); await h.api("DELETE", `/api/telegram/egress/profiles/${id}`) }
    },
  },
  {
    id: "U09-egress-older-server-manual-mode", pkg: "U09", title: "Telegram emergency VPN against what the schema-55 backend may report and an older server may still list: a manual mode with no selection says so, a retired method is never shown, tested or saved on, and Test all names its tests",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      const real = (await h.api("GET", "/api/telegram/egress")).body
      if (!real || !Array.isArray(real.policy)) { h.check(false, "the backend answers the egress view", JSON.stringify(real)); return }

      // schema 55 clears retired pins: a formerly manual policy comes back as { automatic: false, preferred: null }
      await h.intercept([{ path: /\/api\/telegram\/egress$/, method: "GET", json: { ...real, connection_mode: { automatic: false, preferred: null } } }])
      await openEgress(h)
      const status = await h.text("[data-testid=egress-status]")
      h.check(/requires a new selection/.test(await h.text("[data-field=mode-text]")) && !/tgv_|undefined|null/.test(status), "a manual mode with no selection says that it needs a new selection, with no raw key or null on screen", status)
      h.check(await h.eval("document.querySelector('[data-action=egress-mode-save]').disabled"), "and Apply stays disabled until a method is chosen")
      await h.fill("[data-field=preferred]", "direct")
      await sleep(200)
      h.check(!(await h.eval("document.querySelector('[data-action=egress-mode-save]').disabled")), "choosing an enabled method makes the mode savable")
      await h.clearIntercept()

      // an older server still lists the retired method in the policy and as the manual pin
      const older = { ...real, policy: [...real.policy.filter((p) => p.id !== "l2tp"), { id: "l2tp", enabled: true }], connection_mode: { automatic: false, preferred: "l2tp" } }
      const bareTest = { results: { direct: { path: "direct", ok: true, stage: "done", at: "2026-11-25T10:00:00+00:00" } }, status: older }
      await h.intercept([{ path: /\/api\/telegram\/egress$/, method: "GET", json: older }, { path: /\/api\/telegram\/egress\/test$/, method: "POST", json: bareTest }])
      await openEgress(h)
      h.check(!(await h.exists("[data-method=l2tp]")) && !/L2TP/i.test(await h.text("[data-testid=telegram-egress]")), "the retired method is not in the priority table and its name is nowhere on the screen")
      h.check(/requires a new selection/.test(await h.text("[data-field=mode-text]")), "a manual pin on the retired method is reported as needing a new selection")
      await spyOn(h)
      await h.eval("[...document.querySelectorAll('[data-testid=telegram-egress] button')].find((b) => /^Test all/i.test(b.innerText.trim())).click(); 1")
      await poll(async () => (await writes(h)).some((c) => /\/egress\/test$/.test(c.url)))
      const bodies = (await writes(h)).filter((c) => /\/egress\/test$/.test(c.url)).map((c) => JSON.parse(c.body || "{}"))
      h.check(bodies.length >= 1 && bodies.every((b) => typeof b.method === "string" && b.method !== "l2tp"), "Test all on that server names each test (Direct, a configured WireGuard) and never sends an unqualified one that would probe the retired profile", JSON.stringify(bodies))
      await h.clearIntercept()
    },
  },
  {
    id: "U09-emergency-vpn-staged", pkg: "U09", title: "Telegram emergency VPN against a backend without named profiles: an honest 'staged' notice and the previous single-profile screen keep working",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      await h.intercept([{ path: /\/api\/telegram\/egress\/profiles$/, method: "GET", status: 405, json: { detail: "Method Not Allowed" } }])
      await openEgress(h)
      h.check(await h.exists("[data-testid=egress-staged]"), "when the profile list answers 405 the screen says the backend does not have named profiles yet")
      h.check(!(await h.exists("[data-action=add-l2tp]")), "and offers no profile list controls that would fail")
      h.check((await h.count("[data-testid=telegram-egress] details.inner")) >= 1 && !(await h.eval("document.querySelector('[data-testid=telegram-egress]').innerText.includes('L2TP')")), "the single WireGuard form is still there and no L2TP form")
      await h.clearIntercept()
    },
  },
  {
    id: "U09-bots-at-scale", pkg: "U09", title: "Telegram at scale: 32 and then 33 ISP bots register with no limit, the list is searchable and filterable, each ISP login sees only its own",
    async run(h) {
      await h.setViewport(1440, 1000)
      await h.signIn(...OWNER)
      const root = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Root").id
      const made = []
      for (let i = 1; i <= 33; i++) {
        const n = String(i).padStart(2, "0")
        const isp = await h.api("POST", "/api/resellers", { name: "FleetIsp" + n, parent_id: root, max_session_cap: 4, allowed_protocols: ["sstp"] })
        const admin = await h.api("POST", "/api/admins", { username: "fleet" + n, password: "password", role: "reseller_admin", reseller_id: isp.body.id, grants: ["customers.read", "telegram.read", "telegram.write", "telegram.use"].map((name) => ({ name })) })
        const bot = await h.api("POST", "/api/telegram/bots", { owner_admin_id: admin.body.id, name: "Fleet bot " + n })
        made.push(bot.status)
      }
      h.check(made.slice(0, 32).every((s) => s === 200), "32 ISP bots can be registered, one per ISP login", JSON.stringify(made))
      h.check(made[32] === 200, "a 33rd bot is also accepted: there is no cap", String(made[32]))
      h.check((await h.api("GET", "/api/telegram/bots")).body.items.length >= 33, "the backend lists every registered bot")
      await h.goto("/telegram", { settle: 2000 })
      const total = await h.count("[data-testid=telegram-bots] table.list tbody tr")
      h.check(total >= 33, "the Owner's list shows every bot, no paging cut-off", String(total))
      const page = await h.text("main, .page")
      h.check(!/limit of 10|maximum of 10|10 bots|ten bots|سقف ۱۰/i.test(page), "no old ten-bot warning, counter or restriction is on the page")
      h.check((await h.text("[data-field=bot-count]")).includes("of"), "the list states how many bots it shows")
      await h.shot("telegram-bots-32")
      await h.fill("[data-field=bot-search]", "Fleet bot 17")
      await sleep(300)
      h.check((await h.count("[data-testid=telegram-bots] table.list tbody tr")) === 1, "searching a bot name narrows the list to that bot")
      await h.fill("[data-field=bot-search]", "FleetIsp2")
      await sleep(300)
      h.check((await h.count("[data-testid=telegram-bots] table.list tbody tr")) >= 10, "searching an ISP name matches by ISP")
      await h.fill("[data-field=bot-search]", "no-such-bot-anywhere")
      await sleep(300)
      h.check(await h.exists("[data-testid=telegram-no-match]"), "a search with no match says so instead of showing an empty table")
      await h.fill("[data-field=bot-search]", "")
      await h.pick("[data-field=bot-state]", "Needs a token")
      await sleep(300)
      h.check((await h.count("[data-testid=telegram-bots] table.list tbody tr")) >= 33, "filtering by state keeps the bots that are in that state")
      await h.pick("[data-field=bot-state]", "Connected, receiving")
      await sleep(300)
      h.check(await h.exists("[data-testid=telegram-no-match]"), "and shows none for a state no bot is in (no worker has polled in the lab)")
      await h.pick("[data-field=bot-state]", "All states")
      h.check((await overflow(h)) <= 1, "the long list has no sideways scroll")
      await h.setViewport(375, 800); await sleep(400)
      h.check((await overflow(h)) <= 1, "nor on a phone")
      await h.setViewport(1440, 1000)
      // isolation
      await h.signIn("fleet07", "password")
      await h.goto("/telegram", { settle: 1500 })
      const own = await h.count("[data-testid=telegram-bots] table.list tbody tr")
      const text = await h.text("main, .page")
      h.check(own === 1 && text.includes("Fleet bot 07") && !text.includes("Fleet bot 08"), "an ISP login sees exactly its own bot among 33", `${own} rows`)
      h.check(((await h.api("GET", "/api/telegram/bots")).body.items || []).length === 1, "and the server returns only that one")
      h.check(!(await h.exists("[data-testid=telegram-egress]")), "an ISP login has no emergency VPN controls")
    },
  },
  {
    id: "U07-shahan", pkg: "U07", title: "Shahan: the page exists in the menu, a panel can be added (with Test connection), tested, synchronised, disabled, edited and removed; the screen says 'not verified' until a real test passes",
    async run(h) {
      await h.setViewport(1440, 1100)
      await h.signIn(...OWNER)
      await h.goto("/ras", { settle: 1200 })
      h.check(await h.exists("a[href='/shahan']"), "Shahan is in the navigation next to Sanaei")
      await h.goto("/shahan", { settle: 1500 })
      const heading = await h.eval("[...document.querySelectorAll('h1')].map((e) => e.textContent.trim()).join(' | ')")
      h.check(/shahan panels/i.test(heading), "the Shahan page opens", heading)
      h.check((await h.text("[data-testid=shahan-unverified]")).includes("fixtures only"), "the page says plainly that nothing is proven against a live Shahan panel")
      h.check(await h.exists("[data-testid=shahan-empty]"), "with no panel the page says so")
      const secret = "E2E-shahan-pass-" + randomBytes(4).toString("hex")
      await h.click("[data-action=shahan-add]")
      await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the add form" })
      await h.eval("(() => { const s = document.querySelector('[data-testid=shahan-form] [data-field=auth]'); s.value = 'admin_password'; s.dispatchEvent(new Event('change', { bubbles: true })); return 1 })()")      // the add form opens on API token (U19 covers it); this scenario is the administrator-login method
      h.check(await h.eval("document.querySelector('[data-testid=shahan-form] [data-field=password]').type === 'password'"), "the panel password field is masked")
      await h.fill("[data-field=name]", "E2E Shahan"); await h.fill("[data-field=endpoint]", "https://shahan.example.test"); await h.fill("[data-field=username]", "admin"); await h.fill("[data-field=password]", secret)
      await h.click("[data-action=shahan-probe]")
      await h.waitFor("!!document.querySelector('[data-testid=shahan-probe]')", { label: "the probe answer" })
      h.check((await h.eval("document.querySelector('[data-testid=shahan-probe]').dataset.ok")) === "no" && (await h.text("[data-testid=shahan-probe]")).includes("could NOT"), "Test connection reports the backend's refusal (the lab authorises no remote panel access), not a success")
      await h.shot("shahan-add")
      await h.click("[data-action=shahan-save]")
      await h.waitFor("!!document.querySelector('[data-panel=\"E2E Shahan\"]')", { label: "the saved panel" })
      let panels = (await h.api("GET", "/api/ras")).body.items.filter((r) => r.kind === "shahan")
      h.check(panels.length === 1 && panels[0].has_credential === true && panels[0].live_qualified === false, "the backend holds the panel with a stored credential and not live-qualified", JSON.stringify(panels[0]))
      h.check(!JSON.stringify((await h.api("GET", "/api/ras")).body).includes(secret) && !(await html(h)).includes(secret), "the password is neither returned by the API nor in the page")
      h.check((await h.text("[data-panel=\"E2E Shahan\"]")).includes("not verified against a live panel"), "the list marks the panel as not verified against a live panel")
      h.check(await h.exists("[data-testid=shahan-detail]"), "saving opens the panel's detail")
      h.check((await h.text("[data-testid=shahan-detail]")).includes("administrator username and password"), "the detail states how this panel authenticates (the administrator login)")
      // test and sync show the backend's real answer
      await h.click("[data-action=shahan-test]")
      await h.waitFor("!!document.querySelector('[data-testid=shahan-result]')", { label: "the test result" })
      h.check((await h.eval("document.querySelector('[data-testid=shahan-result]').dataset.ok")) === "no" && (await h.text("[data-testid=shahan-result]")).includes("still not verified"), "Test connection shows that it did not succeed and the panel is still not verified")
      await h.click("[data-action=shahan-sync]")
      await sleep(900)
      h.check((await h.text("[data-testid=shahan-result]")).includes("Synchronise now"), "Synchronise now shows its own result")
      // disable / enable
      await h.click("[data-action=shahan-disable]")
      await sleep(900)
      h.check((await h.api("GET", "/api/ras")).body.items.find((r) => r.kind === "shahan").status === "disabled", "Disable is held by the backend")
      await h.click("[data-action=shahan-enable]")
      await sleep(900)
      h.check((await h.api("GET", "/api/ras")).body.items.find((r) => r.kind === "shahan").status !== "disabled", "Enable is held by the backend")
      // edit keeps the stored credential when the password is left blank
      await h.click("[data-action=shahan-edit]")
      await h.waitFor("!!document.querySelector('[data-testid=shahan-form]')", { label: "the edit form" })
      h.check((await h.eval("document.querySelector('[data-field=password]').value")) === "", "editing never shows the stored password")
      await h.fill("[data-field=name]", "E2E Shahan 2")
      await h.click("[data-action=shahan-save]")
      await sleep(1000)
      panels = (await h.api("GET", "/api/ras")).body.items.filter((r) => r.kind === "shahan")
      h.check(panels[0].name === "E2E Shahan 2" && panels[0].has_credential === true, "the rename is held and the credential is still stored", JSON.stringify(panels[0]))
      // placing a customer: the screen must agree with the backend, whichever way it goes
      if (await h.exists("[data-testid=shahan-ssh-blocked]")) {            // the backend lists SSH as planned: the page says so and does not offer a placement it would refuse
        h.check(await h.eval("document.querySelector('[data-action=shahan-assign]').disabled"), "the backend refuses every placement (SSH is planned), so the page states that and disables the form instead of offering it")
      } else {
        await h.fill("[data-field=assign-username]", "ali001")
        await h.click("[data-action=shahan-assign]")
        await sleep(1200)
        const placed = (await h.api("GET", "/api/ras/endpoint/" + panels[0].id + "/assignments")).body.items
        const shownRows = await h.count("[data-testid=shahan-assignments] tbody tr[data-assignment]")
        h.check(shownRows === placed.length, "the customer list on the page matches what the backend holds", `${shownRows} shown, ${placed.length} held`)
        if (!placed.length) h.check((await h.text("[data-testid=shahan-error]")).length > 5, "a refused placement shows the backend's reason instead of a success")
      }
      // delete asks first
      await h.click("[data-action=shahan-delete]")
      await h.waitFor("!!document.querySelector('[role=alertdialog]')", { label: "the delete confirmation" })
      h.check((await h.api("GET", "/api/ras")).body.items.some((r) => r.kind === "shahan"), "nothing is removed before the confirmation is answered")
      await confirmDialog(h)
      h.check(!(await h.api("GET", "/api/ras")).body.items.some((r) => r.kind === "shahan"), "after confirming, the panel is gone from the backend")
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the Shahan page fits a phone")
      await h.setViewport(1440, 1100)
      // roles
      await h.signIn("deskhos", "password")
      await h.goto("/shahan", { settle: 1200 })
      h.check(!(await h.exists("[data-action=shahan-add]")), "an ISP administrator gets no Add Shahan control")
      h.check([401, 403].includes((await h.api("POST", "/api/ras", { kind: "shahan", name: "x", endpoint: "https://x.example.test", username: "a", password: "b" })).status), "and the server refuses it a Shahan panel")
    },
  },
  {
    id: "U09-telegram-restored", pkg: "U09", title: "Telegram management as in the earlier panel: tabs, one-step Add bot (invalid token leaves nothing behind), row actions, service health, grouped capabilities and the three service families, the ISP page's Telegram tab",
    async run(h) {
      await h.setViewport(1440, 1200)
      await h.signIn(...OWNER)
      const root = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Root").id
      const isp = await h.api("POST", "/api/resellers", { name: "RestoreIsp", parent_id: root, max_session_cap: 4, allowed_protocols: ["sstp"] })
      const admin = await h.api("POST", "/api/admins", { username: "restoreisp", password: "password", role: "reseller_admin", reseller_id: isp.body.id, grants: ["customers.read", "telegram.read", "telegram.write", "telegram.use"].map((name) => ({ name })) })
      h.check(isp.status === 200 && admin.status === 200, "an ISP with its own login exists for the test", `${isp.status}/${admin.status}`)

      // structure: tabs, deep links
      await h.goto("/telegram", { settle: 1500 })
      h.check((await h.count("[data-testid=telegram-tabs] [data-tab]")) === 4, "the Owner sees four tabs: Bots, Emergency VPN, Menus, Service health")
      await h.goto("/telegram?tab=health", { settle: 1500 })
      await h.waitFor("!!document.querySelector('[data-testid=telegram-health]') && (document.querySelector('[data-field=health-verdict]')?.innerText || '').length > 20", { label: "the Service health tab with its verdict", timeout: 15000 }).catch(() => {})
      h.check(await h.exists("[data-testid=telegram-health]") && (await h.eval("document.querySelector('[data-tab=health]').getAttribute('aria-selected')")) === "true", "?tab=health opens the Service health tab")
      h.check((await h.text("[data-field=health-verdict]")).length > 20, "the health tab states a verdict in words")

      // the Add bot wizard (item 21): step 1 ISP and name, step 2 the token; an invalid token is refused and nothing stays registered
      await h.goto("/telegram", { settle: 1500 })
      await h.click("[data-action=add-bot]")
      await h.waitFor("!!document.querySelector('[data-testid=telegram-add-form]')", { label: "the Add bot wizard" })
      await h.fill("[data-field=add-isp]", admin.body.id); await h.fill("[data-field=add-name]", "Restore bot")
      await h.click("[data-action=add-bot-go]")
      await h.waitFor("!!document.querySelector('[data-field=add-token]')", { label: "the token step" })
      h.check(await h.eval("document.querySelector('[data-field=add-token]').type === 'password'"), "the token field is masked")
      await h.fill("[data-field=add-token]", "x".repeat(25))
      await h.click("[data-action=add-bot-go]")
      await h.waitFor("!!document.querySelector('[data-testid=telegram-add-error]')", { label: "the refusal" })
      h.check((await h.text("[data-testid=telegram-add-error]")).length > 5, "a token the server refuses shows the server's reason")
      h.check(!((await h.api("GET", "/api/telegram/bots")).body.items || []).some((bot) => bot.owner_admin_id === admin.body.id), "and no half-made bot is left registered")
      // a well-formed token: stored, then Telegram is asked; the lab cannot reach Telegram, so the check step fails with its reason and the next step stays closed
      const secret = "1234567890:E2ErestoreTokenNeverShown" + randomBytes(3).toString("hex")
      await h.fill("[data-field=add-token]", secret)
      await h.click("[data-action=add-bot-go]")
      await h.waitFor("!!document.querySelector('[data-action=wizard-retry]') && !!document.querySelector('[data-testid=telegram-add-error]')", { label: "the failed Telegram check" })
      h.check(!(await h.exists("[data-step=options].on")), "the options step does not open before Telegram confirms the token")
      const made = ((await h.api("GET", "/api/telegram/bots")).body.items || []).find((bot) => bot.owner_admin_id === admin.body.id)
      h.check(!!made && made.configured === true && made.verified === false && made.enabled === false, "the backend holds the bot with a stored token, not verified, not enabled", JSON.stringify(made))
      h.check(!(await html(h)).includes(secret) && !JSON.stringify((await h.api("GET", "/api/telegram/bots")).body).includes(secret), "the token is nowhere in the page or the API")
      await h.shot("telegram-add-wizard")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1"); await sleep(300)
      await h.goto("/telegram?bot=" + made.id, { settle: 1500 })
      await h.waitFor("!!document.querySelector('.tg-dialog')", { label: "the Manage dialog" })

      // capabilities: grouped, with the three families the bot presents
      h.check((await h.count(".tg-dialog fieldset[data-group]")) === 6, "capabilities are shown in six named groups")
      h.check(/Classic VPN · Proxy · WireGuard/.test(await h.text("[data-field=families]")), "the dialog names the three service families the bot shows for each customer")
      await h.eval("document.querySelector('.tg-dialog button.quiet').click(); 1"); await sleep(300)

      // row actions
      const ROW = 'tr[data-bot="Restore bot"]'                       // the lab holds other scenarios' bots too: only this bot's row is touched
      await h.eval(`document.querySelector('${ROW} [data-testid=bot-row-menu] summary').click(); 1`)
      await sleep(200)
      h.check(await h.eval(`['row-pairing','row-notifications','row-token','row-verify','row-enable','row-delete'].every((a) => !!document.querySelector('${ROW} [data-action=' + a + ']'))`), "every row has a quick-action menu (pairing code, notifications, replace token, verify, enable, delete)")
      h.check(await h.eval(`document.querySelector('${ROW} [data-action=row-enable]').disabled`), "Enable is not offered while the token is unverified")
      await h.click(`${ROW} [data-action=row-pairing]`)
      await h.waitFor("!!document.querySelector('.tg-dialog [data-section=operators]')", { label: "the dialog at pairing" })
      h.check(true, "Pairing code opens the bot's pairing section")
      await h.eval("document.querySelector('.tg-dialog button.quiet').click(); 1"); await sleep(300)

      // the ISP page: the Telegram tab shows this ISP's bot, then offers to register one after it is removed
      await h.goto("/resellers?id=" + isp.body.id, { settle: 1800 })
      await h.click("[data-tab=telegram]")
      await h.waitFor("!!document.querySelector('[data-form=isp-telegram] table, [data-field=isp-bot-none]')", { label: "the ISP's Telegram tab" })
      h.check(await h.exists("[data-form=isp-telegram] [data-field=isp-bot-state]"), "the ISP page shows this ISP's bot and its state")
      h.check((await h.text("[data-form=isp-telegram]")).includes("Restore bot"), "by name")
      await h.click("[data-action=isp-bot-manage]")
      await h.waitFor("!!document.querySelector('.tg-dialog')", { label: "Manage from the ISP page" })
      h.check(true, "Manage on the ISP page opens that bot")
      await h.eval("document.querySelector('.tg-dialog button.quiet').click(); 1"); await sleep(300)

      // delete from the row menu (confirmed), then the ISP page offers to add one
      await h.eval("window.confirm = () => true; 1")
      await h.goto("/telegram", { settle: 1500 })
      await h.eval("window.confirm = () => true; 1")
      await h.eval(`document.querySelector('tr[data-bot="Restore bot"] [data-testid=bot-row-menu] summary').click(); 1`)
      await h.click('tr[data-bot="Restore bot"] [data-action=row-delete]')
      await sleep(900)
      h.check(!((await h.api("GET", "/api/telegram/bots")).body.items || []).some((bot) => bot.owner_admin_id === admin.body.id), "Delete from the row menu removed the registration in the backend")
      await h.goto("/resellers?id=" + isp.body.id, { settle: 1800 })
      await h.click("[data-tab=telegram]")
      await h.waitFor("!!document.querySelector('[data-field=isp-bot-none]')", { label: "the no-bot message" })
      await h.click("[data-action=isp-bot-register]")
      await h.waitFor("!!document.querySelector('[data-testid=telegram-add-form]')", { label: "the Add bot dialog from the ISP page" })
      h.check((await h.eval("document.querySelector('[data-field=add-isp]').value")) === admin.body.id, "Add bot from the ISP page opens with that ISP already chosen")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1"); await sleep(300)

      // an ISP login: its own bot only, no emergency VPN tab; read-only login: no Add bot
      await h.signIn("tgread", "password")
      await h.goto("/telegram", { settle: 1500 })
      h.check(!(await h.exists("[data-action=add-bot]")) && !(await h.exists("[data-tab=egress]")), "a read-only login has no Add bot and no Emergency VPN tab")
      await h.signIn("restoreisp", "password")
      await h.goto("/telegram?tab=egress", { settle: 1500 })
      h.check(!(await h.exists("[data-testid=telegram-egress]")) && (await h.eval("document.querySelector('[data-tab=bots]').getAttribute('aria-selected')")) === "true", "an ISP login asking for the Emergency VPN tab is put back on its bots")

      // Persian, right to left, and a phone
      await h.signIn(...OWNER, { locale: "fa" })
      await h.goto("/telegram", { settle: 1800 })
      h.check((await h.eval("document.documentElement.dir")) === "rtl" && /ربات‌ها/.test(await h.text("[data-testid=telegram-tabs]")), "the Persian page is right to left with Persian tab names")
      await h.setViewport(375, 900); await sleep(400)
      h.check((await overflow(h)) <= 1, "the Telegram page fits a phone in Persian")
      await h.goto("/telegram?tab=egress", { settle: 1800 })
      h.check((await overflow(h)) <= 1, "the Persian Emergency VPN tab fits a phone")
      if (!(await h.exists("[data-action=add-profile]"))) { h.check(await h.exists("[data-testid=egress-staged]"), "(a backend without named profiles: the Persian staged notice is shown)"); await h.setViewport(1440, 1200); return }
      const fits = "(() => { const r = document.querySelector('.modal').getBoundingClientRect(); return r.right <= innerWidth + 1 && r.left >= -1 })()"
      await h.click("[data-action=add-profile]")
      await h.waitFor("!!document.querySelector('[data-testid=egress-chooser]')", { label: "the Persian chooser" })
      h.check(await h.eval(fits), "the Persian add-profile chooser fits a phone")
      await h.click(".modal [data-action=add-wireguard]")
      await h.waitFor("!!document.querySelector('[data-testid=egress-profile-form]')", { label: "the Persian WireGuard form" })
      h.check(await h.eval(fits) && /تنظیمات پیشرفته/.test(await h.text("[data-testid=egress-profile-form]")), "the Persian WireGuard form fits a phone and its Advanced section is named in Persian")
      await h.eval("document.querySelector('[data-action=modal-close]').click(); 1")
      await h.setViewport(1440, 1200)
    },
  },
]
