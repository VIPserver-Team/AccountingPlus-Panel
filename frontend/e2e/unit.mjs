// Unit checks for the pure helpers of the emergency VPN screens (no browser, no backend): node frontend/e2e/unit.mjs
import assert from "node:assert/strict"
import { GAP, MARGIN, placeMenu } from "../src/menuPlacement.js"
import { moveCustomers, movable, sshOffered, summarize, targetsFor } from "../src/panelOps.js"
import * as menu from "../src/telegramMenu.js"
import { HOST_REQUIREMENTS, RETIRED_METHODS, isRetired, joinRetired, withoutRetired, STALE_GRACE_MS, advancedInUse, attemptOutcome, connectWaitMs, gatewayGaveUp, hostRequirement, latestResult, testRecovering, waitForTunnel, waitForTunnelGone, blankWireguard, catalogMissing, eligiblePeers, formFromItem, importBody, looksLikeWireguardConfig, managedBody, methodState, moved, peerTargets, policyBody, summary, testBodies, withEnabled, wireguardBody } from "../src/telegramEgress.js"

// a backend without the catalog answers 404 or 405; anything else is a real error
assert.equal(catalogMissing({ status: 405 }), true); assert.equal(catalogMissing({ status: 404 }), true)
assert.equal(catalogMissing({ status: 403 }), false); assert.equal(catalogMissing(new Error("x")), false)

assert.equal(advancedInUse({ ...blankWireguard() }), false); assert.equal(advancedInUse({ ...blankWireguard(), preshared_key: "x" }), true)

// WireGuard body: numbers are numbers, a blank private key is null, clearing the pre-shared key is explicit
const wg = { ...blankWireguard(), name: "W", endpoint_host: "203.0.113.2", server_public_key: "k", tunnel_address: "10.0.0.2/32", dns: "10.0.0.1", preshared_key: "" }
const wgb = wireguardBody({ ...wg, endpoint_port: "51820", mtu: "1280" })
assert.equal(wgb.endpoint_port, 51820); assert.equal(wgb.private_key, null); assert.equal(wgb.preshared_key, null); assert.equal(wgb.clear_preshared_key, false); assert.equal(wgb.mtu, 1280)
assert.equal(wireguardBody({ ...wg, clear_preshared_key: true }).clear_preshared_key, true)

// import and managed bodies carry exactly what the backend takes
assert.deepEqual(Object.keys(importBody({ name: "i", configuration: "c" })).sort(), ["configuration", "name"])
assert.deepEqual(managedBody({ name: "m", peer_id: "p", target_id: "" }), { name: "m", peer_id: "p" })
assert.deepEqual(managedBody({ name: "m", peer_id: "p", target_id: "t" }, "id1"), { name: "m", peer_id: "p", target_id: "t", id: "id1" })

// an edit never fills a secret in
const item = { id: "1", name: "N", method: "wireguard", profile: { endpoint_host: "h", endpoint_port: 1, tunnel_address: "10.0.0.2/32", has_private_key: true } }
assert.equal(formFromItem(item).private_key, ""); assert.equal(formFromItem(item).endpoint_host, "h"); assert.equal(summary(item), "h:1 · 10.0.0.2/32")
assert.equal(summary({ method: "l2tp", profile: { server: "s" } }), "", "a retired method has no summary line")

// pasted configuration sanity
assert.equal(looksLikeWireguardConfig("[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y"), true)
assert.equal(looksLikeWireguardConfig("hello"), false); assert.equal(looksLikeWireguardConfig("[Interface]\n[Peer]"), false); assert.equal(looksLikeWireguardConfig("x".repeat(9000)), false)

// policy edits keep every method exactly once and only change what was asked
const order = [{ id: "direct", enabled: true }, { id: "wireguard", enabled: false }]
assert.deepEqual(moved(order, 1, -1).map((i) => i.id), ["wireguard", "direct"]); assert.equal(moved(order, 0, -1), order)
assert.deepEqual(withEnabled(order, "wireguard", true).map((i) => i.enabled), [true, true])
assert.deepEqual(policyBody(order), { items: order })
// L2TP is retired as a Telegram transport: while a backend still lists it, it is not shown, is saved switched off, and a move never reorders around it
assert.deepEqual(RETIRED_METHODS, ["l2tp"]); assert.equal(isRetired("l2tp"), true); assert.equal(isRetired("wireguard"), false)
const withL2tp = [{ id: "direct", enabled: true }, { id: "wireguard", enabled: true }, { id: "l2tp", enabled: true }]
assert.deepEqual(withoutRetired(withL2tp).map((i) => i.id), ["direct", "wireguard"])
assert.deepEqual(joinRetired(moved(withoutRetired(withL2tp), 1, -1), withL2tp), [{ id: "wireguard", enabled: true }, { id: "direct", enabled: true }, { id: "l2tp", enabled: false }])
assert.deepEqual(policyBody(withL2tp).items.map((i) => [i.id, i.enabled]), [["direct", true], ["wireguard", true], ["l2tp", false]], "a save always switches the retired method off")
assert.deepEqual(joinRetired([{ id: "direct", enabled: true }], [{ id: "direct", enabled: true }]), [{ id: "direct", enabled: true }], "a backend without L2TP gets nothing extra")
assert.deepEqual(testBodies(order, () => true), [{}], "Test all on a backend without the retired method is the plain unqualified test")
assert.deepEqual(testBodies(withL2tp, () => true), [{ method: "direct" }, { method: "wireguard" }], "on an older server Test all names Direct and WireGuard, never the retired method")
assert.deepEqual(testBodies(withL2tp, (id) => id === "direct"), [{ method: "direct" }], "an unconfigured WireGuard is not tested")

// what a method's state means (the helper's own words, never invented)
const view = (enabled, state) => ({ methods: { wireguard: { enabled, tunnel: { state } }, direct: { enabled } } })
assert.equal(methodState("wireguard", view(false, "up")), "off"); assert.equal(methodState("wireguard", view(true, "up")), "up")
assert.equal(methodState("wireguard", view(true, "starting")), "waiting"); assert.equal(methodState("wireguard", view(true, "helper_not_running")), "waiting")
assert.equal(methodState("wireguard", view(true, "error")), "problem")

// managed picker: enabled peers with an enabled placement only; specific servers only when the group has no domain
const peers = [{ id: "a", status: "enabled", placements: [{ server_id: "s1", actual_state: "enabled" }, { server_id: "s2", actual_state: "pending" }] }, { id: "b", status: "suspended", placements: [{ server_id: "s1", actual_state: "enabled" }] }, { id: "c", status: "enabled", placements: [] }]
assert.deepEqual(eligiblePeers(peers).map((p) => p.id), ["a"])
assert.deepEqual(peerTargets(peers[0], { endpoint_domain: "" }), ["s1"]); assert.deepEqual(peerTargets(peers[0], { endpoint_domain: "vpn.example.com" }), [])

// ---- Connect/Disconnect/Test handling (written for L2TP, generic for any method) (2026-11-24): the server-side refusal is recognised, Connect waits for the helper's own answer, a web-server timeout on Test is recovered from
assert.equal(hostRequirement("helper_permission"), "helper_permission"); assert.equal(hostRequirement("ipsec_failed"), ""); assert.equal(hostRequirement("uplink_forwarding_disabled"), "", "L2TP's host requirements are gone"); assert.ok(HOST_REQUIREMENTS.includes("helper_not_running"))
assert.equal(connectWaitMs("wireguard"), 45000)
const clock = () => { let t = 0; return { now: () => t, sleep: async (ms) => { t += ms } } }
const withTunnel = (tunnel, extra = {}) => ({ helper: { running: true }, methods: { wireguard: { enabled: true, tunnel, ...extra } } })

// an answer that is identical to the one seen before the request belongs to the previous attempt
const staleError = { state: "error", error: "uplink_forwarding_disabled", since: "S0", attempts: 1 }
assert.equal(attemptOutcome(withTunnel(staleError), "wireguard", staleError).state, "waiting")
assert.equal(attemptOutcome(withTunnel(staleError), "wireguard", staleError, STALE_GRACE_MS - 1).state, "waiting")
assert.equal(attemptOutcome(withTunnel(staleError), "wireguard", staleError, STALE_GRACE_MS).state, "error")        // still the same after the grace period: nothing newer is coming, it is the answer
assert.equal(attemptOutcome(withTunnel({ ...staleError, since: "S1" }), "wireguard", staleError).state, "error")
assert.equal(attemptOutcome(withTunnel({ state: "up", since: "S2" }), "wireguard", { state: "disabled" }).state, "up")
assert.equal(attemptOutcome(withTunnel({ state: "disabled" }), "wireguard", null).state, "waiting")
assert.equal(attemptOutcome(withTunnel({ state: "starting" }), "wireguard", null).state, "waiting")
assert.equal(attemptOutcome({ helper: { running: true }, methods: { wireguard: { enabled: false, tunnel: { state: "up" } } } }, "wireguard", null).state, "off")
assert.deepEqual(attemptOutcome({ helper: { running: false }, methods: { wireguard: { enabled: true, tunnel: { state: "disabled" } } } }, "wireguard", null), { state: "error", error: "helper_not_running" })

// the real sequence seen on the test instance: disabled -> starting -> error(uplink_forwarding_disabled); the wait ends on the helper's answer, not on the first reply
{
  const c = clock(), seq = [{ state: "disabled" }, { state: "starting", since: "A", attempts: 0 }, { state: "starting", since: "A", attempts: 0 }, { state: "error", error: "uplink_forwarding_disabled", since: "B", attempts: 1 }]
  let i = 0, ticks = 0
  const out = await waitForTunnel({ read: async () => withTunnel(seq[Math.min(i++, seq.length - 1)]), method: "wireguard", before: { state: "disabled" }, onTick: () => { ticks++ }, ...c })
  assert.equal(out.state, "error"); assert.equal(out.error, "uplink_forwarding_disabled"); assert.equal(i, 4); assert.equal(ticks, 4)
}
// Connect right after a test lease ended: the helper never saw the method off, so its error record stays identical to the one seen before the click; the wait ends after the grace period
{ const c = clock(); let reads = 0
  const out = await waitForTunnel({ read: async () => { reads++; return withTunnel(staleError) }, method: "wireguard", before: staleError, timeoutMs: 100000, ...c })
  assert.equal(out.state, "error"); assert.equal(out.error, "uplink_forwarding_disabled"); assert.ok(reads >= 4 && reads <= 6, "reads " + reads) }
// a tunnel that comes up
{ const c = clock(), seq = [{ state: "starting", since: "A" }, { state: "up", since: "B" }]; let i = 0
  const out = await waitForTunnel({ read: async () => withTunnel(seq[Math.min(i++, 1)]), method: "wireguard", before: null, ...c }); assert.equal(out.state, "up") }
// nothing happens: a timeout, not a success; one failing poll is not an outcome
{ const c = clock(); let n = 0
  const out = await waitForTunnel({ read: async () => { n++; if (n === 2) throw new Error("blip"); return withTunnel({ state: "starting", since: "A" }) }, method: "wireguard", timeoutMs: 10000, intervalMs: 2000, ...c })
  assert.equal(out.state, "timeout"); assert.ok(n >= 5) }
// cancelled by a newer action
{ const c = clock(); let calls = 0
  const out = await waitForTunnel({ read: async () => withTunnel({ state: "starting" }), method: "wireguard", isCancelled: () => ++calls > 2, ...c }); assert.equal(out.state, "cancelled") }
// the method is switched off while waiting
{ const out = await waitForTunnel({ read: async () => ({ helper: { running: true }, methods: { wireguard: { enabled: false, tunnel: { state: "disabled" } } } }), method: "wireguard", ...clock() }); assert.equal(out.state, "off") }

// Disconnect: done when the helper reports the tunnel gone, honest when it does not
{ const c = clock(), seq = ["up", "up", "disabled"]; let i = 0
  const out = await waitForTunnelGone({ read: async () => withTunnel({ state: seq[Math.min(i++, 2)] }), method: "wireguard", ...c }); assert.equal(out.gone, true); assert.equal(i, 3) }
{ const out = await waitForTunnelGone({ read: async () => withTunnel({ state: "up" }), method: "wireguard", timeoutMs: 6000, ...clock() }); assert.equal(out.gone, false); assert.equal(out.state, "up") }

// Test behind a web server that gives up (504): the backend's recorded result is read instead of showing an error
assert.equal(gatewayGaveUp({ status: 504 }), true); assert.equal(gatewayGaveUp({ status: 502 }), true); assert.equal(gatewayGaveUp({ name: "TypeError" }), true)
assert.equal(gatewayGaveUp({ status: 400 }), false); assert.equal(gatewayGaveUp({ status: 403 }), false); assert.equal(gatewayGaveUp(null), false)
{ const out = await testRecovering({ run: async () => ({ results: { wireguard: { ok: true } }, status: {} }), read: async () => { throw new Error("must not be read") }, method: "wireguard", ...clock() }); assert.equal(out.recovered, undefined); assert.equal(out.results.wireguard.ok, true) }
{ const c = clock(); let reads = 0
  const out = await testRecovering({ run: async () => { throw Object.assign(new Error("<html>504</html>"), { status: 504 }) }, previousAt: "2026-11-24T16:00:00+00:00",
    read: async () => (++reads < 3 ? { methods: { wireguard: { test: { ok: false, at: "2026-11-24T16:00:00+00:00" } } } } : { methods: { wireguard: { test: { ok: true, at: "2026-11-24T16:03:00+00:00", http_status: 302 } } } }), method: "wireguard", ...c })
  assert.equal(out.recovered, true); assert.equal(out.results.wireguard.ok, true); assert.equal(reads, 3) }
{ const out = await testRecovering({ run: async () => { throw Object.assign(new Error("x"), { status: 504 }) }, read: async () => ({ methods: { wireguard: { test: { at: "old" } } } }), previousAt: "old", method: "wireguard", timeoutMs: 9000, ...clock() }); assert.equal(out, null) }
await assert.rejects(() => testRecovering({ run: async () => { throw Object.assign(new Error("telegram_remote_off"), { status: 403 }) }, read: async () => ({}), method: "wireguard", ...clock() }), /telegram_remote_off/)

// the newest thing known about a method: a test result, a background check or the tunnel's own error; never an invented success
{ const v = { methods: { wireguard: { enabled: true, tunnel: { state: "error", error: "ipsec_failed", since: "T" }, test: { ok: false, error: "uplink_forwarding_disabled", at: "2026-11-24T16:29:23" }, check: { ok: true, at: "2026-11-24T10:00:00" } } } }
  assert.equal(latestResult(v, {}, "wireguard").error, "uplink_forwarding_disabled")
  assert.equal(latestResult(v, { wireguard: { ok: true, at: "2026-11-24T17:00:00", http_status: 302 } }, "wireguard").ok, true)
  assert.equal(latestResult({ methods: { wireguard: { enabled: true, tunnel: { state: "error", error: "ipsec_failed", since: "T" } } } }, {}, "wireguard").error, "ipsec_failed")
  assert.equal(latestResult({ methods: { wireguard: { enabled: false, tunnel: { state: "error", error: "x" } } } }, {}, "wireguard"), null)
  assert.equal(latestResult({ methods: {} }, {}, "wireguard"), null) }


// ---- panel pages: SSH blocker, move targets, moving customers between panels
assert.equal(sshOffered({ items: [{ id: "classic_vpn" }, { id: "proxy" }], planned: ["ssh"] }), false); assert.equal(sshOffered({ items: [{ id: "ssh" }] }), true)
assert.equal(sshOffered(null), null); assert.equal(sshOffered({}), null)
const rows = [{ id: "a1", username: "u1", removed: false, sync_state: "ready" }, { id: "a2", username: "u2", removed: true, sync_state: "removed" }, { id: "a3", username: "u3", sync_state: "removed" }]
assert.deepEqual(movable(rows).map((r) => r.id), ["a1"])
const panels = [{ id: "p1", kind: "sanaei", status: "active" }, { id: "p2", kind: "sanaei", status: "active" }, { id: "p3", kind: "sanaei", status: "disabled" }, { id: "p4", kind: "shahan", status: "active" }]
assert.deepEqual(targetsFor(panels, panels[0]).map((p) => p.id), ["p2"])

{
  // a fake API: panel "new" provisions fine, except for the customer named bad; the old panel removes except for stuck
  const log = []
  const post = async (path, body) => {
    log.push("POST " + path)
    if (/\/assignments$/.test(path)) return { id: "n-" + body.customer_id, sync_state: "pending_authorization" }
    if (/\/sync\?customer_id=/.test(path)) return path.includes("c-bad") ? { ok: false, detail: "partial", results: [{ ok: false, detail: "panel_rejected" }] } : { ok: true, detail: "synchronized", results: [{ detail: "created" }] }
    if (/\/remove$/.test(path)) return path.includes("a-stuck") ? Promise.reject(new Error("provider_unreachable")) : { ok: true, detail: "removed" }
    throw new Error("unexpected " + path)
  }
  const get = async (path) => { log.push("GET " + path); return { items: ["c-ok", "c-stuck", "c-bad"].map((c) => ({ id: "n-" + c, provisioning_state: c === "c-bad" ? "error" : "ready", last_error: "" })) } }
  const items = [{ id: "a-ok", customer_id: "c-ok", username: "ok", protocol: "vless", traffic_limit_bytes: 5368709120 }, { id: "a-stuck", customer_id: "c-stuck", username: "stuck", protocol: "vless" }, { id: "a-bad", customer_id: "c-bad", username: "bad", protocol: "vless" }]
  const steps = []
  const out = await moveCustomers({ items, source: { id: "old" }, target: { id: "new" }, removeFromSource: true, post, get, onProgress: (p) => steps.push(p.username + ":" + p.step) })
  assert.deepEqual(out.map((r) => [r.username, r.outcome, r.code]), [["ok", "moved", ""], ["stuck", "copied", "provider_unreachable"], ["bad", "failed", "panel_rejected"]])
  assert.deepEqual(summarize(out), { moved: 1, copied: 1, failed: 1, skipped: 0, total: 3 })
  assert.ok(log.indexOf("POST /api/ras/endpoint/old/assignments/a-ok/remove") > log.indexOf("GET /api/ras/endpoint/new/assignments"), "the old account is removed only after the new one is read back ready")
  assert.ok(!log.some((l) => l.includes("/assignments/a-bad/remove")), "a customer whose new account failed is left untouched on the old panel")
  assert.ok(log.find((l) => l.endsWith("/assignments")) && steps[0] === "ok:place" && steps.includes("ok:remove"))
  const noRemove = await moveCustomers({ items: items.slice(0, 1), source: { id: "old" }, target: { id: "new" }, removeFromSource: false, post, get })
  assert.deepEqual(noRemove.map((r) => r.outcome), ["copied"])
  // the limit travels with the customer; nothing is sent for "no limit"
  const bodies = []
  await moveCustomers({ items, source: { id: "old" }, target: { id: "new" }, removeFromSource: false, post: async (path, body) => { if (/assignments$/.test(path)) bodies.push(body); return post(path, body) }, get })
  assert.equal(bodies[0].traffic_limit_bytes, 5368709120); assert.equal("traffic_limit_bytes" in bodies[1], false)
  // after three failures in a row the rest is skipped, not hammered
  const failing = Array.from({ length: 5 }, (_, i) => ({ id: "x" + i, customer_id: "c-bad", username: "x" + i, protocol: "vless" }))
  const stopped = await moveCustomers({ items: failing, source: { id: "old" }, target: { id: "new" }, removeFromSource: true, post, get })
  assert.deepEqual(stopped.map((r) => r.outcome), ["failed", "failed", "failed", "skipped", "skipped"])
}


// ---- WireGuard peer display helpers (frontend/src/wgPeers.js): imported with a stub for the browser-only i18n module
{
  const source = (await import("node:fs")).readFileSync(new URL("../src/wgPeers.js", import.meta.url), "utf8")
    .replace('import { useI18n } from "./i18n"', "const useI18n = () => ({ locale: { value: 'en' } })")
  const mod = await import("data:text/javascript;base64," + Buffer.from(source).toString("base64"))
  const { handshakeText, bestHandshake, bytesText, usageOf, shortKey, placementState, holding } = mod
  assert.equal(handshakeText(null), "not reported"); assert.equal(handshakeText(undefined), "not reported"); assert.equal(handshakeText(-1), "not reported")
  assert.equal(handshakeText(0), "0 s ago"); assert.equal(handshakeText(59), "59 s ago"); assert.equal(handshakeText(60), "1 min ago"); assert.equal(handshakeText(3599), "59 min ago")
  assert.equal(handshakeText(3600), "1 h ago"); assert.equal(handshakeText(86400 * 3 + 5), "3 days ago")
  const peer = { placements: [{ server_id: "a", actual_state: "enabled", handshake_seconds: 90, rx_bytes: 1024, tx_bytes: 2048 }, { server_id: "b", actual_state: "enabled", handshake_seconds: 12, rx_bytes: 1048576, tx_bytes: 0 }, { server_id: "c", actual_state: "pending", handshake_seconds: null, rx_bytes: null, tx_bytes: null }] }
  assert.equal(bestHandshake(peer), 12); assert.equal(bestHandshake({ placements: [{ handshake_seconds: null }] }), null); assert.equal(bestHandshake({}), null)
  assert.deepEqual(usageOf(peer), { rx: 1049600, tx: 2048 }); assert.deepEqual(usageOf({}), { rx: 0, tx: 0 })
  assert.equal(bytesText(0), "0 B"); assert.equal(bytesText(512), "512 B"); assert.equal(bytesText(1536), "1.50 KB"); assert.equal(bytesText(5 * 1024 ** 3), "5.00 GB"); assert.equal(bytesText(123 * 1024 ** 2), "123 MB")
  assert.equal(shortKey("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="), "abcdefgh…EFG="); assert.equal(shortKey("short"), "short"); assert.equal(shortKey(""), "—")
  assert.deepEqual(placementState({ actual_state: "enabled" }), { pill: "ok", word: "s_enabled" }); assert.deepEqual(placementState({ actual_state: "weird" }), { pill: "unknown", word: "s_unknown" }); assert.equal(placementState(undefined).pill, "unknown")
  assert.equal(holding(peer), "2/3"); assert.equal(holding({}), "0/0")
}


// ---- Telegram Menu Builder model (frontend/src/telegramMenu.js)
{
  const it = (action_id, label, extra = {}) => ({ action_id, label, emoji: "", visible: true, ...extra })
  const catalog = ["dashboard", "users", "find", "create", "renew", "online", "help", "submenu"].map((action_id) => ({ action_id, label: action_id }))
  const base = () => ({
    rows: [[it("dashboard", "📊 داشبورد")], [it("users", "👤 کاربران"), it("find", "🔎 جستجوی کاربر")], [it("create", "➕ ساخت کاربر"), it("renew", "🔄 تمدید کاربر")], [it("help", "❔ راهنما")]],
    submenus: { users: { title: "👤 کاربران", rows: [[it("online", "🟢 آنلاین")]] } },
  })
  const texts = (draft, page = null) => menu.rowsOf(draft, page).map((row) => row.map(menu.buttonText))

  // text, immutability, equality
  assert.equal(menu.buttonText({ emoji: "🔎", label: "جستجو" }), "🔎 جستجو"); assert.equal(menu.buttonText({ emoji: "", label: " x " }), "x")
  const d0 = base(), d0json = JSON.stringify(d0)
  menu.nudge(d0, null, 1, 0, "right"); menu.removeButton(d0, null, 1, 0); menu.moveButton(d0, { page: null, r: 0, c: 0 }, { page: null, newRow: 3 })
  assert.equal(JSON.stringify(d0), d0json, "no operation changes its input")
  assert.ok(menu.sameDraft(d0, JSON.parse(d0json))); assert.ok(!menu.sameDraft(d0, menu.updateItem(d0, null, 0, 0, { label: "x" })))
  assert.deepEqual(Object.keys(menu.draftBody({ ...d0, junk: 1, rows: [[{ ...it("help", "h"), extra: 1 }]] }, 7)).sort(), ["expected_revision", "rows", "submenus"]); assert.equal(menu.draftBody(d0, 7).expected_revision, 7)
  assert.equal("extra" in menu.draftBody({ rows: [[{ ...it("help", "h"), extra: 1 }]], submenus: {} }, 0).rows[0][0], false)

  // the legacy arrows
  assert.deepEqual(texts(menu.nudge(d0, null, 1, 0, "right")), texts(d0).map((row, i) => (i === 1 ? [row[1], row[0]] : row)))
  assert.deepEqual(texts(menu.nudge(d0, null, 1, 0, "left")), texts(d0), "left at the edge does nothing")
  assert.deepEqual(texts(menu.nudge(d0, null, 3, 0, "up"))[2], ["➕ ساخت کاربر", "🔄 تمدید کاربر", "❔ راهنما"], "up takes the button to the end of the row above")
  assert.equal(menu.rowsOf(menu.nudge(d0, null, 3, 0, "up"), null).length, 3, "the emptied row is gone")
  assert.deepEqual(texts(menu.nudge(d0, null, 0, 0, "up"))[0], ["📊 داشبورد"], "up from the first row makes a row above (same position)")
  assert.equal(menu.rowsOf(menu.nudge(d0, null, 1, 0, "up"), null).length, 4, "a single button moved up joins row 0")
  const full = { rows: [[...Array(6)].map((_, i) => it("create", "b" + i, { action_id: "x" + i })), [it("help", "h")]], submenus: {} }
  assert.deepEqual(texts(menu.nudge(full, null, 1, 0, "up")).map((r) => r.length), [6, 1], "a full row above: the button gets a row of its own")

  // moving anywhere
  assert.deepEqual(texts(menu.moveButton(d0, { page: null, r: 3, c: 0 }, { page: null, row: 0, col: 0 }))[0], ["❔ راهنما", "📊 داشبورد"])
  assert.deepEqual(texts(menu.moveButton(d0, { page: null, r: 0, c: 0 }, { page: null, row: 2, col: 1 }))[1], ["➕ ساخت کاربر", "📊 داشبورد", "🔄 تمدید کاربر"], "an emptied row disappears and the target keeps its position")
  assert.equal(menu.rowsOf(menu.moveButton(d0, { page: null, r: 0, c: 0 }, { page: null, row: 2, col: 1 }), null).length, 3)
  assert.deepEqual(texts(menu.moveButton(d0, { page: null, r: 1, c: 1 }, { page: null, newRow: 0 }))[0], ["🔎 جستجوی کاربر"], "a button can open a row of its own at the top")
  assert.deepEqual(texts(menu.moveButton(d0, { page: null, r: 1, c: 1 }, { page: null, newRow: 4 }))[4], ["🔎 جستجوی کاربر"], "or at the bottom")
  assert.deepEqual(texts(menu.moveButton(d0, { page: null, r: 3, c: 0 }, { page: null, newRow: 0 }))[0], ["❔ راهنما"]); assert.equal(menu.rowsOf(menu.moveButton(d0, { page: null, r: 3, c: 0 }, { page: null, newRow: 0 }), null).length, 4)
  assert.deepEqual(texts(menu.moveButton(d0, { page: null, r: 0, c: 0 }, { page: null, newRow: 4 })).map((r) => r.join("|")).slice(-1), ["📊 داشبورد"], "moving the only button of the first row to the end keeps one row per button")
  const across = menu.moveButton(d0, { page: null, r: 2, c: 1 }, { page: "users", row: 0, col: 1 })
  assert.deepEqual(texts(across, "users"), [["🟢 آنلاین", "🔄 تمدید کاربر"]]); assert.deepEqual(texts(across)[2], ["➕ ساخت کاربر"])
  assert.throws(() => menu.moveButton(full, { page: null, r: 1, c: 0 }, { page: null, row: 0, col: 0 }), /telegram_menu_size/, "a full row refuses another button")
  assert.deepEqual(texts(menu.moveButton(full, { page: null, r: 0, c: 5 }, { page: null, row: 0, col: 0 }))[0].length, 6, "reordering inside a full row is allowed")
  const nested = { rows: [[it("submenu", "A", { submenu_id: "a" })]], submenus: { a: { title: "A", rows: [[it("submenu", "B", { submenu_id: "b" })]] }, b: { title: "B", rows: [[it("help", "h")]] } } }
  assert.throws(() => menu.moveButton(nested, { page: "a", r: 0, c: 0 }, { page: "b", newRow: 0 }), /telegram_menu_submenu/, "a submenu cannot move below itself")
  assert.throws(() => menu.moveButton(nested, { page: null, r: 0, c: 0 }, { page: "a", newRow: 0 }), /telegram_menu_submenu/, "nor into itself")

  // removing takes a submenu's pages with it
  const gone = menu.removeButton(nested, null, 0, 0)
  assert.deepEqual(Object.keys(gone.submenus), [], "the page and everything below it go with the button that opened it")
  assert.equal(menu.rowsOf(gone, null).length, 0)
  assert.equal(Object.keys(menu.removeButton(d0, null, 1, 1).submenus).join(), "users", "removing an ordinary button keeps the pages")
  assert.equal(Object.keys(menu.removeButton(d0, null, 1, 0).submenus).length, 0, "removing the Users button removes the users page")

  // the page tree, the pool, adding
  assert.deepEqual(menu.pageTree(nested).map((p) => [p.id, p.parent, p.depth]), [["a", null, 1], ["b", "a", 2]])
  assert.deepEqual(menu.descendants(nested, "a"), ["a", "b"]); assert.equal(menu.parentOf(nested, "b"), "a"); assert.equal(menu.depthOf(nested, "b"), 2); assert.equal(menu.depthOf(nested, null), 0)
  const pool = menu.poolFor(d0, null, catalog).map((e) => e.action_id)
  assert.deepEqual(pool, ["online", "submenu"].filter((x) => catalog.some((e) => e.action_id === x)), "only what is not on the page; Users is placed already; a submenu can always be added")
  const added = menu.addButton(d0, null, catalog.find((e) => e.action_id === "online"))
  assert.deepEqual(texts(added)[3], ["❔ راهنما", "online"], "a new button joins the last row")
  const sub1 = menu.addButton(d0, null, catalog.find((e) => e.action_id === "submenu")), sub2 = menu.addButton(sub1, null, catalog.find((e) => e.action_id === "submenu"))
  assert.deepEqual(Object.keys(sub2.submenus).sort(), ["menu1", "menu2", "users"]); assert.notEqual(menu.buttonText(menu.itemAt(sub2, null, 3, 1)), menu.buttonText(menu.itemAt(sub2, null, 3, 2)), "two new submenus get different names")
  assert.deepEqual(menu.validateDraft(sub2, catalog), [], "a fresh submenu page may be empty")
  let big = d0; for (let i = 0; i < 6; i += 1) big = menu.addButton(big, null, catalog.find((e) => e.action_id === "submenu"))
  assert.equal(Object.keys(big.submenus).length, 7)

  // rows
  assert.deepEqual(texts(menu.moveRow(d0, null, 1, "down")).slice(1, 3), [texts(d0)[2], texts(d0)[1]]); assert.equal(menu.moveRow(d0, null, 0, "up"), d0)
  assert.deepEqual(texts(menu.splitRow(d0, null, 1, 1)).slice(1, 3), [["👤 کاربران"], ["🔎 جستجوی کاربر"]]); assert.equal(menu.splitRow(d0, null, 1, 0), d0)
  assert.deepEqual(texts(menu.mergeRows(d0, null, 0))[0], ["📊 داشبورد", "👤 کاربران", "🔎 جستجوی کاربر"]); assert.throws(() => menu.mergeRows(full, null, 0), /telegram_menu_size/)
  assert.equal(menu.rowsOf(menu.removeRow(d0, null, 2), null).length, 3)

  // pages
  assert.equal(menu.renamePage(nested, "a", "Z").submenus.a.title, "Z")
  const without = menu.deletePage(nested, "a")
  assert.deepEqual([Object.keys(without.submenus).length, menu.rowsOf(without, null).length], [0, 0], "deleting a page removes its opener and its descendants")
  assert.deepEqual(Object.keys(menu.deletePage(nested, "b").submenus), ["a"], "deleting a child keeps the parent and drops only the child's opener")
  assert.equal(menu.rowsOf(menu.deletePage(nested, "b"), "a").length, 0)

  // validation: the server's rules
  const codes = (draft) => menu.validateDraft(draft, catalog).map((p) => p.code)
  assert.deepEqual(codes(d0), [])
  assert.ok(codes(menu.updateItem(d0, null, 0, 0, { label: "  " })).includes("emptyLabel"))
  assert.ok(codes(menu.updateItem(d0, null, 0, 0, { label: "x".repeat(70) })).includes("tooLong"))
  assert.ok(codes(menu.updateItem(d0, null, 0, 0, { label: "/start" })).includes("slash"))
  assert.ok(codes(menu.updateItem(d0, null, 0, 0, { label: "❔ راهنما" })).includes("duplicateText"), "two visible buttons with the same text")
  assert.ok(!codes(menu.updateItem(menu.updateItem(d0, null, 0, 0, { label: "❔ راهنما" }), null, 0, 0, { visible: false })).includes("duplicateText"), "a hidden button may repeat a name")
  assert.ok(codes({ rows: [[it("help", "a"), it("help", "b")]], submenus: {} }).includes("duplicateAction"))
  assert.ok(codes({ rows: [[it("nope", "a")]], submenus: {} }).includes("action"))
  assert.ok(codes({ rows: [[...Array(7)].map((_, i) => it("create", "b" + i, { action_id: "x" + i }))], submenus: {} }).includes("perRow"))
  assert.ok(codes({ rows: [[]], submenus: {} }).includes("perRow"))
  assert.ok(codes({ rows: [...Array(25)].map((_, i) => [it("a" + i, "b" + i)]), submenus: {} }).includes("rows"))
  assert.ok(codes({ rows: [[it("help", "h")]], submenus: { Bad: { title: "x", rows: [] } } }).includes("pageId"))
  assert.ok(codes({ rows: [[it("submenu", "s", { submenu_id: "ghost" })]], submenus: {} }).includes("submenu"), "a submenu button needs its page")
  assert.ok(codes({ rows: [[it("help", "h")]], submenus: { orphan: { title: "o", rows: [] } } }).includes("depth"), "a page with no parent")
  const deep = { rows: [[it("submenu", "1", { submenu_id: "p1" })]], submenus: {} }
  let deepDraft = deep; for (let i = 1; i <= 5; i += 1) deepDraft.submenus["p" + i] = { title: "p" + i, rows: i < 5 ? [[it("submenu", "n" + i, { submenu_id: "p" + (i + 1) })]] : [] }
  assert.ok(codes(deepDraft).includes("depth"), "five levels are too deep")
  assert.ok(codes({ rows: [[it("help", "h", { visible: false })]], submenus: {} }).includes("emptyRoot"))

  // the preview: reply keyboard at the root, inline keyboard in a page with Back and Main Menu appended
  const hiddenOne = menu.updateItem(menu.updateItem(d0, null, 1, 1, { visible: false }), null, 3, 0, { emoji: "🆘" })
  const root = menu.previewPage(hiddenOne, null)
  assert.equal(root.kind, "reply"); assert.equal(root.nav, null); assert.deepEqual(root.rows.map((r) => r.map((b) => b.text)), [["📊 داشبورد"], ["👤 کاربران"], ["➕ ساخت کاربر", "🔄 تمدید کاربر"], ["🆘 ❔ راهنما"]], "hidden buttons are dropped, the emoji joins the label")
  const users = menu.previewPage(d0, "users")
  assert.equal(users.kind, "inline"); assert.deepEqual(users.rows.map((r) => r.map((b) => b.text)), [["🟢 آنلاین"]]); assert.deepEqual(users.nav.map((n) => n.text), ["⬅️ بازگشت", "🏠 منوی اصلی"]); assert.equal(users.nav[0].to, null)
  assert.equal(menu.previewPage(d0, null).rows[1][0].child, "users", "a button that opens a page says which")
  assert.deepEqual(menu.previewPage(nested, "b").nav.map((n) => n.to), ["a", null], "Back goes to the parent page")
  assert.deepEqual(menu.previewPage({ rows: [[it("help", "h", { visible: false })], [it("help2", "h2")]], submenus: {} }, null).rows.length, 1, "rows left empty are dropped")

  // what changed
  const edited = menu.moveButton(menu.updateItem(menu.updateItem(d0, null, 1, 1, { label: "🔎 البحث" }), null, 3, 0, { visible: false }), { page: null, r: 2, c: 0 }, { page: null, newRow: 0 })
  const changes = menu.diffDrafts(d0, edited).map((c) => c.kind + ":" + (c.to || c.from))
  assert.ok(changes.includes("renamed:🔎 البحث") && changes.includes("hidden:❔ راهنما") && changes.some((c) => c.startsWith("moved:")), JSON.stringify(changes))
  assert.deepEqual(menu.diffDrafts(d0, menu.cloneDraft(d0)), [])
  const plusPage = menu.addButton(d0, null, catalog.find((e) => e.action_id === "submenu"))
  assert.ok(menu.diffDrafts(d0, plusPage).some((c) => c.kind === "pageAdded") && menu.diffDrafts(plusPage, d0).some((c) => c.kind === "pageRemoved"))
  assert.deepEqual(menu.summarizeDoc(d0), { buttons: 7, pages: 1 })
}

// who sees which menu: the paired administrator's role and the bot's owner decide, not the tab
{
  const admins = [{ id: "a-owner", role: "owner" }, { id: "a-isp", role: "reseller_admin" }]
  const ispBot = { owner_admin_id: "a-isp", operators: [{ id: "b1", admin_id: "a-isp", username: "RaminTorkaman", telegram_username: "RaminTR" }] }
  assert.deepEqual(menu.effectiveMenus(ispBot, admins), { known: true, operators: [{ id: "b1", name: "RaminTorkaman", telegram: "RaminTR", role: "isp" }], roles: ["isp"] }, "an ISP admin on an ISP-owned bot gets the ISP menu (the live case)")
  const ownerBot = { owner_admin_id: "a-owner", operators: [{ id: "b2", admin_id: "a-owner", username: "owner", telegram_username: "" }, { id: "b3", admin_id: "a-isp", username: "RaminTorkaman" }] }
  assert.deepEqual(menu.effectiveMenus(ownerBot, admins).roles, ["owner", "isp"], "an owner admin on an owner-owned bot gets the owner menu, an ISP admin on it still the ISP menu")
  assert.equal(menu.menuRoleFor("owner", "reseller_admin"), "isp", "an owner paired to a bot an ISP owns still gets the ISP menu")
  assert.equal(menu.menuRoleFor("owner", "owner"), "owner")
  assert.equal(menu.effectiveMenus({ owner_admin_id: "x", operators: [] }, admins).known, false, "an unreadable bot owner claims nothing")
  assert.equal(menu.effectiveMenus({ owner_admin_id: "a-isp", operators: [{ id: "b9", admin_id: "gone" }] }, admins).known, false, "an unreadable operator claims nothing")
  assert.deepEqual(menu.effectiveMenus({ owner_admin_id: "a-isp", operators: [] }, admins), { known: true, operators: [], roles: [] }, "no paired chat: known, nobody sees it")
}

// error texts: every backend code is words, never a bare snake_case code
{
  const store = { "ng-locale": "en" }
  globalThis.localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v } }
  globalThis.document = { documentElement: { lang: "", dir: "" } }
  const { register } = await import("node:module")
  register("./node-resolve.mjs", import.meta.url)
  const { errorText, useI18n } = await import("../src/i18n.js")
  const { toggle, locale } = useI18n()
  assert.equal(errorText("group_domain_required"), "Enter the group's domain name.", "a curated code reads as a sentence")
  assert.equal(errorText("brand_new_backend_code"), "The server refused this request (brand new backend code).", "an unknown code is framed, not shown bare")
  assert.equal(errorText("Failed to fetch"), "Failed to fetch", "a message that is not a code is left alone")
  assert.equal(errorText("permission"), errorText("permission"), "an existing translation is untouched")
  assert.notEqual(errorText("permission"), "permission")
  toggle()                       // en -> fa
  assert.equal(locale.value, "fa")
  assert.match(errorText("group_domain_required"), /دامنه/, "the Persian text exists")
  assert.match(errorText("brand_new_backend_code"), /سرور این درخواست را نپذیرفت/, "the Persian frame exists")
  toggle()
  // service families: a save never cuts a list back to the families the panel knew first
  const fam = await import("../src/services.js")
  assert.deepEqual(fam.inOrder(["ssh", "proxy", "classic_vpn"]), ["classic_vpn", "proxy", "ssh"], "ssh is a known family, ordered last")
  assert.deepEqual(fam.inOrder(["wireguard", "future_family", "classic_vpn"]), ["classic_vpn", "wireguard", "future_family"], "a family the panel does not know yet is kept, never dropped")
  const ssh = fam.SERVICES.find((service) => service.id === "ssh")
  assert.equal(fam.offered(fam.SERVICES[0]), true, "a classic family is always offered")
  assert.equal(fam.offered(ssh), false, "SSH is not offered until the server's registry lists it")
  fam.registry.value = { items: [{ id: "ssh" }] }
  assert.equal(fam.offered(ssh), true, "SSH is offered once the registry lists it")
  fam.registry.value = { items: [], planned: ["ssh"] }
  assert.equal(fam.offered(ssh), false, "and not while it is only planned")
}

console.log("unit checks passed")

// where the More menu goes (pure geometry: rectangles in, a position out). The 200 x 180 menu below is the size of the Servers menu.
{
  const rect = (left, top, width = 90, height = 36) => ({ left, top, width, height, right: left + width, bottom: top + height })
  const menu = { width: 200, height: 180 }
  const view = { width: 1440, height: 900 }
  // first row, LTR: below the trigger, the menu's end (right) edge on the trigger's end edge
  let p = placeMenu(rect(1200, 100), menu, view)
  assert.deepEqual([p.side, p.left, p.top], ["below", 1290 - 200, 136 + GAP])
  // RTL: below, the menu's left edge on the trigger's left edge (the end side in RTL), growing to the right
  p = placeMenu(rect(100, 100), menu, view, { rtl: true })
  assert.deepEqual([p.side, p.left, p.top], ["below", 100, 136 + GAP])
  // last row, no room below: flips above and sits right over the trigger
  p = placeMenu(rect(1200, 850), menu, view)
  assert.deepEqual([p.side, p.top], ["above", 850 - GAP - 180])
  // exactly the room it needs below still opens below; one pixel less flips
  assert.equal(placeMenu(rect(1200, 900 - MARGIN - GAP - 180 - 36), menu, view).side, "below")
  assert.equal(placeMenu(rect(1200, 900 - MARGIN - GAP - 180 - 36 + 1), menu, view).side, "above")
  // a trigger at a viewport edge: the menu is moved inside (never past the margin)
  p = placeMenu(rect(0, 100, 40), menu, view)
  assert.equal(p.left, MARGIN)
  p = placeMenu(rect(1400, 100, 40), menu, view, { rtl: true })
  assert.equal(p.left, 1440 - MARGIN - 200)
  // neither below nor above fits (a short window): beside the trigger, vertically centred and kept on screen
  p = placeMenu(rect(1200, 150), menu, { width: 1440, height: 330 })
  assert.equal(p.side, "beside"); assert.ok(p.top >= MARGIN && p.top + 180 <= 330 - MARGIN)
  assert.ok(p.left + 200 <= 1200 - GAP + 1, "beside, on the start side of the trigger in LTR")
  // a menu taller than the whole window is capped and starts at the margin: it scrolls inside itself
  p = placeMenu(rect(1200, 150), { width: 200, height: 600 }, { width: 1440, height: 300 })
  assert.equal(p.maxHeight, 300 - 2 * MARGIN); assert.equal(p.top, MARGIN)
  // a menu wider than a phone is capped too
  p = placeMenu(rect(10, 100, 60), { width: 500, height: 100 }, { width: 320, height: 640 })
  assert.equal(p.maxWidth, 320 - 2 * MARGIN); assert.equal(p.left, MARGIN)
  // property: wherever the trigger is, in either direction, the menu lies inside the viewport
  for (const w of [320, 390, 768, 1440]) for (const h of [330, 640, 900]) for (const rtl of [false, true]) {
    for (let x = 0; x <= w - 40; x += 37) for (let y = 0; y <= h - 36; y += 41) {
      const out = placeMenu(rect(x, y, 40), menu, { width: w, height: h }, { rtl })
      const width = out.maxWidth ?? 200, height = out.maxHeight ?? 180
      assert.ok(out.left >= MARGIN && out.top >= MARGIN && out.left + width <= w - MARGIN + 0.5 && out.top + height <= h - MARGIN + 0.5, `inside ${w}x${h} rtl=${rtl} trigger ${x},${y}: ${JSON.stringify(out)}`)
    }
  }
}
