// A small browser driver for the acceptance suite: headless Chrome over the DevTools protocol, using only Node's built-ins (Node >= 22, Google Chrome).
// It drives the real built panel against the disposable lab (frontend/e2e/lab.py); nothing here knows how the panel is written beyond the selectors it is given.
import { spawn } from "node:child_process"
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const CHROME = process.env.CHROME_BIN || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

export class Harness {
  constructor(base, outDir) {
    this.base = base
    this.outDir = outDir
    this.nextId = 0
    this.waiting = new Map()
    this.pageErrors = []        // uncaught exceptions and console.error calls from the page
    this.httpErrors = []        // responses with status >= 400: { status, method, path }
    this.requests = []          // every API request: { method, path, status }
    this.current = null         // the scenario being run
  }

  static async start(base, outDir) {
    const h = new Harness(base, outDir)
    mkdirSync(outDir, { recursive: true })
    h.profile = mkdtempSync(join(tmpdir(), "ap-e2e-chrome-"))
    h.port = 9600 + Math.floor(Math.random() * 300)
    h.chrome = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${h.port}`, `--user-data-dir=${h.profile}`, "--no-first-run", "--disable-gpu", "--hide-scrollbars", "about:blank"], { stdio: "ignore" })
    let target
    for (let i = 0; i < 120 && !target; i++) {
      try {
        const list = await (await fetch(`http://127.0.0.1:${h.port}/json`)).json()
        target = list.find((t) => t.type === "page")
        if (!target && i >= 20 && i % 20 === 0) target = await (await fetch(`http://127.0.0.1:${h.port}/json/new?about:blank`, { method: "PUT" })).json()      // a browser that started without a page (a slow, busy Mac): ask for one
      } catch { await sleep(250) }
      if (!target) await sleep(100)
    }
    if (!target) { h.chrome.kill("SIGKILL"); throw new Error("Chrome did not start (set CHROME_BIN to a Chrome/Chromium binary)") }
    h.ws = new WebSocket(target.webSocketDebuggerUrl)
    await new Promise((resolve) => (h.ws.onopen = resolve))
    h.ws.onmessage = (event) => h.onMessage(JSON.parse(event.data))
    await h.send("Page.enable"); await h.send("Runtime.enable"); await h.send("Network.enable"); await h.send("Log.enable")
    try { await h.send("Audits.enable") } catch {}
    return h
  }

  onMessage(m) {
    if (m.id && this.waiting.has(m.id)) { this.waiting.get(m.id)(m); this.waiting.delete(m.id); return }
    if (m.method === "Fetch.requestPaused") { this.paused(m.params); return }
    if (m.method === "Log.entryAdded" && m.params.entry.source === "security" && m.params.entry.level === "error") { this.pageErrors.push({ kind: "csp", text: String(m.params.entry.text).slice(0, 300) }); return }
    if (m.method === "Audits.issueAdded" && m.params.issue.code === "ContentSecurityPolicyIssue") { this.pageErrors.push({ kind: "csp", text: JSON.stringify(m.params.issue.details.contentSecurityPolicyIssueDetails || {}).slice(0, 300) }); return }
    if (m.method === "Runtime.exceptionThrown") this.pageErrors.push({ kind: "exception", text: m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text })
    else if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") this.pageErrors.push({ kind: "console", text: m.params.args.map((a) => a.value ?? a.description ?? "").join(" ").slice(0, 300) })
    else if (m.method === "Network.requestWillBeSent") this.pending = this.pending || new Map(), this.pending.set(m.params.requestId, { method: m.params.request.method, path: new URL(m.params.request.url).pathname })
    else if (m.method === "Network.responseReceived") {
      const sent = (this.pending || new Map()).get(m.params.requestId) || { method: "?", path: new URL(m.params.response.url).pathname }
      if (sent.path.startsWith("/api/")) this.requests.push({ ...sent, status: m.params.response.status })
      if (m.params.response.status >= 400) this.httpErrors.push({ ...sent, status: m.params.response.status })
    }
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.nextId
      this.waiting.set(id, (m) => (m.error ? reject(new Error(method + ": " + m.error.message)) : resolve(m.result)))
      this.ws.send(JSON.stringify({ id, method, params }))
    })
  }

  async close() {
    try { this.ws.close() } catch {}
    const exited = new Promise((resolve) => this.chrome.once("exit", resolve))
    this.chrome.kill("SIGTERM")
    await Promise.race([exited, sleep(4000)])
    if (this.chrome.exitCode === null) this.chrome.kill("SIGKILL")                // never leave a headless browser behind
    try { spawn("pkill", ["-f", this.profile], { stdio: "ignore" }) } catch {}      // and none of its helper processes either
    await sleep(300)
    try { rmSync(this.profile, { recursive: true, force: true }) } catch {}
  }

  // ---------------------------------------------------------------- page helpers
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })
    if (r.exceptionDetails) throw new Error((r.exceptionDetails.exception?.description || r.exceptionDetails.text || "evaluation failed").split("\n")[0])
    return r.result.value
  }
  async setViewport(width, height = 900, scale = 1) {
    await this.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: width < 700 })
  }
  async setScheme(scheme) { await this.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] }) }
  async prefs(locale = "en", theme = "midnight") {
    await this.eval(`localStorage.setItem('ng-locale', ${JSON.stringify(locale)}); localStorage.setItem('ng-theme', ${JSON.stringify(theme)}); 1`)
  }
  async goto(path, { settle = 700 } = {}) {
    for (let attempt = 0; ; attempt++) {
      await this.send("Page.navigate", { url: "about:blank" })               // a fresh document each time: a hash-only change would not reload the page
      await sleep(150)
      await this.send("Page.navigate", { url: this.base + path })
      try { await this.waitFor("document.readyState === 'complete' && !!document.querySelector('#app')?.children.length", { label: "page " + path, timeout: 12000 }); break }
      catch (error) { if (attempt >= 2) throw error }                         // a headless Chrome now and then drops one navigation: try again before calling it a failure
    }
    await sleep(settle)
  }
  async waitFor(expression, { timeout = 8000, label = expression, interval = 120 } = {}) {
    const end = Date.now() + timeout
    let last
    while (Date.now() < end) {
      try { const value = await this.eval(expression); if (value) return value } catch (error) { last = error }
      await sleep(interval)
    }
    throw new Error(`timed out after ${timeout} ms waiting for: ${String(label).slice(0, 160)}${last ? " (" + last.message + ")" : ""}`)
  }
  exists(selector) { return this.eval(`!!document.querySelector(${JSON.stringify(selector)})`) }
  count(selector) { return this.eval(`document.querySelectorAll(${JSON.stringify(selector)}).length`) }
  text(selector = "body") { return this.eval(`(document.querySelector(${JSON.stringify(selector)})?.innerText ?? '')`) }
  visible(selector) {
    return this.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' })()`)
  }
  async click(selector) {
    await this.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: "element " + selector })
    // a person cannot press a disabled button: while the page is still busy with the previous action the control is disabled, so wait (bounded) for it; if it stays disabled, click anyway (nothing happens)
    try { await this.waitFor(`!document.querySelector(${JSON.stringify(selector)})?.disabled`, { label: "enabled " + selector, timeout: 8000 }) } catch { /* still disabled: the click below is then a no-op, as for a person */ }
    await this.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({ block: 'center' }); el.click(); return 1 })()`)
    await sleep(250)
  }
  // click the first visible control (button, link, tab) whose own text contains `text`
  async clickText(text, scope = "button, a, [role=tab], [role=button], summary, label") {
    await this.waitFor(`[...document.querySelectorAll(${JSON.stringify(scope)})].some((el) => el.innerText && el.innerText.includes(${JSON.stringify(text)}) && el.getBoundingClientRect().width > 0)`, { label: "control with text " + text })
    await this.eval(`(() => { const el = [...document.querySelectorAll(${JSON.stringify(scope)})].find((e) => e.innerText && e.innerText.includes(${JSON.stringify(text)}) && e.getBoundingClientRect().width > 0); el.scrollIntoView({ block: 'center' }); el.click(); return 1 })()`)
    await sleep(250)
  }
  // set a form control the way a person would, so the framework sees the input event
  async fill(selector, value) {
    await this.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: "field " + selector })
    await this.eval(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); const proto = el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
      const set = Object.getOwnPropertyDescriptor(proto, 'value').set; set.call(el, ${JSON.stringify(value)}); el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true })); if (!(el instanceof HTMLSelectElement)) el.dispatchEvent(new Event('change', { bubbles: true })); return 1 })()`)
    await sleep(120)
  }
  async pick(selector, label) {          // choose a <select> option by its visible text
    const value = await this.eval(`(() => { const o = [...document.querySelector(${JSON.stringify(selector)}).options].find((o) => o.textContent.trim() === ${JSON.stringify(label)}); return o ? o.value : null })()`)
    if (value === null) throw new Error(`no option "${label}" in ${selector}`)
    await this.fill(selector, value)
  }
  async press(key, { shift = false } = {}) {
    const codes = { Tab: 9, Enter: 13, Escape: 27, End: 35, Home: 36, ArrowUp: 38, ArrowDown: 40, " ": 32 }
    const base = { key, code: key.length === 1 ? "Key" + key.toUpperCase() : key, windowsVirtualKeyCode: codes[key] || key.charCodeAt(0), modifiers: shift ? 8 : 0 }
    await this.send("Input.dispatchKeyEvent", { type: "keyDown", ...base, text: key === "Enter" ? "\r" : key.length === 1 ? key : undefined })
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...base })
    await sleep(80)
  }
  // a REAL pointer click at the centre of an element (mouse down and up at its coordinates), not el.click(): if something else covers or clips the element's centre, that something gets the click
  async tap(selector) {
    await this.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: "element " + selector })
    const at = await this.eval(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 } })()`)
    await this.tapAt(at.x, at.y)
  }
  async tapAt(x, y) {
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y })
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 })
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 })
    await sleep(250)
  }
  // press an action in a server row's More menu. The menu is a real menu in <body> (not inside the row), so it is opened from the row's trigger and found by the server's name.
  // `match` is the exact server name or a RegExp for its row text.
  async menuAction(match, action) {
    const test = match instanceof RegExp ? `new RegExp(${JSON.stringify(match.source)}).test(r.innerText)` : `r.dataset.server === ${JSON.stringify(match)}`
    const name = await this.eval(`(() => { const row = [...document.querySelectorAll('[data-server]')].find((r) => ${test}); if (!row) return null; const more = row.querySelector('[data-action=more]'); more.scrollIntoView({ block: 'center' }); return row.dataset.server })()`)
    if (!name) throw new Error("no server row for " + match)
    await sleep(150)
    await this.eval(`[...document.querySelectorAll('[data-server]')].find((r) => r.dataset.server === ${JSON.stringify(name)}).querySelector('[data-action=more]').click()`)          // a menu whose trigger is off screen closes itself, so the trigger is brought into view first, as a person's scrolling would
    const item = `[data-menu-for=${JSON.stringify(name)}] [data-action=${action}]`
    await this.waitFor(`!!document.querySelector(${JSON.stringify(item)})`, { label: "menu item " + action + " of " + name })
    await this.eval(`document.querySelector(${JSON.stringify(item)}).click()`)
    await sleep(250)
  }
  async shot(name, { full = false } = {}) {
    let clip
    if (full) {
      const size = await this.eval(`({ w: Math.max(document.documentElement.scrollWidth, innerWidth), h: Math.max(document.documentElement.scrollHeight, innerHeight) })`)
      clip = { x: 0, y: 0, width: size.w, height: Math.min(size.h, 2400), scale: 1 }
    }
    const result = await this.send("Page.captureScreenshot", { format: "png", ...(clip ? { clip, captureBeyondViewport: true } : {}) })
    writeFileSync(join(this.outDir, name + ".png"), Buffer.from(result.data, "base64"))
    if (this.current) this.current.shots.push(name + ".png")
  }

  // ---------------------------------------------------------------- failure injection
  // Answer matching API requests ourselves (an error, an empty list, a slow reply) so the panel's loading, empty and error states can be seen. rules: [{ path: RegExp, method?, status?, json?, delay? }]
  async intercept(rules) {
    this.rules = rules
    await this.send("Fetch.enable", { patterns: [{ urlPattern: "*/api/*" }] })
  }
  async clearIntercept() { this.rules = null; try { await this.send("Fetch.disable") } catch {} }
  async paused(params) {
    const url = new URL(params.request.url)
    const rule = (this.rules || []).find((r) => r.path.test(url.pathname) && (!r.method || r.method === params.request.method))
    try {
      if (!rule) { await this.send("Fetch.continueRequest", { requestId: params.requestId }); return }
      if (rule.delay) await sleep(rule.delay)
      if (rule.passThrough) { await this.send("Fetch.continueRequest", { requestId: params.requestId }); return }
      const response = typeof rule.json === "function" ? rule.json(params.request) : rule.json
      await this.send("Fetch.fulfillRequest", { requestId: params.requestId, responseCode: rule.status || 200, responseHeaders: [{ name: "content-type", value: "application/json" }], body: Buffer.from(JSON.stringify(response ?? {})).toString("base64") })
    } catch {}
  }

  // ---------------------------------------------------------------- sessions
  async signOut() { await this.eval("localStorage.removeItem('ng-token'); sessionStorage.clear(); 1") }
  async signIn(username, password, { locale = "en", theme = "midnight" } = {}) {
    await this.goto("/login", { settle: 300 })
    await this.signOut()
    await this.prefs(locale, theme)
    await this.goto("/login", { settle: 300 })
    await this.fill("#login-user", username)
    await this.fill("#login-pass", password)
    await this.click("form button.primary[type=submit]")
    await this.waitFor(`!location.pathname.startsWith('/login') || !!document.querySelector('.error')`, { label: "sign-in result", timeout: 10000 })
    await sleep(900)
    return !(await this.exists(".login form"))
  }

  // call the backend as the signed-in administrator, from inside the page (same token, same origin): used to CHECK what the server holds, never to do what a screen should do
  api(method, path, body) {
    return this.eval(`(async () => { const r = await fetch(${JSON.stringify(path)}, { method: ${JSON.stringify(method)}, headers: { Authorization: 'Bearer ' + localStorage.getItem('ng-token'), 'content-type': 'application/json' }, body: ${body === undefined ? "undefined" : JSON.stringify(JSON.stringify(body))} }); let data = null; try { data = await r.json() } catch {} return { status: r.status, body: data } })()`)
  }

  // ---------------------------------------------------------------- checks and bookkeeping
  check(ok, message, detail = "") {
    const row = { ok: !!ok, message, detail: ok ? "" : String(detail).slice(0, 400) }
    this.current.checks.push(row)
    return !!ok
  }
  mark() { this.pageErrors.length = 0; this.httpErrors.length = 0; this.requests.length = 0 }
  // how many API calls of a given kind the page made since the last mark(): the proof that a screen asked the server (and did not fake it)
  calls(method, pattern) { return this.requests.filter((r) => r.method === method && pattern.test(r.path)) }
}

export async function runScenarios(h, scenarios, { only } = {}) {
  const results = []
  for (const scenario of scenarios) {
    if (only && !only.some((id) => scenario.id.startsWith(id))) continue
    h.current = { id: scenario.id, pkg: scenario.pkg, title: scenario.title, checks: [], shots: [], error: null, console: [] }
    h.mark()
    const started = Date.now()
    try { await scenario.run(h) } catch (error) { h.current.error = String(error.message || error) }
    // two things no scenario may ever do, whatever it was checking: throw an uncaught script error, or break the Content-Security-Policy (when the lab serves one)
    for (const kind of ["exception", "csp"]) {
      const found = h.pageErrors.filter((e) => e.kind === kind)
      if (found.length) h.current.checks.push({ ok: false, message: kind === "csp" ? "no Content-Security-Policy violation" : "no uncaught script error", detail: found[0].text.slice(0, 300) })
    }
    h.current.console = h.pageErrors.slice(0, 8).map((e) => e.text)
    h.current.ms = Date.now() - started
    const failed = h.current.checks.filter((c) => !c.ok).length
    h.current.status = h.current.error || failed ? "FAIL" : "PASS"
    console.log(`${h.current.status}  ${scenario.id}  ${scenario.title}  (${h.current.checks.length - failed}/${h.current.checks.length} checks, ${(h.current.ms / 1000).toFixed(1)}s)${h.current.error ? "  ERROR: " + h.current.error : ""}`)
    for (const c of h.current.checks.filter((c) => !c.ok)) console.log(`      x ${c.message}${c.detail ? " -- " + c.detail : ""}`)
    results.push(h.current)
    h.current = null
  }
  return results
}
