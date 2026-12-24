const owner = ["owner", "owner-password"]
const reader = ["v014-reader", "password"]
const themes = ["midnight", "graphite", "ocean", "pearl", "sand"]
const preview = "[data-section=enforcement-preview]"
const ready = (h, selector) => h.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: selector })
const noOverflow = (h) => h.eval("document.documentElement.scrollWidth <= innerWidth + 1")
const themeIs = (h, theme) => h.eval(`document.documentElement.dataset.theme === ${JSON.stringify(theme)}`)
const row = (name) => `[data-row=v014-${name}]`

async function setTheme(h, theme) {
  if (!(await themeIs(h, theme))) {
    await h.click("[data-action=theme-menu]")
    await h.click(`[data-theme-option=${theme}]`)
    await h.waitFor(`document.documentElement.dataset.theme === ${JSON.stringify(theme)}`)
  }
}

async function openSearch(h) {
  await h.goto("/customer-search")
  await ready(h, "[data-quick=username]")
  // The form comes back with this administrator's last criteria (per administrator, in this browser, like IBSng). Another scenario of the shared
  // lab may have searched as the same login, so start from the cleared form the way a person would: the Clear button.
  await h.click("[data-action=adv-clear]")
}

async function submitSearch(h) {
  await h.fill("[data-quick=username]", "v014-")
  const started = Date.now()
  await h.click("[data-action=adv-search]")
  try {
    await ready(h, row("fresh"))
  } catch (exc) {               // say what the screen and the backend held instead of the row, and how long the search took
    const waited = Date.now() - started
    const rows = await h.eval("[...document.querySelectorAll('[data-row]')].map((r) => r.dataset.row).slice(0, 8)")
    const shown = await h.eval("[...document.querySelectorAll('[role=alert], .error, [role=status]')].map((e) => e.innerText.trim()).filter(Boolean).join(' | ').slice(0, 300)")
    const t0 = Date.now()
    const direct = await h.api("GET", "/api/customers?q=v014-&page_size=10")
    throw new Error(`${exc.message}; after ${waited} ms rows ${JSON.stringify(rows)}; page says "${shown}"; http errors ${JSON.stringify(h.httpErrors.slice(-3))}; ` +
      `direct list ${direct.status} ${(direct.body.items || []).map((c) => c.username).join(",")} in ${Date.now() - t0} ms`)
  }
}

const traceSearch = String.raw`(() => {
  const original = fetch
  window.searchTrace = []
  window.fetch = async (url, options) => {
    const response = await original(url, options)
    if (url === "/api/customers/advanced/search") window.searchTrace.push({
      requested: JSON.parse(options.body).columns.includes("password"),
      requestCache: options.cache,
      responseCache: response.headers.get("cache-control"),
    })
    return response
  }
})()`

export const scenarios = [{
  id: "U21-final-frontend", pkg: "U21", title: "Password states, read-only enforcement preview and evidence-based presence across all Galaxy themes",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const before = (await h.api("GET", "/api/dashboard/widgets/online")).body
    h.check((await h.api("POST", "/__lab/seed-release-frontend")).body?.ready, "the browser lab seeds local fixtures")

    await h.goto("/settings?tab=enforcement")
    h.check(await h.exists(`${preview} summary`) && !h.calls("GET", /enforcement-preview$/).length, "the Owner finds the preview in Settings and it loads on opening")
    await h.click(`${preview} summary`)
    await ready(h, `${preview} [data-reason=expired]`)
    h.check(await h.exists(`${preview} [data-reason=quota_exhausted]`) && /Fixture Panel/.test(await h.text(`${preview} [data-preview-family=proxy]`)), "affected customers, services and distinct expiry/quota reasons come from the server")
    h.check(await h.exists(`${preview} [data-warning=enforcement_jobs_off]`) && await h.count(`${preview} [data-enabled=false]`) === 5, "the warning and five disabled jobs are visible")
    h.mark()
    await h.click(`${preview} [data-action=refresh-enforcement-preview]`)
    await ready(h, `${preview} [data-reason=expired]`)
    h.check(h.calls("GET", /enforcement-preview$/).length === 1 && !h.requests.some((r) => r.method !== "GET") && await h.count(`${preview} button`) === 1, "refresh is a GET and the preview offers no activation or service changes")

    await h.goto("/")
    await ready(h, ".dash-head button:not([disabled])")
    await h.click(".dash-head button:first-of-type")
    await ready(h, "[data-family=proxy] [data-presence=age]")
    for (const family of ["wireguard", "proxy"]) {
      const selector = `[data-card=by-protocol] [data-family=${family}]`
      h.check(await h.text(`${selector} [data-presence=online]`) === "1 online" &&
        await h.text(`${selector} [data-presence=offline]`) === "1 observed offline" &&
        await h.exists(`${selector} [data-presence=stale]`) && await h.exists(`${selector} [data-presence=never]`) &&
        /Newest evidence.*Oldest/.test(await h.text(`${selector} [data-presence=age]`)), `${family}: online, stale and never-observed evidence are separate from observed offline and have ages`)
    }
    h.check(await h.exists("[data-card=online-total] [data-field=total] small") &&
      (await h.api("GET", "/api/dashboard/widgets/online")).body.total === before.total, "the Classic VPN total is preserved")

    h.check(await h.signIn(...reader), "the restricted password reader signs in")
    await h.goto("/settings?tab=enforcement")
    h.check(!(await h.exists(preview)), "a non-Owner is not offered the enforcement preview")
    h.check((await h.api("GET", "/api/ops/enforcement-preview")).status === 403, "the backend refuses direct access by a non-Owner")
    await openSearch(h)
    h.mark()
    await h.eval(traceSearch)
    await submitSearch(h)
    h.check(await h.text(`${row("fresh")} [data-pw=shown]`) === "v014-fresh-pw" &&
      await h.exists(`${row("never")} [data-pw=unavailable]`) && await h.exists(`${row("stale")} [data-pw=restricted]`), "the actual search response renders available, unavailable and restricted states")
    const trace = await h.eval("window.searchTrace")
    h.check(trace.length === 1 && trace[0].requested && trace[0].requestCache === "no-store" && trace[0].responseCache === "no-store", "search requests the password column with no-store and receives no-store")
    h.check(!h.requests.some((r) => r.path === "/api/customers/credentials") &&
      await h.eval("![location.href, JSON.stringify(localStorage), JSON.stringify(sessionStorage)].some((text) => text.includes('v014-fresh-pw'))"), "no obsolete credentials request and no password in the URL or browser storage")
    await h.click("[data-action=adv-hide-passwords]")
    h.check(!(await h.exists("[data-pw=shown]")), "Hide clears every revealed password immediately")
    await h.click("[data-action=adv-show-passwords]")
    await ready(h, `${row("fresh")} [data-pw=shown]`)
    await h.click("[data-action=adv-hide-passwords]")
    await h.eval(`(() => {
      const previous = fetch
      window.fetch = async (url, options) => {
        const response = await previous(url, options)
        if (url === "/api/customers/advanced/search") await new Promise((resolve) => { window.releaseSearch = resolve })
        return response
      }
    })()`)
    await h.click("[data-action=adv-show-passwords]")
    await h.waitFor("typeof window.releaseSearch === 'function'", { label: "the pending password search" })
    await h.click("[data-action=adv-hide-passwords]")
    await h.eval("window.releaseSearch()")
    await h.waitFor("!document.querySelector('[data-pw=loading]')")
    h.check(!await h.exists("[data-pw=shown]") && await h.exists("[data-action=adv-show-passwords]"), "a response arriving after Hide cannot reveal a password")

    await h.signIn("viewer1", "password")
    await openSearch(h)
    await h.eval(traceSearch)
    await submitSearch(h)
    h.check(await h.exists(`${row("fresh")} [data-pw=masked]`) && await h.eval("window.searchTrace.length === 1 && !window.searchTrace[0].requested"), "a reader without permission receives masked cells and never requests passwords")

    for (const [locale, width] of [["en", 1440], ["fa", 390]]) {
      await h.setViewport(width, 900)
      await h.signIn(...owner, { locale })
      for (const theme of themes) {
        await setTheme(h, theme)
        await openSearch(h)
        await submitSearch(h)
        await ready(h, `${row("never")} [data-pw=unavailable]`)
        const passwordLayout = await noOverflow(h) && await themeIs(h, theme) &&
          await h.text(`${row("never")} [data-pw=unavailable]`) === (locale === "fa" ? "در دسترس نیست" : "Unavailable")
        await h.goto("/settings?tab=enforcement")
        await ready(h, `${preview} summary`)
        await h.click(`${preview} summary`)
        await ready(h, `${preview} [data-reason=expired]`)
        const previewLayout = await noOverflow(h) && await themeIs(h, theme) &&
          await h.text(`${preview} [data-job=ras_reconcile] strong`) === (locale === "fa" ? "غیرفعال" : "Disabled")
        await h.goto("/")
        await ready(h, "[data-family=wireguard] [data-presence=age]")
        const dashboardLayout = await noOverflow(h) && await themeIs(h, theme) &&
          await h.eval(`document.documentElement.dir === ${JSON.stringify(locale === "fa" ? "rtl" : "ltr")}`) &&
          (locale !== "fa" || /شواهد قدیمی/.test(await h.text("[data-family=wireguard] [data-presence=stale]")))
        h.check(passwordLayout, `${theme} ${locale} ${width}px: Customer Search renders and fits`)
        h.check(previewLayout, `${theme} ${locale} ${width}px: enforcement preview renders and fits`)
        h.check(dashboardLayout, `${theme} ${locale} ${width}px: family presence renders and fits`)
      }
    }
  },
}]

scenarios.push({
  id: "U22-scoped-enforcement", pkg: "U22", title: "Owner previews and persists one selected panel while its schedule stays disabled",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const panel = await h.api("POST", "/api/ras", {
      kind: "sanaei", name: "Scoped browser lab", endpoint: "https://scoped-lab.example/",
      username: "fixture", password: "fixture",
    })
    h.check(panel.status === 200 && !!panel.body.id, "the lab registers a disposable panel locally")
    const section = "[data-section=scoped-enforcement]"
    const job = `${section} [data-scoped-job=ras_drift]`
    await h.goto("/settings?tab=enforcement")
    await h.click(`${section} summary`)
    await ready(h, job)
    await h.click(`${job} [data-action=edit-job-scope]`)
    await h.fill(`${job} [data-scope-field=panel_ids]`, panel.body.id)
    await h.click(`${job} [data-action=preview-job-scope]`)
    await ready(h, `${job} [data-scope-preview]`)
    const before = (await h.api("GET", "/api/ops/status")).body.jobs.find(row => row.name === "ras_drift")
    h.check(!before.enabled && !Object.keys(before.scope).length, "preview leaves the persisted schedule untouched")
    await h.click(`${job} [data-action=save-disabled-scope]`)
    await h.waitFor(`document.querySelector(${JSON.stringify(job)}).textContent.includes(${JSON.stringify(panel.body.id)})`)
    await h.goto("/settings?tab=enforcement")
    await h.click(`${section} summary`)
    await ready(h, job)
    const saved = (await h.api("GET", "/api/ops/status")).body.jobs.find(row => row.name === "ras_drift")
    h.check((await h.text(job)).includes(panel.body.id) && !saved.enabled && saved.scope.panel_ids.join() === panel.body.id,
      "the selected scope survives reload with the job disabled")
  },
})
