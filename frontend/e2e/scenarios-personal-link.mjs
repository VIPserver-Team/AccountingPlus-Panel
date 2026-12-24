// Customer personal link, end to end (2026-12-10): created by the Administrator on a disposable customer, opened in a SIGNED-OUT browser on a
// phone-sized screen, stable when reopened, rotated (old link dead, new link alive), revoked (dead), and a guessed token tells nothing.
const OWNER = ["owner", "owner-password"]
const ready = (h, selector) => h.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: selector })
const openLink = async (h, href) => {                 // as a stranger: no admin token, no session data, then the link
  await h.signOut()
  const url = new URL(href)
  await h.goto(url.pathname + url.hash, { settle: 1200 })
  await h.waitFor("!!document.querySelector('[data-section=account], [data-step=invalid], [data-step=error], [data-step=limited]')", { label: "portal answered", timeout: 10000 })
  return h.eval("document.querySelector('[data-step=invalid], [data-step=error]') ? 'dead' : document.querySelector('[data-section=account]') ? 'open' : 'other'")
}
const dialogLink = async (h, customerId) => {
  await h.signIn(...OWNER)
  await h.goto(`/users/${customerId}`)
  await ready(h, '[data-action="personal-link"]')
  await h.click('[data-action="personal-link"]')
  await h.waitFor("!!document.querySelector('[data-field=link], [data-action=generate]')", { label: "link dialog" })
}

export const scenarios = [
  {
    id: "U31-personal-link", pkg: "U31", title: "Personal link: anonymous phone browser sees only that customer's page; stable link; rotate and revoke kill the old link; a guessed token reveals nothing",
    async run(h) {
      await h.setViewport(390, 844)
      await h.signIn(...OWNER)
      const root = (await h.api("GET", "/api/resellers")).body.items.find((r) => r.name === "Root") || (await h.api("GET", "/api/resellers")).body.items[0]
      const group = (await h.api("GET", "/api/groups")).body.items.find((g) => g.reseller_id === root.id) || (await h.api("GET", "/api/groups")).body.items[0]
      const name = "plink" + Date.now().toString(36)
      const made = await h.api("POST", "/api/customers", { reseller_id: root.id, group_id: group.id, username: name, password: "Plink-pass-2026" })
      h.check(made.status === 200, "a disposable customer is created", JSON.stringify(made.body).slice(0, 200))
      const customer = made.body
      const other = (await h.api("GET", "/api/customers?page_size=5&status=active")).body.items.find((c) => c.id !== customer.id)

      await dialogLink(h, customer.id)
      h.check(await h.visible('[data-action="generate"]'), "the Personal link dialog offers Create link")
      await h.click('[data-action="generate"]')
      await ready(h, '[data-field="link"]')
      const first = await h.eval("document.querySelector('[data-action=open-page]').getAttribute('href')")
      h.check(new URL(first).pathname === "/c" && new URL(first).hash.length > 40, "the link is /c#<token>: the token never reaches a server log")
      await h.click('[data-action="qr-link"]')
      h.check(await h.exists('[data-field="link-qr"] svg'), "Show QR draws the code")
      await h.shot("personal-link-dialog-390")

      h.check((await openLink(h, first)) === "open", "a signed-out phone browser opens the page")
      const page = await h.text("main, body")
      h.check(page.includes(name), "the page is this customer's")
      h.check(!other || !page.includes(other.username), "no other customer appears")
      h.check(!/owner|reseller|permission|admin/i.test(await h.eval("document.querySelector('nav') ? document.querySelector('nav').innerText : ''")), "no administration menu on the page")
      h.check(!(await h.eval("Object.keys(localStorage).some((k) => k === 'ng-token')")), "no administrator token in the browser")
      h.check((await h.eval("document.documentElement.scrollWidth - window.innerWidth")) <= 1, "the page fits a phone screen")
      await h.shot("personal-link-page-390")

      await dialogLink(h, customer.id)
      h.check((await h.eval("document.querySelector('[data-field=link]').value")) === first, "reopening the dialog gives the same link (stable)")
      await h.eval("window.confirm = () => true; 1")
      await h.click('[data-action="regenerate"]')
      await h.waitFor(`document.querySelector('[data-field=link]') && document.querySelector('[data-field=link]').value !== ${JSON.stringify(first)}`, { label: "new link" })
      const second = await h.eval("document.querySelector('[data-field=link]').value")
      h.check((await openLink(h, first)) === "dead", "after Rotate the old link no longer opens")
      h.check((await openLink(h, second)) === "open", "the new link opens")

      await dialogLink(h, customer.id)
      await h.eval("window.confirm = () => true; 1")
      await h.click('[data-action="revoke"]')
      await h.waitFor("!!document.querySelector('[data-action=generate]')", { label: "revoked" })
      h.check((await openLink(h, second)) === "dead", "after Revoke the link no longer opens")
      h.check((await openLink(h, "http://x/c#" + "A".repeat(43))) === "dead", "a guessed token gets the same answer as a revoked one")

      await h.setViewport(1440, 900)
      await h.signIn(...OWNER)
      await h.api("DELETE", `/api/customers/${customer.id}`)
    },
  },
]

scenarios.push({
  id: "U32-android-download", pkg: "U32", title: "Application: the Android card shows version, build, date, size, SHA-256 and signer; the APK downloads without sign-in; QR; mobile layout",
  async run(h) {
    await h.setViewport(390, 844)
    await h.signIn(...OWNER, { locale: "fa" })
    await h.goto("/application", { settle: 1500 })
    await h.waitFor("!!document.querySelector('[data-section=android-app]')", { label: "android card" })
    const info = (await h.api("GET", "/api/client-app/android")).body
    h.check((await h.text("[data-field=android-version]")).includes(info.version_name) && (await h.text("[data-field=android-version]")).includes(String(info.version_code)), "version name and build number are shown")
    h.check((await h.text("[data-field=android-date]")) === info.released_at, "release date is shown")
    h.check((await h.count("[data-action=download-apk]")) === info.files.length, "one download button per APK")
    h.check((await h.text("[data-section=android-app]")).includes(info.package), "the package name is shown")
    await h.click("[data-action=android-qr]")
    h.check(await h.exists("[data-field=android-qr] svg"), "the QR code is drawn")
    h.check((await h.eval("document.documentElement.scrollWidth - window.innerWidth")) <= 1, "no sideways scroll on a phone")
    await h.shot("android-card-390")
    const link = await h.text("[data-field=android-link]")
    await h.signOut()
    const got = await h.eval(`fetch(${JSON.stringify(link)}).then(async (r) => ({ status: r.status, type: r.headers.get('content-type'), size: (await r.arrayBuffer()).byteLength }))`)
    h.check(got.status === 200 && got.type === "application/vnd.android.package-archive", "the download link works without sign-in", JSON.stringify(got))
    h.check(got.size === info.files.find((f) => f.abi === "universal").size, "the universal APK is the one the link gives, byte count as listed")
    const missing = await h.eval("fetch('/api/download/android/not-listed.apk').then((r) => r.status)")
    h.check(missing === 404, "a file that is not in the release listing is never served")
  },
})

scenarios.push({
  id: "U33-search-form-memory", pkg: "U33", title: "Customer Search brings back each administrator's own last criteria (even hidden advanced ones are shown), and Clear empties them",
  async run(h) {
    await h.setViewport(1440, 900)
    await h.signIn("viewer1", "password")
    const adv = encodeURIComponent(JSON.stringify([{ field: "username", op: "contains", value: "no-such-customer-u33" }]))
    await h.goto(`/customer-search?adv=${adv}&run=1`, { settle: 1500 })
    await h.goto("/customer-search", { settle: 1200 })
    h.check((await h.eval("document.querySelector('[data-quick=username]').value")) === "no-such-customer-u33", "the last criteria of this login come back")
    await h.signIn("owner", "owner-password")
    await h.goto("/customer-search", { settle: 1200 })
    h.check((await h.eval("document.querySelector('[data-quick=username]').value")) !== "no-such-customer-u33", "another administrator does not get them")
    await h.signIn("viewer1", "password")
    await h.goto("/customer-search", { settle: 1200 })
    await h.click("[data-action=adv-clear]")
    await h.goto("/customer-search", { settle: 1200 })
    h.check((await h.eval("document.querySelector('[data-quick=username]').value")) === "", "after Clear the form starts empty")
  },
})
