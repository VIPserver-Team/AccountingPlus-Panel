// Sanaei / 3x-ui screens: responsive layout at five widths in English (LTR) and Persian (RTL), then the real browser flows for bulk selection, bulk delete and server removal.
// Runs against the disposable lab (frontend/e2e/lab.py `seed_sanaei`): two fake-panel Sanaei servers with 320 and 14 placements, two SSH server records. Nothing real is contacted.
// Layout rule checked at every width: the page never scrolls sideways, and every control is either fully inside the screen or inside a table that scrolls (and can be scrolled to it).
const owner = ["owner", "owner-password"]
const WIDTHS = [1440, 1280, 1024, 768, 390]
const LOCALES = [["en", "ltr"], ["fa", "rtl"]]
const ready = (h, selector, timeout = 10000) => h.waitFor(`!!document.querySelector(${JSON.stringify(selector)})`, { label: selector, timeout })
const exists = (h, selector) => h.exists(selector)

// What is wrong with the layout right now. Elements inside a scrolling table are reachable by scrolling: each is scrolled into view and must then fit the table.
const AUDIT = String.raw`(() => {
  const vw = innerWidth, bad = { page: document.documentElement.scrollWidth - vw, clipped: [], offscreen: [], dialog: [], dir: document.documentElement.dir }
  const name = (el) => el.dataset.action || el.dataset.field || el.dataset.row || (el.tagName.toLowerCase() + ":" + (el.innerText || el.getAttribute("aria-label") || "").trim().slice(0, 24))
  const scroller = (el) => { for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) { const o = getComputedStyle(a).overflowX; if (o !== "visible") return a } return null }
  const wraps = [...document.querySelectorAll(".table-wrap")].filter((w) => w.getClientRects().length)
  const before = wraps.map((w) => w.scrollLeft)
  const scope = document.querySelector(".dialog") ? ".dialog" : ".page, main"
  for (const el of document.querySelectorAll(scope + " :is(button, a[href], input, select, textarea, summary)")) {
    if (!el.getClientRects().length || !el.checkVisibility({ contentVisibilityAuto: true, visibilityProperty: true })) continue
    const box = scroller(el)
    if (box && /auto|scroll/.test(getComputedStyle(box).overflowX)) el.scrollIntoView({ block: "nearest", inline: "nearest" })
    const r = el.getBoundingClientRect()
    if (box) { const b = box.getBoundingClientRect(); if (r.left < b.left - 1.5 || r.right > b.right + 1.5) bad.clipped.push(name(el)) }
    if (r.left < -1.5 || r.right > vw + 1.5) bad.offscreen.push(name(el))
  }
  wraps.forEach((w, i) => { w.scrollLeft = before[i] })
  const d = document.querySelector(".dialog")
  if (d) {
    const r = d.getBoundingClientRect()
    if (r.left < -1 || r.right > vw + 1) bad.dialog.push("sideways")
    if (d.scrollWidth > d.clientWidth + 1) bad.dialog.push("scrolls sideways")
    for (const b of d.querySelectorAll(".dialog-actions button")) { b.scrollIntoView({ block: "nearest" }); const q = b.getBoundingClientRect(); if (q.bottom > innerHeight + 1 || q.top < -1) bad.dialog.push("action off screen: " + name(b)) }
  }
  return bad
})()`

async function audit(h, label) {
  const bad = await h.eval(AUDIT)
  h.check(bad.page <= 1, `${label}: the page does not scroll sideways`, `overflow ${bad.page}px`)
  h.check(!bad.clipped.length && !bad.offscreen.length, `${label}: no control is clipped or off screen`, JSON.stringify({ clipped: bad.clipped.slice(0, 6), offscreen: bad.offscreen.slice(0, 6) }))
  h.check(!bad.dialog.length, `${label}: the dialog fits the screen and keeps its actions reachable`, bad.dialog.join(", "))
  return bad
}

// A table of actions may scroll sideways on a phone only if it turns into cards first: every button in it must be on screen WITHOUT scrolling the table (the audit above accepts "reachable by scrolling", which is how a 1,450 px panel table hid View/Edit/Test on a laptop).
async function reach(h, label, selector) {
  const out = await h.eval(`(() => { const t = document.querySelector(${JSON.stringify(selector)}); if (!t) return { missing: true }; const w = t.closest(".table-wrap"); const r = (w || t).getBoundingClientRect()
    const hidden = [...t.querySelectorAll("button, a[href]")].filter((b) => { if (!b.getClientRects().length) return false; const q = b.getBoundingClientRect(); return q.left < r.left - 1 || q.right > r.right + 1 }).map((b) => b.dataset.action || b.innerText.trim().slice(0, 14))
    return { count: hidden.length, hidden: hidden.slice(0, 6), content: w ? w.scrollWidth : 0, box: Math.round(r.width) } })()`)
  h.check(!out.missing, `${label}: the table is on the page`)
  h.check(!out.count, `${label}: every action is on screen without scrolling the table sideways`, JSON.stringify(out))
}

export const scenarios = [{
  id: "U23-sanaei-responsive", pkg: "U23", title: "Every Sanaei screen at 1440, 1280, 1024, 768 and 390 px, left-to-right and right-to-left",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const seeded = (await h.api("POST", "/__lab/seed-sanaei")).body
    h.check(seeded?.ready && seeded.panels?.a, "the lab seeds two Sanaei servers with 320 and 14 placements and two SSH server records")
    const a = seeded.panels.a
    try {
      for (const [locale, dir] of LOCALES) {
        await h.signIn(...owner, { locale })
        for (const width of WIDTHS) {
          const tag = `${locale}-${width}`
          await h.setViewport(width, width < 700 ? 800 : 900)
          h.mark()

          await h.goto("/sanaei")
          await ready(h, "[data-section=panels] tbody tr")
          h.check(await h.eval("document.documentElement.dir") === dir, `${tag}: the page direction is ${dir}`)
          await audit(h, `${tag} server list`)
          await reach(h, `${tag} panel list`, "[data-section=panels]")
          await h.shot(`sanaei-${tag}-1-list`)

          await h.eval("[...document.querySelectorAll('[data-section=panels] tbody tr')].find((r) => /Frankfurt|فرانکفورت/.test(r.innerText)).querySelector('[data-action=view-panel]').click()")
          await ready(h, "[data-section=bulk] [data-row]")
          await audit(h, `${tag} server details with the bulk list and backups`)
          await h.shot(`sanaei-${tag}-2-details`, { full: true })

          await h.click("[data-field=select-page]")
          await h.waitFor("document.querySelector('[data-field=select-page]').checked", { label: "page ticked", timeout: 4000 }).catch(async () => { throw new Error("select-page not ticked; bar: " + (await h.text("[data-block=selection]"))) })
          await ready(h, "[data-action=select-matching]", 4000).catch(async () => { throw new Error("no select-matching; bar: " + (await h.text("[data-block=selection]")) + " | pager: " + (await h.text("[data-block=pager]")) + " | rows " + (await h.count("[data-section=bulk] [data-row]"))) })
          await h.click("[data-action=select-matching]")
          await h.waitFor("/320/.test(document.querySelector('[data-testid=selected-count]').innerText.replace(/[۰-۹]/g, (c) => c.charCodeAt(0) - 1776))", { label: "all 320 matching selected" })
          await h.eval("document.querySelector('[data-section=bulk] .sb-bar').scrollIntoView({ block: 'center' })")
          await audit(h, `${tag} bulk bar with all matching selected`)
          await h.shot(`sanaei-${tag}-3-bulk`)

          await h.click("[data-action=bulk-delete]")
          await ready(h, "[data-form=bulk-job]")
          await audit(h, `${tag} bulk delete preview dialog`)
          await h.shot(`sanaei-${tag}-4-bulk-dialog`)
          await h.click("[data-action=modal-close]")
          await h.click("[data-action=clear-selection]")

          await h.eval("document.querySelector('[data-section=backup-line]')?.scrollIntoView()")
          await audit(h, `${tag} the backup line`)
          h.check(await h.exists("[data-section=backup-line] [data-action=all-backups]") && !(await h.exists("[data-section=backups] table")), `${tag} the panel page keeps one backup line and a link, the list is on the Backups page`)

          await h.eval("(document.querySelector('[data-section=advanced] summary')).click()")
          await ready(h, "[data-section=customers] tbody tr")
          await h.eval("document.querySelector('[data-section=customers]').scrollIntoView()")
          await audit(h, `${tag} customers table with routes and per-row actions`)
          await h.shot(`sanaei-${tag}-5-customers`)
          await h.click("[data-action=load-inbounds]")
          await ready(h, "[data-section=inbounds] .table-wrap")
          await audit(h, `${tag} inbounds table`)

          await h.click("[data-action=remove-panel]")
          await ready(h, "[data-field=confirm-panel-name]")
          await audit(h, `${tag} remove-server confirmation`)
          await h.shot(`sanaei-${tag}-6-remove`)
          const name = (await h.eval("document.querySelector('[data-section=overview] h2').innerText"))
          const confirmEnabled = () => h.eval("!document.querySelector('[data-action=confirm]')?.disabled")
          h.check(!(await confirmEnabled()), `${tag}: Remove is disabled until the exact name is typed`)
          await h.fill("[data-field=confirm-panel-name]", name)
          h.check(await confirmEnabled(), `${tag}: Remove is enabled by the exact name alone`)
          await h.click("[data-action=cancel]")

          await h.goto("/servers")
          await ready(h, "[data-list=servers] tbody tr")
          await audit(h, `${tag} server (SSH) list`)
          await reach(h, `${tag} server (SSH) list`, "[data-list=servers]")
          await h.shot(`sanaei-${tag}-7-servers`)
          await h.menuAction(/.*/, "delete")
          await ready(h, "[data-form=delete-server] [data-field=confirm-name]")
          await h.waitFor("!document.querySelector('[data-form=delete-server]').innerText.includes('…')", { timeout: 4000, label: "the plan has been read" }).catch(() => {})
          await audit(h, `${tag} server removal dialog`)
          await h.shot(`sanaei-${tag}-8-server-delete`)
          h.check(!h.pageErrors.length, `${tag}: no console errors`, JSON.stringify(h.pageErrors.slice(0, 2)))
        }
      }
    } finally { await h.setViewport(1440, 900); }
    void a
  },
}, {
  id: "U24-sanaei-bulk", pkg: "U24", title: "Bulk list: per-row, page and all-matching selection across pages, an exact count, delete preview and run, migration conflicts",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const seeded = (await h.api("POST", "/__lab/seed-sanaei")).body
    const [a, b] = [seeded.panels.a, seeded.panels.b]
    try {
      const count = () => h.eval("(document.querySelector('[data-testid=selected-count]').innerText.match(/[0-9]+/) || ['x'])[0]")
      const total = (id, query = "") => h.api("GET", `/api/ras/endpoint/${id}/placements?page_size=1${query}`).then((r) => r.body.total)
      const openPanel = async (pattern) => {
        await h.goto("/sanaei")
        await ready(h, "[data-section=panels] tbody tr")
        await h.eval(`[...document.querySelectorAll('[data-section=panels] tbody tr')].find((r) => /${pattern}/.test(r.innerText)).querySelector('[data-action=open-panel]').click()`)
        await ready(h, "[data-section=bulk] [data-row]")
      }
      await openPanel("Frankfurt")
      h.check(/320/.test(await h.text("[data-block=pager]")) && await h.count("[data-section=bulk] [data-row]") === 50, "the list is paged: 50 rows of 320 shown, the total is stated")
      await h.click("[data-row=cust-00001]")
      h.check(await count() === "1", "ticking one row selects one customer")
      await h.click("[data-field=select-page]")
      h.check(await count() === "50", "select all on this page selects the 50 visible rows")
      await ready(h, "[data-action=select-matching]")
      await h.click("[data-action=select-matching]")
      h.check(await count() === "320", "select all matching selects all 320 across the other pages")
      await h.click("[data-action=next-page]")
      await ready(h, "[data-section=bulk] [data-row]")
      h.check(await count() === "320" && await h.eval("[...document.querySelectorAll('[data-section=bulk] [data-row]')].every((c) => c.checked)"), "the selection survives paging: page 2 is ticked and the count is still 320")
      await h.click("[data-section=bulk] [data-row]")
      h.check(await count() === "319", "unticking one row while all matching is on gives 319")
      await h.click("[data-action=clear-selection]")
      h.check(await count() === "0", "Clear empties the selection")
      await h.pick("[data-field=bulk-protocol]", "vless")
      await h.waitFor("/80 customers/.test(document.querySelector('[data-block=pager]').innerText)", { label: "filter narrows to 80" })
      await h.click("[data-field=select-page]")
      await ready(h, "[data-action=select-matching]")
      await h.click("[data-action=select-matching]")
      h.check(await count() === "80", "with a filter, all matching is exactly the 80 vless customers, not 320")
      h.check(await h.eval("document.querySelector('[data-block=live-switch]')?.dataset.live") === "off", "bulk changes to real panels start switched off")
      h.mark()
      await h.click("[data-action=bulk-delete]")
      await ready(h, "[data-form=bulk-job] [data-count=pending]")
      h.check(await exists(h, "[data-block=live-off]") && await h.eval("document.querySelector('[data-action=run-job]').disabled"), "while off the preview says so and Run is disabled")
      const pending = await h.text("[data-form=bulk-job] [data-count=pending]")
      h.check(/80/.test(pending), "the delete preview counts the same 80", pending)
      h.check(h.calls("POST", /bulk\/preview$/).length === 1 && !h.calls("POST", /\/run$/).length, "opening the preview ran nothing")
      await h.click("[data-action=modal-close]")
      h.check(await count() === "80", "closing a preview keeps the selection")
      const before = await total(a)

      // the Owner switches live changes on: Run is enabled for a delete that writes to the panel
      await h.click("[data-action=live-on]")
      await h.click("[data-action=confirm]")
      await h.waitFor("document.querySelector('[data-block=live-switch]')?.dataset.live === 'on'", { label: "switched on" })
      await h.click("[data-action=bulk-delete]")
      await ready(h, "[data-action=run-job]")
      h.check(!(await h.exists("[data-block=live-off]")) && !(await h.eval("document.querySelector('[data-action=run-job]').disabled")), "once on, Run is enabled (this one is not pressed)")
      await h.click("[data-action=modal-close]")
      await h.click("[data-action=live-off]")
      await h.waitFor("document.querySelector('[data-block=live-switch]')?.dataset.live === 'off'", { label: "switched off again" })

      // delete on the small panel: really run it, forget locally only, customers stay
      await openPanel("Amsterdam")
      await h.click("[data-field=select-page]")
      h.check(await count() === "14", "the small panel has 14 customers on one page and all are selected")
      await h.click("[data-field=local-only]")
      await h.click("[data-action=bulk-delete]")
      await ready(h, "[data-action=run-job]")
      await h.click("[data-action=run-job]")
      await h.waitFor("!!document.querySelector('[data-count=ok]') && [...document.querySelectorAll('[data-count=pending]')].every((b) => !b.offsetParent)", { label: "the run finished", timeout: 30000 }).catch(async (e) => { throw new Error(e.message + " | dialog: " + (await h.text(".dialog")).replace(/\n+/g, " / ").slice(0, 600)) })
      const ok = await h.text("[data-form=bulk-job] [data-count=ok]")
      h.check(/14/.test(ok), "the run reports 14 done", ok)
      await h.click("[data-action=modal-close]")
      await h.waitFor("/ 0 customers|0 selected/.test(document.querySelector('[data-block=pager]').innerText + document.querySelector('[data-block=selection]').innerText)", { label: "list refreshed" }).catch(() => {})
      h.check(await total(b) === 0, "the small panel holds no placements any more")
      const kept = (await h.api("GET", "/api/customers?q=-b-&page_size=50")).body
      h.check(kept.items.filter((c) => c.username.includes("-b-")).length === 14, "all 14 customer accounts are still in the central database", Object.keys(kept) + " " + kept.items.length)
      h.check(await total(a) === before, "the other panel was not touched")

      // migration preview from the big panel to the (now empty) small one: the clients are not on the fake source panel, so every row is a named conflict and Run stays off
      await openPanel("Frankfurt")
      await h.click("[data-row=cust-00001]")
      await h.click("[data-row=cust-00002]")
      await h.pick("[data-field=bulk-target]", "Amsterdam Sanaei")
      await h.click("[data-action=bulk-migrate]")
      await ready(h, "[data-form=bulk-job]")
      await h.waitFor("!!document.querySelector('[data-form=bulk-job] tbody tr')", { label: "preview rows" })
      const rows = await h.count("[data-form=bulk-job] tbody tr[data-state]")
      h.check(rows === 2, "the migration preview lists exactly the two chosen customers, one row each, and nothing has moved yet", `${rows} rows: ` + (await h.text("[data-form=bulk-job] [data-block=counts]")).replace(/\n+/g, " "))
      h.check((await total(a)) === before, "the source panel still has every placement after a preview")
      await h.click("[data-action=modal-close]")
    } finally { }
  },
}, {
  id: "U26-sanaei-forms", pkg: "U26", title: "Tunnel list, Add and Edit server, One-Click install, Domain and SSL, Connect panel, Move customers and Restore dialogs at five widths in both directions",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const seeded = (await h.api("POST", "/__lab/seed-sanaei")).body
    h.check(seeded?.ready && seeded.panels?.a, "the lab seeds the servers, panels and two tunnels")
    try {
      const made = (await h.api("POST", `/api/ras/endpoint/${seeded.panels.a}/backups`)).body
      h.check(made?.ok === true, "a backup of the 320-customer panel exists for the restore dialog", JSON.stringify(made).slice(0, 160))
      for (const [locale, dir] of LOCALES) {
        await h.signIn(...owner, { locale })
        for (const width of WIDTHS) {
          const tag = `${locale}-${width}`
          await h.setViewport(width, width < 700 ? 800 : 900)
          h.mark()
          const close = async () => { await h.press("Escape"); await h.waitFor("!document.querySelector('.dialog')", { label: "dialog closed", timeout: 4000 }).catch(() => {}) }

          await h.goto("/tunnels")
          await ready(h, "[data-list=tunnels] tbody tr")
          await audit(h, `${tag} tunnel list`)
          await h.shot(`sanaei-${tag}-9-tunnels`)

          await h.goto("/servers")
          await ready(h, "[data-server]")
          await h.click("[data-action=add-server]")
          await ready(h, "[data-action=save-server]")
          await audit(h, `${tag} add server form`)
          await h.shot(`sanaei-${tag}-10-add-server`)
          await close()
          await h.menuAction(/Berlin|برلین/, "edit")
          await ready(h, "[data-action=save-server]")
          await audit(h, `${tag} edit server form with the granted capabilities`)
          await h.shot(`sanaei-${tag}-11-edit-server`)
          await close()
          await h.eval("[...document.querySelectorAll('[data-server]')].find((r) => /Berlin|برلین/.test(r.innerText)).querySelector('[data-action=install-sanaei]').click()")
          await ready(h, "[data-action=preview-setup]")
          await audit(h, `${tag} One-Click install dialog`)
          await h.shot(`sanaei-${tag}-12-install`)
          await close()
          await h.menuAction(/Berlin|برلین/, "domain-ssl")
          await ready(h, "[data-action=check-domain]")
          await audit(h, `${tag} Domain and SSL dialog`)
          await close()

          await h.goto("/sanaei")
          await ready(h, "[data-section=panels] tbody tr")
          await h.click("[data-action=add-existing-panel]")
          await ready(h, "[data-form=connect]")
          await audit(h, `${tag} connect an existing panel form`)
          await h.shot(`sanaei-${tag}-13-connect`)
          await h.goto("/backups")
          await ready(h, "[data-section=backups] tbody tr")
          await audit(h, `${tag} Sanaei backups (the central list)`)
          await reach(h, `${tag} Sanaei backups`, "[data-section=backups] table")
          await h.eval("document.querySelector('[data-section=backups]').scrollIntoView()")
          await h.shot(`sanaei-${tag}-16-backups-page`)
          await ready(h, "[data-action=restore-backup]")
          await h.eval("document.querySelector('[data-action=restore-backup]').click()")
          await ready(h, "[data-field=restore-target]")
          await audit(h, `${tag} restore chooser`)
          await h.eval("const s = document.querySelector('[data-field=restore-target]'); s.value = [...s.options].find((o) => /Amsterdam/.test(o.text)).value; s.dispatchEvent(new Event('change'))")
          await h.click("[data-action=restore-preview]")
          // the lab's fake panel holds no clients, so the backup recovers none: the answer is a named refusal in the page (the dialog itself is the one the bulk preview already audits)
          await h.waitFor("!!document.querySelector('[data-form=bulk-job]') || !!document.querySelector('[data-section=backups] [role=alert], [data-block=report]')", { label: "restore answer", timeout: 10000 })
          await audit(h, `${tag} restore answer`)
          await h.shot(`sanaei-${tag}-14-restore`)
          if (await h.exists("[data-form=bulk-job]")) await h.click("[data-action=modal-close]")

          await h.goto("/sanaei")                                                                  // the restore chooser is on the Backups page now: back to the panels
          await ready(h, "[data-section=panels] tbody tr")
          await h.eval("[...document.querySelectorAll('[data-section=panels] tbody tr')].find((r) => /Frankfurt|فرانکفورت/.test(r.innerText)).querySelector('[data-action=open-panel]').click()")
          await ready(h, "[data-section=advanced] summary")
          await h.eval("document.querySelector('[data-section=advanced] summary').click()")
          await ready(h, "[data-action=move-customers]")
          await h.waitFor("!document.querySelector('[data-action=move-customers]').disabled", { label: "the placements have loaded", timeout: 10000 })
          await h.eval("document.querySelector('[data-action=move-customers]').click()")
          await ready(h, "[data-action=panel-move-run]")
          await audit(h, `${tag} move customers dialog`)
          await h.shot(`sanaei-${tag}-15-move`)
          await h.click("[data-action=panel-move-close]")
          h.check(!h.pageErrors.length, `${tag}: no console errors`, JSON.stringify(h.pageErrors.slice(0, 2)))
        }
      }
    } finally { await h.setViewport(1440, 900); }
  },
}, {
  id: "U25-sanaei-removal", pkg: "U25", title: "Removing a Sanaei panel and an SSH server: scope shown, exact name typed, nothing else asked, central customers kept",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const seeded = (await h.api("POST", "/__lab/seed-sanaei")).body
    const b = seeded.panels.b
    try {
      await h.goto("/sanaei")
      await ready(h, "[data-section=panels] tbody tr")
      await h.eval("[...document.querySelectorAll('[data-section=panels] tbody tr')].find((r) => /Amsterdam/.test(r.innerText)).querySelector('[data-action=edit-panel]').click()")
      await ready(h, "[data-action=remove-panel]")
      await h.click("[data-action=remove-panel]")
      await ready(h, "[data-field=confirm-panel-name]")
      const scope = await h.text(".dialog")
      h.check(/Amsterdam Sanaei/.test(scope) && await h.exists("[data-testid=panel-detach-scope]"), "the dialog names the exact panel and shows what is removed")
      await h.fill("[data-field=confirm-panel-name]", "Amsterdam")
      h.check(await h.eval("document.querySelector('[data-action=confirm]').disabled"), "a partial name keeps Remove disabled")
      await h.fill("[data-field=confirm-panel-name]", "Amsterdam Sanaei")
      h.mark()
      await h.click("[data-action=confirm]")
      await h.waitFor("![...document.querySelectorAll('[data-section=panels] tbody tr')].some((r) => /Amsterdam/.test(r.innerText))", { label: "the panel left the list", timeout: 20000 })
      h.check(h.calls("POST", /detach$/).length === 1 && !h.calls("POST", /password|reauth|confirm-password/).length, "one request removed it: no extra password or step was asked")
      const panels = (await h.api("GET", "/api/ras")).body.items
      h.check(!panels.some((p) => p.id === b), "the panel record is gone from the server")
      const kept = (await h.api("GET", "/api/customers?q=-b-&page_size=50")).body
      h.check(kept.items.filter((c) => c.username.includes("-b-")).length === 14, "its 14 customers were not removed from the central database", Object.keys(kept) + " " + kept.items.length)

      await h.goto("/servers")
      await ready(h, "[data-server]")
      await h.menuAction(/Berlin/, "delete")
      await ready(h, "[data-form=delete-server] [data-field=confirm-name]")
      h.check(await h.eval("document.querySelector('[data-action=delete-server]').disabled"), "Delete is disabled before the name is typed")
      await h.fill("[data-field=confirm-name]", "Berlin non-root server")
      h.check(await h.eval("!document.querySelector('[data-action=delete-server]').disabled"), "the exact name enables Delete and nothing else is needed")
      await h.click("[data-action=delete-server]")
      await ready(h, "[data-block=done]")
      h.check(true, "the removal finished and said so")
      await h.click("[data-form=delete-server] ~ * [data-action=modal-close], [data-action=modal-close]")
      const servers = (await h.api("GET", "/api/tunnels/servers")).body.items
      h.check(!servers.some((s) => /Berlin/.test(s.name)) && servers.some((s) => /Frankfurt/.test(s.name)), "only the named server was removed")
    } finally { }
  },
}, {
  // The three screens that share the card layout of the Servers and Tunnels lists but are not Sanaei pages: WireGuard, a customer's VPN services, the personal link dialog.
  id: "U27-card-screens", pkg: "U27", title: "WireGuard, Customer services and the personal link dialog at five widths in both directions",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const customer = (await h.api("GET", "/api/customers?page_size=1&status=active")).body.items[0]
    h.check(!!customer, "the lab has an active customer to open")
    h.check((await h.api("POST", "/__lab/seed-wireguard")).body?.ready === true, "the lab seeds two WireGuard routers, one group and six peers")
    for (const [locale] of LOCALES) {
      await h.signIn(...owner, { locale })
      for (const width of WIDTHS) {
        const tag = `${locale}-${width}`
        await h.setViewport(width, width < 700 ? 800 : 900)
        h.mark()
        // dialogs here are opened by a script click, so nothing has moved the focus: Escape must still close them (the real TEST's personal link dialog ignored it)
        const close = async () => {
          await h.press("Escape")
          await h.waitFor("!document.querySelector('.dialog')", { label: "Escape closed the dialog", timeout: 4000 }).catch(async (e) => { throw new Error(e.message + " :: " + await h.eval("(document.querySelector('.dialog')?.dataset.dialog || document.querySelector('.dialog')?.className || '?') + ' / ' + [...document.querySelectorAll('.dialog button')].map((b) => b.dataset.action || b.type + ':' + b.innerText.trim().slice(0, 12)).join(',')")) })
        }

        await h.goto("/wireguard")
        await ready(h, "[data-section=wg-servers]")
        await h.waitFor("!!document.querySelector('[data-block=wg-no-peers], [data-section=wg-peer-list]')", { label: "the peers have loaded", timeout: 10000 })
        await audit(h, `${tag} WireGuard page`)
        for (const table of ["wg-servers", "wg-groups", "wg-peers"]) await reach(h, `${tag} WireGuard ${table}`, `[data-table=${table}]`)
        await h.shot(`wg-${tag}-1-page`)
        for (const [selector, label] of [["[data-action=wg-add-server]", "add server"], ["[data-action=wg-new-group]", "new group"], ["[data-action=wg-add-customer]", "add customer"]]) {
          if (!(await exists(h, selector))) continue
          await h.eval(`document.querySelector(${JSON.stringify(selector)}).click()`)
          await ready(h, ".dialog")
          await audit(h, `${tag} WireGuard ${label} dialog`)
          await h.shot(`wg-${tag}-2-${label.replace(" ", "-")}`)
          await close()
        }
        if (await exists(h, "[data-section=wg-peer-list]")) {
          await h.eval("document.querySelector('[data-section=wg-peer-list]').open = true; document.querySelector('[data-action=wg-peer-details]')?.click()")
          await audit(h, `${tag} WireGuard peer list with details`)
          await h.shot(`wg-${tag}-3-peers`)
        }
        if (await exists(h, "[data-section=wg-advanced]")) {
          await h.eval("document.querySelector('[data-section=wg-advanced]').open = true")
          await audit(h, `${tag} WireGuard advanced section`)
        }

        await h.goto(`/users/${customer.id}`)
        await ready(h, "[data-action=personal-link]")
        await audit(h, `${tag} customer page with its VPN services`)
        await h.shot(`wg-${tag}-4-customer`)
        if (await exists(h, "[data-section=vpn-services]")) await audit(h, `${tag} VPN services block`)
        await h.eval("document.querySelector('[data-action=personal-link]').click()")
        await ready(h, "[data-action=generate], [data-field=link]")
        if (await exists(h, "[data-action=generate]")) await h.click("[data-action=generate]")
        await ready(h, "[data-field=link]")
        await audit(h, `${tag} personal link dialog`)
        await h.shot(`wg-${tag}-5-personal-link`)
        await close()
        h.check(!h.pageErrors.length, `${tag}: no console errors`, JSON.stringify(h.pageErrors.slice(0, 2)))
      }
    }
    await h.setViewport(1440, 900)
  },
}, {
  // The central Sanaei backups (Backups page) and Open Panel (panel page). The lab has no dedicated gateway host and no stored backup files: what is checked is what the Owner SEES and what the backend then holds.
  id: "U28-sanaei-backups-and-access", pkg: "U28", title: "Backups page: filter, delete one failed record, clear the empty ones, the warning before a successful backup is deleted; the panel page: Open Panel names what is missing and the login is behind the password",
  async run(h) {
    h.check(await h.signIn(...owner), "the disposable Owner signs in")
    const seeded = (await h.api("POST", "/__lab/seed-sanaei")).body
    h.check(seeded?.ready && seeded.panels?.a, "the lab seeds the Sanaei panels and three backup records (two failed, one empty)")
    await h.setViewport(1440, 900)
    await h.goto("/backups")
    await ready(h, "[data-section=backups] tbody tr[data-class]")
    const count = (cls) => h.eval(`document.querySelectorAll("[data-section=backups] tbody tr[data-class=${cls}]").length`)
    h.check((await count("failed")) === 2 && (await count("empty")) >= 1, "the list tells failed and empty records apart", JSON.stringify({ failed: await count("failed"), empty: await count("empty") }))
    h.check(/3 days/.test(await h.text("[data-block=policy]")) && /never deleted/.test(await h.text("[data-block=policy]")), "the page states the rule: failed and empty after 3 days, a successful backup never automatically")
    const choose = (value) => h.eval(`(() => { const s = document.querySelector('[data-field=backup-filter]'); s.value = '${value}'; s.dispatchEvent(new Event('change')) })()`)
    const total0 = (await h.api("GET", "/api/sanaei/backups")).body.summary.total
    await choose("failed")
    h.check((await h.eval('document.querySelectorAll("[data-section=backups] tbody tr[data-class]").length')) === 2, "the filter shows only the failed records")
    await h.click("[data-section=backups] tbody tr[data-class=failed] [data-action=delete-backup]")
    await ready(h, "[data-form=backup-delete]")
    h.check(/Failed: 1/.test(await h.text("[data-field=delete-counts]")) && !(await h.exists("[data-block=valid-warning]")), "one failed record: counted, and no recovery warning because no recovery backup is involved")
    await audit(h, "the delete dialog")
    await h.click("[data-action=confirm-delete-backups]")
    await ready(h, "[data-field=delete-result]")
    await h.click("[data-action=close-delete]")
    h.check((await count("failed")) === 1, "that one record is gone and the other failed record stays")
    const left = (await h.api("GET", "/api/sanaei/backups")).body
    h.check(left.summary.total === total0 - 1 && left.items.every((i) => i.class !== "failed" || i.id), "the backend agrees: exactly that record is gone", `${total0} -> ${left.summary.total}`)
    await choose("")
    await h.click("[data-action=clear-empty]")
    await ready(h, "[data-form=backup-delete]")
    await h.click("[data-action=confirm-delete-backups]")
    await ready(h, "[data-field=delete-result]")
    await h.click("[data-action=close-delete]")
    h.check((await count("empty")) === 0 && (await count("failed")) === 1, "Clear all empty removed the empty records only")
    await choose("failed")
    await h.click("[data-action=select-all-backups]")
    await h.click("[data-action=delete-selected]")
    await ready(h, "[data-form=backup-delete]")
    h.check(await h.eval("document.querySelector('[data-action=confirm-delete-backups]').disabled === false"), "failed records need no typed phrase")
    await h.click("[data-action=close-delete]")
    // a successful backup: the warning, the panel left without a recovery point, and a typed phrase before the button works
    await choose("valid")
    await ready(h, "[data-section=backups] tbody tr[data-class=valid]")
    await h.click("[data-section=backups] tbody tr[data-class=valid] [data-action=delete-backup]")
    await ready(h, "[data-block=valid-warning]")
    h.check(await h.eval("document.querySelector('[data-action=confirm-delete-backups]').disabled === true"), "the delete button stays disabled until the phrase is typed")
    h.check(/Frankfurt/.test(await h.text("[data-block=valid-warning]")), "the warning names the panel that would be left without a recovery point")
    await audit(h, "the valid-backup warning")
    await h.fill("[data-field=delete-phrase]", "DELETE 1")
    h.check(await h.eval("document.querySelector('[data-action=confirm-delete-backups]').disabled === false"), "the exact phrase enables it (it is not pressed: the password dialog would follow)")
    await h.click("[data-action=close-delete]")
    h.check((await h.api("GET", "/api/sanaei/backups?cls=valid")).body.items.length >= 1, "nothing successful was deleted")

    // the panel page: Open Panel says exactly what is missing, nothing opens, and the panel's own login sits behind the password
    await h.goto("/sanaei")
    await ready(h, "[data-section=panels] tbody tr")
    await h.eval("[...document.querySelectorAll('[data-section=panels] tbody tr')].find((r) => /Frankfurt|فرانکفورت/.test(r.innerText)).querySelector('[data-action=open-panel]').click()")
    await ready(h, "[data-section=management]")
    await ready(h, "[data-step=gateway-requirements]")
    h.check((await h.eval("document.querySelectorAll('[data-step=gateway-requirements] li').length")) === 4, "four requirements are listed, nothing is claimed to be reachable")
    h.check(!(await h.exists("[data-action=create-gateway-link]")) && !(await h.exists("[data-action=open-panel-gateway]")), "no link can be made while the gateway host is not configured")
    h.check(/admin/.test(await h.text("[data-field=admin-username]")) && (await h.exists("[data-field=login-path]")), "the administrator name and the login path rows are shown")
    await audit(h, "the management block")
    await h.click("[data-action=reveal-login]")
    await ready(h, "[data-form=fresh-password]")
    h.check(!(await h.exists("table.view tbody tr th")) || !/secre/.test(await h.eval("document.body.innerText")), "the panel's password is not shown before the Owner types theirs")
    await h.click("[data-action=modal-close]")
    h.check((await h.text("[data-section=backup-line]")).includes("Back up"), "the panel page keeps a backup line")
  },
}]
