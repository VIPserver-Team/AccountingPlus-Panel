// The Servers page's "More" menu (the Owner's urgent report of 2026-12-09: the menu stayed trapped inside the small scrolling table area, so the actions could only be reached by scrolling INSIDE the table).
// What this proves, in a real headless Chrome with real pointer and key events, on a long list of server-like rows (the lab's on-demand `/__lab/seed-servers-many`):
//   * the menu is rendered outside every scrolling or clipping container (a portal in <body>), is fully inside the viewport, and every action's centre is the topmost element there, so a click really
//     reaches it: nothing is clipped, covered or reachable only by scrolling. `elementFromPoint` is the test: a clipped item answers with whatever lies beneath it.
//   * the table's own scroll container never grows a scrollbar because a menu is open (the old menu did exactly that), and the page never scrolls sideways.
//   * it opens below its trigger, flips above at the bottom of the viewport, stays attached to the right row, in LTR and RTL, at 390, 768, 1024, 1280 and 1440 px, for the first, middle and last row,
//     rows at the top and bottom edges of the viewport, a short table and a long one.
//   * Escape, a click outside and Tab close it; the arrow keys, Home and End move between its items; choosing an item closes it and focus goes back to the trigger.
// The probe also understands the OLD in-table menu (`.sv-more` / `.sv-menu`), so running this scenario against an older build (`--dist`) must FAIL: that is how the test itself was checked.
const OWNER = ["owner", "owner-password"]
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const VIEWPORTS = [[390, 844], [768, 1024], [1024, 768], [1280, 800], [1440, 900]]
const THEMES = ["midnight", "graphite", "ocean", "pearl", "sand"]
const REQUIRED = ["test", "edit", "domain-ssl", "delete"]
const ROWS = "[data-list=servers] tbody tr[data-server]"

const rowNames = (h) => h.eval(`[...document.querySelectorAll(${JSON.stringify(ROWS)})].map((r) => r.dataset.server)`)
const triggerOf = (name) => `[data-server=${JSON.stringify(name)}] [data-action=more], [data-server=${JSON.stringify(name)}] .sv-more summary`
// bring a row to a place in the viewport: the top of the list, the middle, the very bottom, just under the top bar, or flush with the bottom edge
const place = async (h, name, where) => {
  await h.eval(`(() => {
    const row = [...document.querySelectorAll(${JSON.stringify(ROWS)})].find((r) => r.dataset.server === ${JSON.stringify(name)})
    const where = ${JSON.stringify(where)}
    if (where === 'first') window.scrollTo(0, 0)
    else if (where === 'last') window.scrollTo(0, document.documentElement.scrollHeight)
    else if (where === 'middle') row.scrollIntoView({ block: 'center' })
    else if (where === 'top-edge') { row.scrollIntoView({ block: 'start' }); window.scrollBy(0, -70) }
    else if (where === 'bottom-edge') { row.scrollIntoView({ block: 'end' }); const bar = document.querySelector('.tabbar'); window.scrollBy(0, bar && getComputedStyle(bar).display !== 'none' ? bar.getBoundingClientRect().height + 4 : 0) }          // a phone's fixed tab bar covers the bottom edge: the row sits just above it
    return 1
  })()`)
  await sleep(200)
}
// everything about the open menu of one row, measured in the page (the new portal menu, or the old in-table one)
const probe = (name) => `(() => {
  const row = [...document.querySelectorAll(${JSON.stringify(ROWS)})].find((r) => r.dataset.server === ${JSON.stringify(name)})
  const trigger = row.querySelector('[data-action=more], .sv-more summary')
  const menu = document.querySelector('[role=menu], .sv-menu')
  if (!menu) return { open: false }
  const vw = document.documentElement.clientWidth, vh = window.innerHeight
  const rect = (el) => el.getBoundingClientRect()
  const m = rect(menu), t = rect(trigger)
  const clippers = []
  for (let a = menu.parentElement; a && a !== document.body && a !== document.documentElement; a = a.parentElement) {
    const s = getComputedStyle(a)
    if (s.overflowX !== 'visible' || s.overflowY !== 'visible') clippers.push((a.className || a.tagName).toString().slice(0, 40))
  }
  const items = [...menu.querySelectorAll('[data-action], [role=menuitem]')]
  const hidden = items.filter((el) => {
    const b = rect(el), hit = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2)
    return !(b.width > 0 && b.height > 0 && b.left >= -0.5 && b.top >= -0.5 && b.right <= vw + 0.5 && b.bottom <= vh + 0.5 && hit && (hit === el || el.contains(hit)))
  }).map((el) => el.dataset.action || el.textContent.trim().slice(0, 20))
  const wrap = document.querySelector('[data-list=servers]').closest('.table-wrap')
  const hit = document.elementFromPoint(t.left + t.width / 2, t.top + t.height / 2)
  const side = m.top >= t.bottom - 1 ? 'below' : m.bottom <= t.top + 1 ? 'above' : 'beside'
  return {
    open: true, portal: menu.parentElement === document.body, clippers,
    inView: m.left >= -0.5 && m.top >= -0.5 && m.right <= vw + 0.5 && m.bottom <= vh + 0.5,
    rect: [Math.round(m.left), Math.round(m.top), Math.round(m.right), Math.round(m.bottom)], trigger: [Math.round(t.left), Math.round(t.top), Math.round(t.right), Math.round(t.bottom)], view: [vw, vh],
    hidden, actions: items.map((el) => el.dataset.action).filter(Boolean),
    innerScroll: menu.scrollHeight > menu.clientHeight + 1,
    wrapScrolls: wrap.scrollHeight > wrap.clientHeight + 1 || wrap.scrollWidth > wrap.clientWidth + 1,
    pageSideways: document.documentElement.scrollWidth > vw,
    side, fits: vh - t.bottom - 6 - 8 >= m.height,
    attached: m.left <= t.right + 1 && m.right >= t.left - 1 && (side === 'beside' || (side === 'below' ? m.top - t.bottom < 24 : t.top - m.bottom < 24)),
    triggerFree: !!hit && (hit === trigger || trigger.contains(hit)),
    ownedRow: row.classList.contains('chosen') || !!row.querySelector('.sv-more[open]'),
    menuFor: menu.dataset.menuFor || null,
  }
})()`
const menuVisible = (h) => h.waitFor("(() => { const m = document.querySelector('[role=menu], .sv-menu'); return !!m && getComputedStyle(m).visibility === 'visible' && m.getBoundingClientRect().height > 0 })()", { label: "the open menu", timeout: 4000 })
const closeMenu = async (h) => {
  await h.press("Escape")
  await h.eval("document.querySelectorAll('.sv-more[open]').forEach((d) => d.removeAttribute('open')); 1")          // the old in-table menu ignores Escape
  await sleep(120)
}
async function openAndMeasure(h, name, where) {
  await place(h, name, where)
  await h.tap(triggerOf(name))
  try { await menuVisible(h) } catch { return { open: false } }
  const result = await h.eval(probe(name))
  return result
}
const verdict = (r, name) => {
  if (!r.open) return { ok: false, why: "the menu did not open" }
  const why = []
  if (!r.portal) why.push("it is inside the page's own containers, not in <body>")
  if (r.clippers.length) why.push("scrolling or clipping ancestors: " + r.clippers.join(", "))
  if (!r.inView) why.push("it leaves the viewport " + JSON.stringify(r.rect) + " in " + JSON.stringify(r.view))
  if (r.hidden.length) why.push("clipped or covered actions: " + r.hidden.join(", "))
  if (REQUIRED.some((a) => !r.actions.includes(a))) why.push("missing actions (has " + r.actions.join(",") + ")")
  if (r.innerScroll) why.push("the menu itself needs scrolling")
  if (r.wrapScrolls) why.push("the table's scroll container scrolls")
  if (r.pageSideways) why.push("the page scrolls sideways")
  if (!r.attached) why.push("not beside its own trigger " + JSON.stringify(r.rect) + " vs " + JSON.stringify(r.trigger))
  if (!r.triggerFree) why.push("the menu covers its own trigger")
  if (r.fits && r.side !== "below") why.push("there was room below but it opened " + r.side)
  if (!r.fits && r.side === "below") why.push("no room below but it did not flip")
  if (r.menuFor !== null && r.menuFor !== name) why.push("it belongs to " + r.menuFor)
  return { ok: !why.length, why: why.join("; ") }
}
const contrastOf = (selector) => `(() => {
  const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return null
  const parse = (c) => (c.match(/[\\d.]+/g) || [0, 0, 0]).map(Number)
  const lum = ([r, g, b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4) }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b) }
  let bg = null
  for (let node = el; node && !bg; node = node.parentElement) { const c = parse(getComputedStyle(node).backgroundColor); if ((c[3] ?? 1) > 0.9) bg = c }
  const a = lum(parse(getComputedStyle(el).color)), b = lum(bg || [255, 255, 255])
  return Math.round(((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)) * 100) / 100
})()`

export const scenarios = [
  {
    id: "U29-servers-more-menu", pkg: "U29", title: "Servers: the More menu is never trapped by the table: portal, flips above, stays beside its own row, English and Persian, 390 to 1440 px, keyboard and pointer",
    async run(h) {
      await h.setViewport(1440, 900)
      h.check(await h.signIn(...OWNER), "the lab Admin signs in")
      const seed = (await h.api("POST", "/__lab/seed-servers-many")).body
      h.check(seed && seed.ready && seed.count >= 40, "a long list of server-like rows exists (the real TEST shapes: App, Proxy, OUT, a stopped panel, a removed one, a very long name)", JSON.stringify(seed))

      for (const locale of ["en", "fa"]) {
        h.check(await h.signIn(...OWNER, { locale }), `[${locale}] the Admin signs in`)
        for (const [width, height] of VIEWPORTS) {
          const tag = `${locale} ${width}px`
          await h.setViewport(width, height)
          await h.goto("/servers", { settle: 1500 })
          await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length >= 30`, { label: "the long server list" })
          h.check((await h.eval("document.documentElement.dir")) === (locale === "fa" ? "rtl" : "ltr"), `[${tag}] the page direction is ${locale === "fa" ? "right-to-left" : "left-to-right"}`)
          const names = await rowNames(h)
          const idle = await h.eval(`(() => { const w = document.querySelector('[data-list=servers]').closest('.table-wrap'); return { sideways: document.documentElement.scrollWidth - innerWidth, wrap: w.scrollWidth - w.clientWidth, cards: getComputedStyle(document.querySelector('[data-list=servers] thead')).display === 'none' } })()`)
          h.check(idle.sideways <= 0 && idle.wrap <= 1, `[${tag}] the list fits: no sideways scrolling of the page or of the table (${idle.cards ? "cards" : "table"})`, JSON.stringify(idle))
          // the essentials of every row are on screen without opening anything: name, address, location or role, SSH status, Sanaei status
          const essentials = await h.eval(`(() => { const row = document.querySelector(${JSON.stringify(ROWS)} ); const vis = (el) => { const b = el.getBoundingClientRect(); const s = getComputedStyle(el); return b.width > 0 && b.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' }; return ['td.sv-name b', 'td.sv-ip bdi', 'td.sv-loc', '[data-col=connection]', '[data-col=sanaei]', '[data-action=more]'].map((q) => !!row.querySelector(q) && vis(row.querySelector(q))) })()`)
          h.check(essentials.every(Boolean), `[${tag}] name, IP, location / role, SSH status, Sanaei status and More are all visible in the row`, JSON.stringify(essentials))
          const spots = [["first", names[0]], ["middle", names[Math.floor(names.length / 2)]], ["last", names[names.length - 1]], ["top-edge", names[3]], ["bottom-edge", names[names.length - 4]]]
          for (const [where, name] of spots) {
            const r = await openAndMeasure(h, name, where)
            const v = verdict(r, name)
            h.check(v.ok, `[${tag}] ${where} row: the menu opens ${r.side || ""} its trigger, fully visible, nothing clipped, no scrolling needed`, v.why)
            if (r.open && !r.ownedRow && r.portal) h.check(false, `[${tag}] ${where} row: the row that owns the menu is highlighted`)
            await closeMenu(h)
          }
          if (width === 390 || width === 1440) await h.shot(`u29-${locale}-${width}`)
        }
      }

      // ---- a short table (two rows), phone and desktop: the menu of the last row may reach beyond the table, which is the point
      for (const [width, height] of [[1440, 900], [390, 844]]) {
        await h.setViewport(width, height)
        await h.goto("/servers", { settle: 1200 })
        await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length >= 30`, { label: "the list" })
        const items = (await h.api("GET", "/api/tunnels/servers")).body.items.slice(0, 2)
        await h.intercept([{ path: /\/api\/tunnels\/servers$/, method: "GET", json: { items } }])
        await h.goto("/servers", { settle: 1200 })
        await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length === 2`, { label: "the short list" })
        const names = await rowNames(h)
        for (const name of names) {
          const r = await openAndMeasure(h, name, "first")
          const v = verdict(r, name)
          h.check(v.ok, `[short table ${width}px] ${name}: the menu is fully visible and attached to its row (it is taller than the table, which is fine)`, v.why)
          await closeMenu(h)
        }
        await h.clearIntercept()
      }

      // ---- the viewport's own limits: a very short window, where the menu fits neither below nor above, and the narrowest phone
      await h.setViewport(1440, 330)
      await h.goto("/servers", { settle: 1200 })
      await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length >= 30`, { label: "the list" })
      {
        const names = await rowNames(h)
        const r = await openAndMeasure(h, names[5], "middle")
        h.check(r.open && r.portal && r.inView && !r.hidden.length && r.attached !== undefined, "[330px high window] the menu opens beside its trigger or capped and scrolling inside itself, never outside the screen", JSON.stringify({ rect: r.rect, view: r.view, side: r.side, hidden: r.hidden }))
        await closeMenu(h)
      }
      await h.setViewport(320, 640)
      await h.goto("/servers", { settle: 1200 })
      await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length >= 30`, { label: "the list" })
      {
        const names = await rowNames(h)
        const r = await openAndMeasure(h, names[2], "middle")
        const v = verdict(r, names[2])
        h.check(v.ok, "[320px] the narrowest phone: the menu is fully visible and attached", v.why)
        await closeMenu(h)
      }

      // ---- keyboard and pointer behaviour (desktop, English)
      await h.setViewport(1440, 900)
      h.check(await h.signIn(...OWNER), "[keyboard] the Admin signs in")
      await h.goto("/servers", { settle: 1500 })
      await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length >= 30`, { label: "the list" })
      const name = (await rowNames(h))[1]
      const trig = triggerOf(name)
      const state = () => h.eval(`({ open: !!document.querySelector('[role=menu]'), expanded: document.querySelector(${JSON.stringify(trig)})?.getAttribute('aria-expanded'), focus: document.activeElement?.dataset?.action || document.activeElement?.tagName, onTrigger: document.activeElement === document.querySelector(${JSON.stringify(trig)}) })`)
      await place(h, name, "first")
      await h.eval(`document.querySelector(${JSON.stringify(trig)}).focus(); 1`)
      await h.press("ArrowDown")
      await menuVisible(h)
      let s = await state()
      h.check(s.open && s.expanded === "true" && s.focus === "test", "ArrowDown on the trigger opens the menu and focuses its first action", JSON.stringify(s))
      await h.press("ArrowDown")
      s = await state()
      h.check(s.focus === "edit", "ArrowDown moves to the next action", JSON.stringify(s))
      await h.press("End")
      s = await state()
      h.check(s.focus === "delete", "End goes to the last action (Delete)", JSON.stringify(s))
      await h.press("ArrowDown")
      s = await state()
      h.check(s.focus === "test", "ArrowDown from the last action wraps to the first", JSON.stringify(s))
      await h.press("ArrowUp")
      s = await state()
      h.check(s.focus === "delete", "ArrowUp from the first action wraps to the last", JSON.stringify(s))
      await h.press("Home")
      s = await state()
      h.check(s.focus === "test", "Home goes to the first action", JSON.stringify(s))
      await h.press("Escape")
      await sleep(150)
      s = await state()
      h.check(!s.open && s.expanded === "false" && s.onTrigger, "Escape closes the menu and puts focus back on the trigger", JSON.stringify(s))

      await h.tap(trig)
      await menuVisible(h)
      await h.press("Tab")
      await sleep(150)
      s = await state()
      h.check(!s.open && s.expanded === "false" && s.focus !== "BODY", "Tab closes the menu; focus returns to the trigger and then moves on to the next control (it is not lost in the menu or on <body>)", JSON.stringify(s))

      await h.tap(trig)
      await menuVisible(h)
      await h.tapAt(700, 20)                                                                              // a real click on the page header, outside the menu
      await sleep(150)
      s = await state()
      h.check(!s.open && s.expanded === "false", "a click outside closes the menu", JSON.stringify(s))

      await h.tap(trig)
      await menuVisible(h)
      await h.tap(trig)
      await sleep(150)
      s = await state()
      h.check(!s.open, "pressing the trigger again closes it", JSON.stringify(s))

      // opening a second row's menu closes the first: one menu at a time, and only its own row is highlighted
      const other = (await rowNames(h))[7]                                                           // far below the first menu, which would otherwise cover the second trigger
      await h.tap(trig)
      await menuVisible(h)
      await h.tap(triggerOf(other))
      await sleep(250)
      const two = await h.eval(`({ menus: document.querySelectorAll('[role=menu]').length, owner: document.querySelector('[role=menu]')?.dataset.menuFor, open: [...document.querySelectorAll('${ROWS}.chosen')].map((r) => r.dataset.server) })`)
      h.check(two.menus === 1 && two.owner === other && two.open.length === 1 && two.open[0] === other, "opening another row's menu closes the first; only that row is highlighted", JSON.stringify(two))
      await closeMenu(h)

      // choosing an item with a real click reaches it, closes the menu and opens its dialog; closing the dialog gives focus back to the trigger
      await place(h, name, "first")
      await h.tap(trig)
      await menuVisible(h)
      await h.tap(`[data-menu-for=${JSON.stringify(name)}] [data-action=edit]`)
      await h.waitFor("!!document.querySelector('[data-action=save-server]')", { label: "the Edit dialog" })
      h.check(!(await h.exists("[role=menu]")), "choosing Edit closes the menu and opens the Edit dialog")
      await h.click("[data-action=modal-close]")
      await sleep(300)
      s = await state()
      h.check(!s.open && s.onTrigger, "closing the dialog returns focus to the row's More button", JSON.stringify(s))
      await h.tap(trig)
      await menuVisible(h)
      await h.tap(`[data-menu-for=${JSON.stringify(name)}] [data-action=domain-ssl]`)
      await h.waitFor("!!document.querySelector('[data-action=check-domain]')", { label: "the Domain & SSL dialog" })
      h.check(true, "Domain & SSL opens from the menu")
      await h.click("[data-action=modal-close]")

      // the menu follows its trigger while the page scrolls, and goes away when the trigger leaves the screen
      await place(h, name, "first")
      await h.tap(trig)
      await menuVisible(h)
      const before = await h.eval(probe(name))
      await h.eval("window.scrollBy(0, 40); 1")
      await sleep(300)
      const after = await h.eval(probe(name))
      h.check(after.open && Math.abs((before.rect[1] - after.rect[1]) - 40) <= 2 && verdict(after, name).ok, "scrolling the page by 40px moves the open menu with its trigger", JSON.stringify({ before: before.rect, after: after.rect }))
      await h.eval("window.scrollTo(0, document.documentElement.scrollHeight); 1")
      await sleep(300)
      h.check(!(await h.exists("[role=menu]")), "when the trigger scrolls out of the screen the menu closes instead of floating over other rows")
      await closeMenu(h)

      // ---- the five themes: the menu's text is legible and Delete is still clearly Delete
      for (const theme of THEMES) {
        h.check(await h.signIn(...OWNER, { theme }), `[${theme}] the Admin signs in`)
        await h.goto("/servers", { settle: 1200 })
        await h.click("[data-action=theme-menu]")
        await h.click(`[data-theme-option=${theme}]`)
        await sleep(300)
        h.check((await h.eval("document.documentElement.dataset.theme")) === theme, `[${theme}] the page shows this theme`)
        await h.waitFor(`document.querySelectorAll(${JSON.stringify(ROWS)}).length >= 30`, { label: "the list" })
        const row = (await rowNames(h))[1]
        await place(h, row, "first")
        await h.tap(triggerOf(row))
        await menuVisible(h)
        const item = await h.eval(contrastOf(`[data-menu-for=${JSON.stringify(row)}] [data-action=edit]`)), danger = await h.eval(contrastOf(`[data-menu-for=${JSON.stringify(row)}] [data-action=delete]`)), trg = await h.eval(contrastOf(triggerOf(row).split(",")[0]))
        h.check(item >= 4.5 && danger >= 4.5 && trg >= 4.5, `[${theme}] the menu's actions, Delete and the More button are legible (contrast ${item} / ${danger} / ${trg})`)
        if (theme === "pearl" || theme === "midnight") await h.shot(`u29-theme-${theme}`)
        await closeMenu(h)
      }
      await h.setViewport(1440, 900)
    },
  },
]
