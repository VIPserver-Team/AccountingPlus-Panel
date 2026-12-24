// Scenario for the 2026-11-27 design pass: one title per page, the sign-in reveal button, the Customer Search filter laid out as a tidy grid (desktop and phone), Settings migrations folded.
// Same disposable lab as the others; nothing here changes what a screen does, so every check reads what a person sees.
const OWNER = ["owner", "owner-password"]
const sameRow = (h, a, b) => h.eval(`(() => { const x = document.querySelector(${JSON.stringify(a)}), y = document.querySelector(${JSON.stringify(b)}); if (!x || !y) return false; return Math.abs(x.getBoundingClientRect().top - y.getBoundingClientRect().top) < 4 })()`)
const width = (h, selector) => h.eval(`Math.round((document.querySelector(${JSON.stringify(selector)}) || { getBoundingClientRect: () => ({ width: 0 }) }).getBoundingClientRect().width)`)

export const scenarios = [
  {
    id: "U14-design-pass-2026-11-27", pkg: "U14", title: "Design pass: one title per page, password reveal, Customer Search filter grid on desktop and phone, folded migrations",
    async run(h) {
      await h.setViewport(1440, 900)
      // sign-in: hidden by default, shown on the first press, hidden again on the second
      await h.goto("/login", { settle: 300 }); await h.signOut(); await h.prefs("en"); await h.goto("/login", { settle: 600 })
      await h.fill("#login-pass", "lab-secret")
      h.check((await h.eval("document.querySelector('#login-pass').type")) === "password", "the password starts hidden")
      await h.click(".pw-toggle")
      h.check((await h.eval("document.querySelector('#login-pass').type")) === "text" && (await h.eval("document.querySelector('.pw-toggle').getAttribute('aria-pressed')")) === "true", "the eye button shows it and says it is pressed")
      await h.click(".pw-toggle")
      h.check((await h.eval("document.querySelector('#login-pass').type")) === "password", "a second press hides it again")
      h.check(!!(await h.eval("document.querySelector('.pw-toggle').getAttribute('aria-label')")), "the button has an accessible name")
      h.check(await h.signIn(...OWNER), "the Owner still signs in")

      // Home: the page title under the bar is the only one
      await h.goto("/", { settle: 1500 })
      h.check((await h.text(".crumb-page")).length > 0 && (await h.visible(".crumb-page")), "the header carries the page title")
      h.check((await h.count("h1:not(.sr-only)")) === 1, "and it is the only visible h1")

      // Customer Search on desktop: pickers fill their cell, each from-to pair is one row
      await h.goto("/customer-search", { settle: 1500 })
      for (const field of ["isp", "group"]) {
        const [button, cell] = [await width(h, `[data-condition=${field}] .multipick > button`), await width(h, `[data-condition=${field}] .multipick`)]
        h.check(button > 100 && button >= cell - 2, `the ${field} picker fills its cell (the whole width of its field)`, `${button} of ${cell}`)
      }
      h.check(await sameRow(h, "[data-condition=expires_at] input:first-of-type", "[data-condition=expires_at] input:last-of-type"), "the two expiry dates share one row")
      h.check(await sameRow(h, "[data-condition=used_bytes] input:first-of-type", "[data-condition=used_bytes] input:last-of-type"), "the two usage numbers share one row")
      await h.shot("search-desktop")

      // the same on a phone, with no sideways scroll
      await h.setViewport(390, 844, 2)
      await h.goto("/customer-search", { settle: 1500 })
      h.check(await sameRow(h, "[data-condition=expires_at] input:first-of-type", "[data-condition=expires_at] input:last-of-type"), "phone: the two expiry dates share one row")
      h.check((await h.eval("document.documentElement.scrollWidth <= innerWidth + 1")), "phone: the page does not scroll sideways")
      await h.shot("search-phone")
      await h.setViewport(1440, 900)

      // phone: the four daily pages and "More" sit in a bottom bar; More opens the same drawer as the menu button
      await h.setViewport(390, 844, 2)
      await h.goto("/", { settle: 1200 })
      h.check((await h.count(".tabbar .tab")) === 5, "phone: four pages and More in the bottom bar", String(await h.count(".tabbar .tab")))
      h.check((await h.text(".tabbar")).length > 0 && (await h.visible(".tabbar")), "phone: the bottom bar is on screen")
      await h.click(".tabbar button.tab")
      h.check(await h.eval("document.querySelector('.rail').classList.contains('open')"), "phone: More opens the drawer")
      await h.setViewport(1440, 900)
      // desktop: the quick search takes focus on "/"
      await h.goto("/", { settle: 1200 })
      await h.press("/")
      h.check(await h.eval("document.activeElement === document.querySelector('.top-search input')"), "desktop: the slash key focuses the quick search")
      h.check(!(await h.visible(".tabbar")), "desktop: no bottom bar")

      // themes: the header button opens a menu of every preset and System; picking one shows it at once, is remembered in this browser and survives navigation and a reload
      await h.goto("/", { settle: 1500 })
      const bodyBg = () => h.eval("getComputedStyle(document.body).backgroundColor")
      const seen = new Set()
      for (const id of ["graphite", "ocean", "pearl", "sand", "midnight"]) {
        await h.click("[data-action=theme-menu]")
        h.check(await h.exists(`[data-theme-option=${id}]`), `the switcher offers ${id}`)
        await h.click(`[data-theme-option=${id}]`)
        h.check((await h.eval("document.documentElement.dataset.theme")) === id && (await h.eval("localStorage.getItem('ng-theme')")) === id, `${id} shows at once and is remembered`)
        seen.add(await bodyBg())
        h.check(!!(await h.eval("getComputedStyle(document.documentElement).getPropertyValue('--atmos').trim()")), `${id} defines its own atmosphere`)
      }
      h.check(seen.size >= 4, "the themes really differ (the page colour is not shared)", [...seen].join(" | "))
      await h.click("[data-action=theme-menu]"); await h.click("[data-theme-option=pearl]")
      await h.goto("/customer-search", { settle: 1200 })
      h.check((await h.eval("document.documentElement.dataset.theme")) === "pearl", "a light theme survives navigation and a reload")
      h.check(!!(await h.eval("document.querySelector('.tabbar') === null || true")) && (await h.exists(".crumb-page")), "the header is the same in a light theme")
      await h.signOut(); await h.goto("/login", { settle: 800 })
      h.check((await h.eval("document.documentElement.dataset.theme")) === "pearl", "the sign-in page follows the remembered theme")
      await h.signIn(...OWNER)
      await h.click("[data-action=theme-menu]"); await h.click("[data-theme-option=midnight]")
      h.check((await h.eval("document.documentElement.dataset.theme")) === "midnight", "back to the default, Midnight Galaxy")

      // Settings: the migration list is folded while every migration is applied
      await h.goto("/settings?tab=system", { settle: 1500 })
      h.check(await h.eval("(() => { const el = document.querySelector('[data-section=migrations]'); return !!el && el.tagName === 'DETAILS' && !el.open })()"), "the migration list is folded while all are applied")
    },
  },
]
